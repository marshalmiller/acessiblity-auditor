"""Flask Accessibility Auditor Application.

Checks websites and documents for accessibility issues using axe-core (WCAG 2.2 AA for web pages),
PyMuPDF (for PDF documents), and python-docx (for Word documents).
"""

import asyncio
import ipaddress
import json
import multiprocessing
import os
import re
import secrets
import sqlite3
import socket
import tempfile
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlsplit, urlunsplit

try:
    import resource
except ImportError:
    resource = None

import aiohttp
import fitz  # PyMuPDF
from bs4 import BeautifulSoup
from docx import Document as DocxDocument
from flask import (
    Flask,
    flash,
    g,
    has_request_context,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_sqlalchemy import SQLAlchemy
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright
from sqlalchemy import inspect, text
from werkzeug.utils import secure_filename

app = Flask(__name__)
secret_key = os.environ.get("SECRET_KEY")
if not secret_key or secret_key in {
    "dev-secret-change-in-production",
    "dev-secret-key-change-in-production",
}:
    raise RuntimeError("SECRET_KEY must be set to a secure, unique value")
app.config["SECRET_KEY"] = secret_key
auth_username = os.environ.get("AUDITOR_USERNAME")
auth_password = os.environ.get("AUDITOR_PASSWORD")
if not auth_username or not auth_password or len(auth_password) < 16:
    raise RuntimeError(
        "AUDITOR_USERNAME and an AUDITOR_PASSWORD of at least 16 characters must be set"
    )
app.config["AUDITOR_USERNAME"] = auth_username
app.config["AUDITOR_PASSWORD"] = auth_password
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///audits.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = os.path.join(tempfile.gettempdir(), "accessibility_uploads")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload
app.config["LIMIT_DIRECTORY"] = os.environ.get(
    "LIMIT_DIRECTORY", os.path.join(tempfile.gettempdir(), "accessibility_limits")
)
app.config["RATE_LIMIT"] = 10
app.config["RATE_WINDOW"] = 60
app.config["AUDIT_LOG_PATH"] = os.environ.get(
    "AUDIT_LOG_PATH", os.path.join(app.instance_path, "security-events.jsonl")
)

ALLOWED_EXTENSIONS = {"pdf", "html", "htm", "docx"}

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)

@app.after_request
def add_content_security_policy(response):
    response.headers["Content-Security-Policy"] = "script-src 'self'; object-src 'none'; base-uri 'self'"
    return response


def _csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": _csrf_token}


SECURITY_ACTIONS = {
    "audit_url", "audit_file", "rerun_audit", "convert_url_to_markdown",
    "convert_audit_to_markdown", "delete_audit",
}


def _write_security_event(event: str, **fields) -> bool:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "request_id": g.security_request_id,
        "source_ip": request.remote_addr,
        "method": request.method,
        "route": request.url_rule.rule if request.url_rule else None,
        "params": {"audit_id": request.view_args["audit_id"]}
        if request.view_args and "audit_id" in request.view_args else {},
        **fields,
    }
    data = (json.dumps(record, ensure_ascii=True) + "\n").encode("utf-8")
    try:
        path = app.config["AUDIT_LOG_PATH"]
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if os.write(fd, data) != len(data):
                raise OSError("Incomplete security event write")
        finally:
            os.close(fd)
    except OSError:
        app.logger.exception("Failed to append security event")
        return False
    return True


@app.before_request
def _log_security_action():
    g.security_request_id = uuid.uuid4().hex
    g.security_action = False
    if request.method == "POST" and request.endpoint in SECURITY_ACTIONS:
        g.security_action = True
        g.security_outcome = "completed"
        if not _write_security_event("action_attempt"):
            g.security_action = False
            return "Security logging unavailable", 503
    if request.endpoint not in {"health_check", "static"}:
        authorization = request.authorization
        username = (authorization.username or "") if authorization else ""
        password = (authorization.password or "") if authorization else ""
        if not (
            secrets.compare_digest(
                username.encode("utf-8"),
                app.config["AUDITOR_USERNAME"].encode("utf-8"),
            )
            and secrets.compare_digest(
                password.encode("utf-8"),
                app.config["AUDITOR_PASSWORD"].encode("utf-8"),
            )
        ):
            return (
                "Authentication required",
                401,
                {"WWW-Authenticate": 'Basic realm="Accessibility Auditor", charset="UTF-8"'},
            )
        g.audit_owner = username
    if request.method == "POST" and app.config.get("WTF_CSRF_ENABLED", True):
        token = session.get("csrf_token", "")
        submitted_token = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, submitted_token):
            g.security_outcome = "rejected"
            return "Invalid or missing CSRF token", 400


@app.after_request
def _log_security_response(response):
    if getattr(g, "security_action", False):
        outcome = "error" if response.status_code >= 500 else (
            "rejected" if response.status_code >= 400 else g.security_outcome
        )
        _write_security_event("action_result", outcome=outcome, status=response.status_code)
    elif response.status_code >= 400:
        _write_security_event("request_error", status=response.status_code)
    return response


# Path to the bundled axe-core script served locally
AXE_CORE_PATH = os.path.join(os.path.dirname(__file__), "static", "js", "axe.min.js")


def _rate_limit(client_ip):
    """Atomically count requests across workers on this host."""
    now = time.time()
    window = app.config["RATE_WINDOW"]
    path = os.path.join(app.config["LIMIT_DIRECTORY"], "rate.sqlite3")
    with sqlite3.connect(path, timeout=0.1) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS clients (ip TEXT PRIMARY KEY, started REAL, count INTEGER)")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM clients WHERE started <= ?", (now - window,))
        row = conn.execute("SELECT started, count FROM clients WHERE ip = ?", (client_ip,)).fetchone()
        if row and row[1] >= app.config["RATE_LIMIT"]:
            return max(1, int(row[0] + window - now) + 1)
        if not row:
            if conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0] >= 10000:
                return window
            conn.execute("INSERT INTO clients VALUES (?, ?, 1)", (client_ip, now))
        else:
            conn.execute("UPDATE clients SET count = count + 1 WHERE ip = ?", (client_ip,))
    return None


def limited_work(view):
    """Reject excess work without waiting for another audit to finish."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            os.makedirs(app.config["LIMIT_DIRECTORY"], mode=0o700, exist_ok=True)
            retry = _rate_limit(request.remote_addr or "unknown")
            if retry:
                return "Too many requests. Please try again later.", 429, {"Retry-After": str(retry)}
            conn = sqlite3.connect(
                os.path.join(app.config["LIMIT_DIRECTORY"], "work.sqlite3"), timeout=0
            )
            try:
                conn.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError:
                conn.close()
                return "An audit or conversion is already running. Please try again later.", 503, {"Retry-After": "5"}
        except (OSError, sqlite3.Error):
            app.logger.exception("Unable to enforce request limits")
            return "Service temporarily unavailable.", 503, {"Retry-After": "5"}
        try:
            return view(*args, **kwargs)
        finally:
            conn.close()
    return wrapped


# ---------------------------------------------------------------------------
# Database Models
# ---------------------------------------------------------------------------


class Audit(db.Model):
    """Stores one accessibility audit run."""

    __tablename__ = "audits"

    id = db.Column(db.Integer, primary_key=True)
    owner = db.Column(db.String(255), nullable=False, default=auth_username)
    target = db.Column(db.String(2048), nullable=False)
    audit_type = db.Column(db.String(20), nullable=False)  # "url", "pdf", "html"
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    violations_count = db.Column(db.Integer, default=0)
    passes_count = db.Column(db.Integer, default=0)
    incomplete_count = db.Column(db.Integer, default=0)
    inapplicable_count = db.Column(db.Integer, default=0)
    score = db.Column(db.Float, default=0.0)  # 0-100 accessibility score
    results_json = db.Column(db.Text, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default="pending")  # "success", "error"
    
    # Historical tracking fields
    parent_audit_id = db.Column(db.Integer, db.ForeignKey("audits.id"), nullable=True)
    rerun_number = db.Column(db.Integer, default=0)  # 0 = original, 1+ = rerun count
    
    # Relationships
    parent = db.relationship("Audit", remote_side=[id], backref="reruns", foreign_keys=[parent_audit_id])

    def results(self):
        """Return parsed results dict or empty dict."""
        if self.results_json:
            return json.loads(self.results_json)
        return {}
    
    def get_root_audit(self):
        """Get the original audit in this chain."""
        if self.parent_audit_id is None:
            return self
        return self.parent.get_root_audit()
    
    def get_audit_history(self):
        """Get all audits in this chain, ordered from oldest to newest."""
        root = self.get_root_audit()
        # Get all audits in the chain
        history = [root]
        history.extend(
            Audit.query.filter_by(parent_audit_id=root.id, owner=self.owner)
            .order_by(Audit.created_at.asc())
            .all()
        )
        return history

    def __repr__(self):
        return f"<Audit id={self.id} target={self.target!r} status={self.status!r}>"


# ---------------------------------------------------------------------------
# Accessibility Checking Logic
# ---------------------------------------------------------------------------


def _load_axe_script() -> str:
    """Return the axe-core JS source code."""
    with open(AXE_CORE_PATH, encoding="utf-8") as fh:
        return fh.read()


def _validate_public_http_url(url: str) -> None:
    """Reject URLs that do not resolve exclusively to globally routable addresses."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL") from exc

    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Only public HTTP(S) URLs are allowed")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("IP-literal hosts are not allowed")

    try:
        addresses = {
            ipaddress.ip_address(record[4][0])
            for record in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError) as exc:
        raise ValueError("The URL host could not be resolved") from exc

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Only public HTTP(S) URLs are allowed")


def check_url_accessibility(url: str) -> dict:
    """Run axe-core accessibility checks against a live URL using Playwright.

    Returns a dict with keys: violations, passes, incomplete, inapplicable.
    Raises RuntimeError on failure.
    """
    _validate_public_http_url(url)
    axe_script = _load_axe_script()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, chromium_sandbox=True)
        try:
            context = browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                ),
                service_workers="block",
            )
            context.route(
                "**/*",
                lambda route: (
                    route.continue_()
                    if _is_public_http_request(route.request.url)
                    else route.abort()
                ),
            )

            def guard_websocket(web_socket_route):
                websocket_url = urlsplit(web_socket_route.url)
                http_scheme = {"ws": "http", "wss": "https"}.get(
                    websocket_url.scheme.lower()
                )
                if not http_scheme:
                    web_socket_route.close()
                    return
                http_url = urlunsplit(
                    (
                        http_scheme,
                        websocket_url.netloc,
                        websocket_url.path,
                        websocket_url.query,
                        websocket_url.fragment,
                    )
                )
                try:
                    _validate_public_http_url(http_url)
                except ValueError:
                    web_socket_route.close()
                else:
                    web_socket_route.connect_to_server()

            context.route_web_socket("**/*", guard_websocket)
            page = context.new_page()
            page.set_default_timeout(30_000)
            page.goto(url, wait_until="domcontentloaded")
            # Inject and run axe-core
            page.evaluate(axe_script)
            results = page.evaluate(
                """async () => {
                    const results = await axe.run(document, {
                        runOnly: { type: 'tag', values: ['wcag22aa', 'best-practice'] }
                    });
                    return {
                        violations: results.violations,
                        passes: results.passes,
                        incomplete: results.incomplete,
                        inapplicable: results.inapplicable
                    };
                }"""
            )
            return results
        except PlaywrightTimeoutError as exc:
            raise RuntimeError(f"Page timed out: {exc}") from exc
        except PlaywrightError as exc:
            raise RuntimeError("The browser could not complete the audit") from exc
        finally:
            browser.close()


def _is_public_http_request(url: str) -> bool:
    try:
        _validate_public_http_url(url)
    except ValueError:
        return False
    return True


def check_html_accessibility(html_content: str, filename: str) -> dict:
    """Run axe-core against uploaded HTML without allowing network requests."""
    axe_script = _load_axe_script()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, chromium_sandbox=True)
        try:
            page = browser.new_page()
            page.route("**/*", lambda route: route.abort())
            page.set_content(html_content, wait_until="domcontentloaded")
            page.evaluate(axe_script)
            results = page.evaluate(
                """async () => {
                    const results = await axe.run(document, {
                        runOnly: { type: 'tag', values: ['wcag22aa', 'best-practice'] }
                    });
                    return {
                        violations: results.violations,
                        passes: results.passes,
                        incomplete: results.incomplete,
                        inapplicable: results.inapplicable
                    };
                }"""
            )
            return results
        finally:
            browser.close()


def check_pdf_accessibility(pdf_path: str) -> dict:
    """Check a PDF file for common accessibility issues using PyMuPDF.

    Returns a dict with violations, passes, and metadata similar to axe-core output.
    """
    violations = []
    passes = []
    incomplete = []

    doc = fitz.open(pdf_path)
    metadata = doc.metadata or {}

    # --- Check: Document title in metadata ---
    title = metadata.get("title", "").strip()
    if title:
        passes.append(
            {
                "id": "pdf-title",
                "description": "PDF document has a title in metadata.",
                "help": "Document title",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#page-titled",
                "impact": None,
                "tags": ["wcag2a", "wcag211"],
                "nodes": [],
            }
        )
    else:
        violations.append(
            {
                "id": "pdf-title",
                "impact": "serious",
                "description": "PDF document is missing a title in metadata.",
                "help": "Documents must have a title (WCAG 2.4.2).",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#page-titled",
                "tags": ["wcag2a", "wcag242"],
                "nodes": [{"html": "<metadata>", "target": ["metadata"], "failureSummary": "Document title is missing from PDF metadata."}],
            }
        )

    # --- Check: Text extractability (not a scanned image) ---
    total_pages = len(doc)
    pages_with_text = sum(1 for page in doc if page.get_text("text").strip())
    if total_pages == 0:
        violations.append(
            {
                "id": "pdf-empty",
                "impact": "critical",
                "description": "PDF document appears to be empty.",
                "help": "PDF has no pages.",
                "helpUrl": "https://www.w3.org/TR/WCAG21/",
                "tags": [],
                "nodes": [],
            }
        )
    elif pages_with_text == 0:
        violations.append(
            {
                "id": "pdf-text-content",
                "impact": "critical",
                "description": (
                    "No extractable text found — PDF may consist entirely of scanned images "
                    "without OCR text layer."
                ),
                "help": "PDFs must contain real text, not just images (WCAG 1.1.1).",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#non-text-content",
                "tags": ["wcag2a", "wcag111"],
                "nodes": [
                    {
                        "html": f"<pages count={total_pages}>",
                        "target": ["page"],
                        "failureSummary": "No text layer detected. Add OCR or use an accessible PDF.",
                    }
                ],
            }
        )
    else:
        text_coverage = pages_with_text / total_pages
        if text_coverage < 0.5:
            incomplete.append(
                {
                    "id": "pdf-text-content",
                    "impact": "moderate",
                    "description": (
                        f"Only {pages_with_text} of {total_pages} pages have extractable text. "
                        "Some pages may be scanned images."
                    ),
                    "help": "All pages should have accessible text.",
                    "helpUrl": "https://www.w3.org/TR/WCAG21/#non-text-content",
                    "tags": ["wcag2a", "wcag111"],
                    "nodes": [],
                }
            )
        else:
            passes.append(
                {
                    "id": "pdf-text-content",
                    "description": f"PDF has extractable text on {pages_with_text}/{total_pages} pages.",
                    "help": "Text content",
                    "helpUrl": "https://www.w3.org/TR/WCAG21/#non-text-content",
                    "impact": None,
                    "tags": ["wcag2a", "wcag111"],
                    "nodes": [],
                }
            )

    # --- Check: Tagged PDF (structure tags) ---
    is_tagged = bool(doc.get_toc()) or _pdf_has_structure_tags(doc)
    if is_tagged:
        passes.append(
            {
                "id": "pdf-tagged",
                "description": "PDF appears to have structure/tag information.",
                "help": "Tagged PDF",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#info-and-relationships",
                "impact": None,
                "tags": ["wcag2a", "wcag131"],
                "nodes": [],
            }
        )
    else:
        violations.append(
            {
                "id": "pdf-tagged",
                "impact": "serious",
                "description": "PDF does not appear to be tagged (no structure tags or TOC found).",
                "help": "PDFs should be tagged for accessibility (WCAG 1.3.1).",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#info-and-relationships",
                "tags": ["wcag2a", "wcag131"],
                "nodes": [
                    {
                        "html": "<pdf>",
                        "target": ["document"],
                        "failureSummary": "Add structure tags to the PDF.",
                    }
                ],
            }
        )

    # --- Check: Language metadata ---
    language = metadata.get("language", "").strip() or _detect_pdf_language_marker(doc)
    if language:
        passes.append(
            {
                "id": "pdf-language",
                "description": f"PDF document language is set to: {language}",
                "help": "Document language",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#language-of-page",
                "impact": None,
                "tags": ["wcag2a", "wcag311"],
                "nodes": [],
            }
        )
    else:
        violations.append(
            {
                "id": "pdf-language",
                "impact": "serious",
                "description": "PDF document language is not specified in metadata.",
                "help": "The language of the document must be specified (WCAG 3.1.1).",
                "helpUrl": "https://www.w3.org/TR/WCAG21/#language-of-page",
                "tags": ["wcag2a", "wcag311"],
                "nodes": [
                    {
                        "html": "<metadata>",
                        "target": ["metadata"],
                        "failureSummary": "Set the document language in PDF properties.",
                    }
                ],
            }
        )

    # --- Check: Hyperlinks have descriptive text ---
    links_checked, bad_links = _check_pdf_links(doc)
    if links_checked > 0:
        if bad_links:
            violations.append(
                {
                    "id": "pdf-link-text",
                    "impact": "moderate",
                    "description": f"{len(bad_links)} link(s) have missing or non-descriptive text.",
                    "help": "Link text must be descriptive (WCAG 2.4.4).",
                    "helpUrl": "https://www.w3.org/TR/WCAG21/#link-purpose-in-context",
                    "tags": ["wcag2a", "wcag244"],
                    "nodes": [
                        {
                            "html": f"<a href={url!r}>",
                            "target": ["a"],
                            "failureSummary": "Link is missing descriptive text.",
                        }
                        for url in bad_links[:10]  # cap at 10 for display
                    ],
                }
            )
        else:
            passes.append(
                {
                    "id": "pdf-link-text",
                    "description": f"All {links_checked} link(s) appear to have associated text.",
                    "help": "Link text",
                    "helpUrl": "https://www.w3.org/TR/WCAG21/#link-purpose-in-context",
                    "impact": None,
                    "tags": ["wcag2a", "wcag244"],
                    "nodes": [],
                }
            )

    doc.close()
    return {
        "violations": violations,
        "passes": passes,
        "incomplete": incomplete,
        "inapplicable": [],
    }


def check_docx_accessibility(docx_path: str) -> dict:
    """Check a Word (.docx) document for common accessibility issues.
    
    Returns a dict with violations, passes, and metadata similar to axe-core output.
    """
    violations = []
    passes = []
    incomplete = []
    
    doc = DocxDocument(docx_path)
    core_props = doc.core_properties
    
    # --- Check: Document title ---
    title = core_props.title
    if title and title.strip():
        passes.append({
            "id": "docx-title",
            "description": "Word document has a title in properties.",
            "help": "Document title",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#page-titled",
            "impact": None,
            "tags": ["wcag2a", "wcag242"],
            "nodes": [],
        })
    else:
        violations.append({
            "id": "docx-title",
            "impact": "serious",
            "description": "Word document is missing a title in document properties.",
            "help": "Documents must have a title (WCAG 2.4.2).",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#page-titled",
            "tags": ["wcag2a", "wcag242"],
            "nodes": [{
                "html": "<properties>",
                "target": ["properties"],
                "failureSummary": "Document title is missing from Word properties.",
            }],
        })
    
    # --- Check: Document language ---
    language = core_props.language
    if language and language.strip():
        passes.append({
            "id": "docx-language",
            "description": f"Word document language is set to: {language}",
            "help": "Document language",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#language-of-page",
            "impact": None,
            "tags": ["wcag2a", "wcag311"],
            "nodes": [],
        })
    else:
        violations.append({
            "id": "docx-language",
            "impact": "serious",
            "description": "Word document language is not specified.",
            "help": "The language of the document must be specified (WCAG 3.1.1).",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#language-of-page",
            "tags": ["wcag2a", "wcag311"],
            "nodes": [{
                "html": "<properties>",
                "target": ["properties"],
                "failureSummary": "Set the document language in Word properties.",
            }],
        })
    
    # --- Check: Headings structure ---
    headings = []
    for para in doc.paragraphs:
        if para.style.name.startswith('Heading'):
            headings.append(para.style.name)
    
    if headings:
        passes.append({
            "id": "docx-headings",
            "description": f"Document uses heading styles ({len(headings)} heading(s) found).",
            "help": "Document structure",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#info-and-relationships",
            "impact": None,
            "tags": ["wcag2a", "wcag131"],
            "nodes": [],
        })
    else:
        # Check if document has any text content
        has_content = any(para.text.strip() for para in doc.paragraphs)
        if has_content:
            violations.append({
                "id": "docx-headings",
                "impact": "moderate",
                "description": "No heading styles detected. Use heading styles for document structure.",
                "help": "Document should use heading styles for organization (WCAG 1.3.1).",
                "helpUrl": "https://www.w3.org/TR/WCAG22/#info-and-relationships",
                "tags": ["wcag2a", "wcag131"],
                "nodes": [{
                    "html": "<document>",
                    "target": ["document"],
                    "failureSummary": "Apply heading styles to organize content.",
                }],
            })
    
    # --- Check: Images have alt text ---
    images_checked = 0
    images_without_alt = 0
    
    for rel in doc.part.rels.values():
        if "image" in rel.target_ref:
            images_checked += 1
    
    # Count inline shapes (images with descriptions)
    for section in doc.sections:
        for para in doc.paragraphs:
            if para._element.xpath('.//pic:pic', namespaces={
                'pic': 'http://schemas.openxmlformats.org/drawingml/2006/picture'
            }):
                # This is a simplified check - proper implementation would check alt text
                # For now, we'll flag this for manual review
                pass
    
    if images_checked > 0:
        incomplete.append({
            "id": "docx-images",
            "impact": "serious",
            "description": f"{images_checked} image(s) found. Manual review required to verify alt text.",
            "help": "All images must have alternative text (WCAG 1.1.1).",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#non-text-content",
            "tags": ["wcag2a", "wcag111"],
            "nodes": [],
        })
    else:
        passes.append({
            "id": "docx-images",
            "description": "No images detected in document.",
            "help": "Non-text content",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#non-text-content",
            "impact": None,
            "tags": ["wcag2a", "wcag111"],
            "nodes": [],
        })
    
    # --- Check: Hyperlinks ---
    hyperlinks = []
    for para in doc.paragraphs:
        if para._element.xpath('.//w:hyperlink', namespaces={
            'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
        }):
            hyperlinks.append(para)
    
    if hyperlinks:
        # Check if links have descriptive text (manual review needed)
        incomplete.append({
            "id": "docx-links",
            "impact": "moderate",
            "description": f"{len(hyperlinks)} hyperlink(s) found. Verify they have descriptive text.",
            "help": "Link text must be descriptive (WCAG 2.4.4).",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#link-purpose-in-context",
            "tags": ["wcag2a", "wcag244"],
            "nodes": [],
        })
    
    # --- Check: Tables ---
    tables = doc.tables
    if tables:
        incomplete.append({
            "id": "docx-tables",
            "impact": "moderate",
            "description": f"{len(tables)} table(s) found. Verify they have header rows defined.",
            "help": "Tables must have proper header structure (WCAG 1.3.1).",
            "helpUrl": "https://www.w3.org/TR/WCAG22/#info-and-relationships",
            "tags": ["wcag2a", "wcag131"],
            "nodes": [],
        })
    
    # --- Check: Document has content ---
    total_text = "".join(para.text for para in doc.paragraphs).strip()
    if not total_text:
        violations.append({
            "id": "docx-content",
            "impact": "critical",
            "description": "Document appears to be empty or has no text content.",
            "help": "Document must have content.",
            "helpUrl": "https://www.w3.org/TR/WCAG22/",
            "tags": [],
            "nodes": [],
        })
    else:
        passes.append({
            "id": "docx-content",
            "description": "Document contains text content.",
            "help": "Document content",
            "helpUrl": "https://www.w3.org/TR/WCAG22/",
            "impact": None,
            "tags": [],
            "nodes": [],
        })
    
    return {
        "violations": violations,
        "passes": passes,
        "incomplete": incomplete,
        "inapplicable": [],
    }


def _pdf_has_structure_tags(doc: fitz.Document) -> bool:
    """Return True if the PDF has structure/accessibility tags."""
    try:
        xml = doc.get_xml_metadata()
        if xml and ("pdfaSchema" in xml or "Marked" in xml):
            return True
    except Exception:
        pass
    return False


def _detect_pdf_language_marker(doc: fitz.Document) -> str:
    """Try to detect language from XML metadata."""
    try:
        xml = doc.get_xml_metadata()
        if xml:
            match = re.search(r'xml:lang=["\']([^"\']+)["\']', xml)
            if match:
                return match.group(1)
            match = re.search(r'<dc:language[^>]*>([^<]+)</dc:language>', xml)
            if match:
                return match.group(1)
    except Exception:
        pass
    return ""


def _check_pdf_links(doc: fitz.Document):
    """Return (total_links, list_of_bare_urls_without_text)."""
    bare_urls = []
    total = 0
    for page in doc:
        for link in page.get_links():
            if link.get("kind") == fitz.LINK_URI:
                total += 1
                uri = link.get("uri", "")
                # Check if the link rectangle has visible text on the page
                rect = fitz.Rect(link.get("from"))
                words = page.get_text("words", clip=rect)
                if not words:
                    bare_urls.append(uri)
    return total, bare_urls


# ---------------------------------------------------------------------------
# Score Calculation
# ---------------------------------------------------------------------------


def _compute_score(violations: list, passes: list, incomplete: list) -> float:
    """Compute a 0-100 accessibility score.

    Higher is better. Weighted by impact level.
    """
    impact_weights = {"critical": 4, "serious": 3, "moderate": 2, "minor": 1}

    penalty = sum(
        impact_weights.get(v.get("impact", "minor"), 1) for v in violations
    )
    bonus = len(passes)
    total_signals = penalty + bonus + len(incomplete)
    if total_signals == 0:
        return 100.0
    raw = bonus / (bonus + penalty + 0.5 * len(incomplete))
    return round(raw * 100, 1)


DOCUMENT_PARSER_MEMORY_LIMIT = 512 * 1024 * 1024
DOCUMENT_PARSER_CPU_LIMIT = 30
DOCUMENT_PARSER_TIMEOUT = 45
DOCUMENT_PARSER_RESULT_LIMIT = 16 * 1024 * 1024


def _set_document_parser_resource_limits():
    if resource is None:
        raise RuntimeError("Document parsing resource limits are unavailable")

    with open("/proc/self/statm", encoding="ascii") as statm:
        virtual_pages = int(statm.read().split()[0])
    current_virtual_size = virtual_pages * os.sysconf("SC_PAGE_SIZE")
    address_space_limit = current_virtual_size + DOCUMENT_PARSER_MEMORY_LIMIT
    _, address_space_hard_limit = resource.getrlimit(resource.RLIMIT_AS)
    if address_space_hard_limit != resource.RLIM_INFINITY:
        address_space_limit = min(address_space_limit, address_space_hard_limit)
    if address_space_limit <= current_virtual_size:
        raise RuntimeError("Document parser has insufficient address space")

    resource.setrlimit(
        resource.RLIMIT_AS, (address_space_limit, address_space_limit)
    )
    _, cpu_hard_limit = resource.getrlimit(resource.RLIMIT_CPU)
    if cpu_hard_limit == resource.RLIM_INFINITY:
        cpu_hard_limit = DOCUMENT_PARSER_CPU_LIMIT + 1
    cpu_limit = min(DOCUMENT_PARSER_CPU_LIMIT, cpu_hard_limit)
    cpu_hard_limit = min(DOCUMENT_PARSER_CPU_LIMIT + 1, cpu_hard_limit)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_hard_limit))


def _document_parser_worker(connection, parser_name: str, document_path: str):
    try:
        _set_document_parser_resource_limits()
        parser = {
            "pdf": check_pdf_accessibility,
            "docx": check_docx_accessibility,
        }[parser_name]
        result = json.dumps(parser(document_path), separators=(",", ":"))
        if len(result.encode("utf-8")) > DOCUMENT_PARSER_RESULT_LIMIT:
            raise RuntimeError("Document parser result exceeds its size limit")
        connection.send((True, result))
    except Exception:
        connection.send((False, None))
    finally:
        connection.close()


def _run_document_parser(parser_name: str, document_path: str) -> dict:
    """Run document parsing outside the web worker with bounded resources."""
    context = multiprocessing.get_context("spawn")
    parent_connection, child_connection = context.Pipe(duplex=False)
    process = context.Process(
        target=_document_parser_worker,
        args=(child_connection, parser_name, document_path),
    )
    started = False
    try:
        process.start()
        started = True
        child_connection.close()
        if not parent_connection.poll(DOCUMENT_PARSER_TIMEOUT):
            process.terminate()
            process.join()
            raise RuntimeError("Document parsing exceeded its resource limits")
        try:
            succeeded, result = parent_connection.recv()
        except EOFError as exc:
            raise RuntimeError("Document parsing exceeded its resource limits") from exc
        process.join(timeout=1)
        if process.is_alive():
            process.terminate()
            process.join()
        if not succeeded:
            raise RuntimeError("Document parsing exceeded its resource limits")
        return json.loads(result)
    finally:
        parent_connection.close()
        child_connection.close()
        if started and process.is_alive():
            process.terminate()
            process.join()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def _normalise_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _audit_error_message(exc: Exception) -> str:
    if isinstance(exc, PlaywrightTimeoutError):
        return "The page took too long to load."
    if isinstance(exc, (fitz.FileDataError, ValueError)):
        return "The provided file or page could not be processed."
    if isinstance(exc, OSError):
        return "A required file or resource could not be accessed."
    if isinstance(exc, RuntimeError):
        return "The browser could not complete the audit."
    return "The audit could not be completed due to an unexpected error."


def _log_exception_details(message: str, exc: Exception, audit_id: int | None = None) -> None:
    request_id = getattr(g, "security_request_id", None) if has_request_context() else None
    app.logger.error(
        "%s (audit_id=%s, request_id=%s, exception_type=%s)",
        message,
        audit_id,
        request_id,
        type(exc).__name__,
        exc_info=(type(exc), exc, exc.__traceback__),
    )


def _save_audit(target: str, audit_type: str, results: dict | None, error: str | None, 
                parent_audit_id: int | None = None, rerun_number: int = 0) -> Audit:
    """Persist an audit to the database and return the model instance."""
    audit = Audit(
        target=target,
        audit_type=audit_type,
        owner=app.config["AUDITOR_USERNAME"],
        parent_audit_id=parent_audit_id,
        rerun_number=rerun_number,
    )
    if error:
        audit.status = "error"
        audit.error_message = error
    else:
        violations = results.get("violations", [])
        passes = results.get("passes", [])
        incomplete = results.get("incomplete", [])
        inapplicable = results.get("inapplicable", [])
        audit.status = "success"
        audit.violations_count = len(violations)
        audit.passes_count = len(passes)
        audit.incomplete_count = len(incomplete)
        audit.inapplicable_count = len(inapplicable)
        audit.score = _compute_score(violations, passes, incomplete)
        audit.results_json = json.dumps(results)

    db.session.add(audit)
    db.session.commit()
    return audit


class MarkdownResponseTooLarge(ValueError):
    pass


async def _fetch_markdown(url: str) -> str:
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/plain, */*",
    }
    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"https://r.jina.ai/{url}", headers=headers) as response:
            response.raise_for_status()
            content = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                content.extend(chunk)
                if len(content) > 4 * 1024 * 1024:
                    raise MarkdownResponseTooLarge("Jina AI Reader response is too large.")
            return content.decode(response.charset or "utf-8", errors="replace")


def convert_to_markdown(url: str, audit_id: int | None = None) -> dict:
    """Convert a URL to markdown using Jina AI Reader API.
    
    Returns a dict with 'markdown' content and 'error' if any.
    """
    try:
        markdown = asyncio.run(_fetch_markdown(url))
        # Check if we got content
        if not markdown or len(markdown.strip()) == 0:
            return {
                "markdown": None,
                "error": "Jina AI Reader returned empty content. The URL may be inaccessible or blocked."
            }
        
        return {
            "markdown": markdown,
            "error": None
        }
    except asyncio.TimeoutError as exc:
        _log_exception_details("Markdown conversion timed out", exc, audit_id)
        return {
            "markdown": None,
            "error": "Request timed out. The page may be too large or slow to respond."
        }
    except aiohttp.ClientResponseError as exc:
        _log_exception_details("Markdown conversion returned an HTTP error", exc, audit_id)
        return {
            "markdown": None,
            "error": "The page returned an error and could not be converted."
        }
    except aiohttp.ClientError as exc:
        _log_exception_details("Markdown conversion request failed", exc, audit_id)
        return {
            "markdown": None,
            "error": "Unable to retrieve the page for conversion."
        }
    except MarkdownResponseTooLarge as exc:
        _log_exception_details("Markdown conversion response too large", exc, audit_id)
        return {
            "markdown": None,
            "error": "Jina AI Reader response is too large."
        }
    except Exception as exc:
        _log_exception_details("Markdown conversion failed", exc, audit_id)
        return {
            "markdown": None,
            "error": "An unexpected error occurred while converting the page."
        }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.route("/", methods=["GET"])
def index():
    audits = (
        Audit.query.filter_by(owner=g.audit_owner)
        .order_by(Audit.created_at.desc())
        .limit(50)
        .all()
    )
    return render_template("index.html", audits=audits)


@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint for Docker and monitoring."""
    return {"status": "healthy", "service": "accessibility-auditor"}, 200


def _owned_audit_or_404(audit_id: int) -> Audit:
    return db.first_or_404(
        db.select(Audit).filter_by(id=audit_id, owner=g.audit_owner)
    )


@app.route("/audit/url", methods=["POST"])
@limited_work
def audit_url():
    url = request.form.get("url", "").strip()
    if not url:
        g.security_outcome = "rejected"
        flash("Please enter a URL.", "warning")
        return redirect(url_for("index"))

    url = _normalise_url(url)

    try:
        results = check_url_accessibility(url)
        audit = _save_audit(url, "url", results, None)
    except (RuntimeError, PlaywrightTimeoutError, OSError, ValueError) as exc:
        g.security_outcome = "error"
        error_message = _audit_error_message(exc)
        audit = _save_audit(url, "url", None, error_message)
        _log_exception_details("URL audit failed", exc, audit.id)
        flash(error_message, "danger")
        return redirect(url_for("index"))

    return redirect(url_for("audit_detail", audit_id=audit.id))


@app.route("/audit/file", methods=["POST"])
@limited_work
def audit_file():
    if "file" not in request.files:
        g.security_outcome = "rejected"
        flash("No file part in the request.", "warning")
        return redirect(url_for("index"))

    uploaded_file = request.files["file"]
    if not uploaded_file or uploaded_file.filename == "":
        g.security_outcome = "rejected"
        flash("No file selected.", "warning")
        return redirect(url_for("index"))

    if not allowed_file(uploaded_file.filename):
        g.security_outcome = "rejected"
        flash("Unsupported file type. Please upload a PDF, HTML, or Word document.", "warning")
        return redirect(url_for("index"))

    filename = secure_filename(uploaded_file.filename)
    ext = filename.rsplit(".", 1)[1].lower()
    if ext == "pdf":
        audit_type = "pdf"
    elif ext == "docx":
        audit_type = "docx"
    else:  # html / htm
        audit_type = "html"
    fd, tmp_path = tempfile.mkstemp(dir=app.config["UPLOAD_FOLDER"], suffix=f".{ext}")
    os.close(fd)

    try:
        uploaded_file.save(tmp_path)
        if ext == "pdf":
            results = _run_document_parser("pdf", tmp_path)
        elif ext == "docx":
            results = _run_document_parser("docx", tmp_path)
        else:  # html / htm
            with open(tmp_path, encoding="utf-8", errors="replace") as fh:
                html_content = fh.read()
            results = check_html_accessibility(html_content, filename)

        audit = _save_audit(filename, audit_type, results, None)
    except (RuntimeError, PlaywrightTimeoutError, OSError, ValueError, fitz.FileDataError, Exception) as exc:
        g.security_outcome = "error"
        error_message = _audit_error_message(exc)
        audit = _save_audit(filename, audit_type, None, error_message)
        _log_exception_details("File audit failed", exc, audit.id)
        flash(error_message, "danger")
        return redirect(url_for("index"))
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return redirect(url_for("audit_detail", audit_id=audit.id))


@app.route("/audit/<int:audit_id>")
def audit_detail(audit_id: int):
    audit = _owned_audit_or_404(audit_id)
    results = audit.results()
    history = audit.get_audit_history()
    return render_template("audit_detail.html", audit=audit, results=results, history=history)


@app.route("/audit/<int:audit_id>/rerun", methods=["POST"])
@limited_work
def rerun_audit(audit_id: int):
    """Rerun an audit with the same target and type, linking to the original."""
    original_audit = _owned_audit_or_404(audit_id)
    
    # Get the root audit to maintain a single chain
    root_audit = original_audit.get_root_audit()
    
    # Calculate the next rerun number
    existing_reruns = Audit.query.filter_by(
        parent_audit_id=root_audit.id, owner=g.audit_owner
    ).count()
    next_rerun_number = existing_reruns + 1
    
    # Rerun based on audit type
    try:
        if original_audit.audit_type == "url":
            url = _normalise_url(original_audit.target)
            results = check_url_accessibility(url)
            new_audit = _save_audit(
                url, 
                "url", 
                results, 
                None,
                parent_audit_id=root_audit.id,
                rerun_number=next_rerun_number
            )
        elif original_audit.audit_type == "pdf":
            g.security_outcome = "rejected"
            flash("PDF re-auditing requires re-uploading the file.", "warning")
            return redirect(url_for("audit_detail", audit_id=audit_id))
        elif original_audit.audit_type == "docx":
            g.security_outcome = "rejected"
            flash("Word document re-auditing requires re-uploading the file.", "warning")
            return redirect(url_for("audit_detail", audit_id=audit_id))
        elif original_audit.audit_type == "html":
            g.security_outcome = "rejected"
            flash("HTML file re-auditing requires re-uploading the file.", "warning")
            return redirect(url_for("audit_detail", audit_id=audit_id))
        else:
            g.security_outcome = "rejected"
            flash(f"Cannot rerun audit of type {original_audit.audit_type}.", "danger")
            return redirect(url_for("audit_detail", audit_id=audit_id))
        
        flash(f"Audit rerun completed successfully! (Run #{next_rerun_number})", "success")
        return redirect(url_for("audit_detail", audit_id=new_audit.id))
    
    except (RuntimeError, PlaywrightTimeoutError, OSError, ValueError) as exc:
        g.security_outcome = "error"
        error_message = _audit_error_message(exc)
        new_audit = _save_audit(
            original_audit.target,
            original_audit.audit_type,
            None,
            error_message,
            parent_audit_id=root_audit.id,
            rerun_number=next_rerun_number
        )
        _log_exception_details("Audit rerun failed", exc, new_audit.id)
        flash(error_message, "danger")
        return redirect(url_for("audit_detail", audit_id=new_audit.id))


@app.route("/convert/url", methods=["POST"])
@limited_work
def convert_url_to_markdown():
    """Convert a URL to markdown using Jina AI Reader."""
    url = request.form.get("url", "").strip()
    
    if not url:
        g.security_outcome = "rejected"
        flash("Please enter a URL to convert.", "warning")
        return redirect(url_for("index"))

    if request.form.get("consent_jina") != "yes":
        g.security_outcome = "rejected"
        flash("Please agree to send the URL to Jina AI Reader before converting.", "warning")
        return redirect(url_for("index"))

    url = _normalise_url(url)
    result = convert_to_markdown(url)
    
    if result["error"]:
        g.security_outcome = "error"
        flash("Unable to convert this page to Markdown. Please try again.", "danger")
        return redirect(url_for("index"))
    
    return render_template("markdown_viewer.html", url=url, markdown=result["markdown"])


@app.route("/audit/<int:audit_id>/convert-markdown", methods=["POST"])
@limited_work
def convert_audit_to_markdown(audit_id: int):
    """Convert an audited URL to markdown."""
    audit = _owned_audit_or_404(audit_id)
    
    if audit.audit_type != "url":
        g.security_outcome = "rejected"
        flash("Only URL audits can be converted to markdown.", "warning")
        return redirect(url_for("audit_detail", audit_id=audit_id))
    if request.form.get("consent_jina") != "yes":
        g.security_outcome = "rejected"
        flash("Please agree to send the URL to Jina AI Reader before converting.", "warning")
        return redirect(url_for("audit_detail", audit_id=audit_id))

    result = convert_to_markdown(audit.target, audit_id=audit.id)
    
    if result["error"]:
        g.security_outcome = "error"
        flash("Unable to convert this page to Markdown. Please try again.", "danger")
        return redirect(url_for("audit_detail", audit_id=audit_id))
    
    return render_template("markdown_viewer.html", url=audit.target, markdown=result["markdown"], audit_id=audit_id)


@app.route("/audit/<int:audit_id>/delete", methods=["POST"])
def delete_audit(audit_id: int):
    audit = _owned_audit_or_404(audit_id)
    db.session.delete(audit)
    db.session.commit()
    flash("Audit deleted.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# App Entry Point
# ---------------------------------------------------------------------------


with app.app_context():
    db.create_all()
    audit_columns = {column["name"] for column in inspect(db.engine).get_columns("audits")}
    if "owner" not in audit_columns:
        with db.engine.begin() as connection:
            connection.execute(text("ALTER TABLE audits ADD COLUMN owner VARCHAR(255)"))
    with db.engine.begin() as connection:
        connection.execute(
            text("UPDATE audits SET owner = :owner WHERE owner IS NULL"),
            {"owner": app.config["AUDITOR_USERNAME"]},
        )

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode, host=os.environ.get("HOST", "127.0.0.1"), port=5000)
