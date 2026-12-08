"""Tests for the Flask Accessibility Auditor application."""

import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from unittest.mock import MagicMock, patch

import aiohttp
import pytest
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

# Ensure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
os.environ.setdefault("AUDITOR_USERNAME", "test-admin")
os.environ.setdefault("AUDITOR_PASSWORD", secrets.token_urlsafe(32))

from app import (
    Audit,
    DOCUMENT_PARSER_MEMORY_LIMIT,
    _run_document_parser,
    _set_document_parser_resource_limits,
    _compute_score,
    _normalise_url,
    _validate_public_http_url,
    allowed_file,
    app,
    check_html_accessibility,
    check_url_accessibility,
    db,
)
import app as app_module


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Create a test client with an in-memory database."""
    app.config["TESTING"] = True
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["WTF_CSRF_ENABLED"] = False
    app.config["LIMIT_DIRECTORY"] = str(tmp_path)
    app.config["RATE_LIMIT"] = 10
    app.config["RATE_WINDOW"] = 60
    monkeypatch.setitem(app.config, "AUDIT_LOG_PATH", str(tmp_path / "security-events.jsonl"))

    with app.app_context():
        db.create_all()
        with app.test_client() as client:
            credentials = b64encode(
                f"{app.config['AUDITOR_USERNAME']}:{app.config['AUDITOR_PASSWORD']}".encode()
            ).decode()
            client.environ_base["HTTP_AUTHORIZATION"] = f"Basic {credentials}"
            yield client
        db.drop_all()


@pytest.fixture
def sample_audit(client):
    """Insert a sample successful audit row and return it."""
    with app.app_context():
        results = {
            "violations": [
                {
                    "id": "color-contrast",
                    "impact": "serious",
                    "description": "Insufficient color contrast",
                    "help": "Fix color contrast",
                    "helpUrl": "https://dequeuniversity.com/rules/axe/4.x/color-contrast",
                    "tags": ["wcag2aa"],
                    "nodes": [{"html": "<p>text</p>", "target": ["p"], "failureSummary": "Fix contrast"}],
                }
            ],
            "passes": [
                {
                    "id": "html-has-lang",
                    "impact": None,
                    "description": "HTML has lang attribute",
                    "help": "lang attribute",
                    "helpUrl": "https://dequeuniversity.com/rules/axe/4.x/html-has-lang",
                    "tags": ["wcag2a"],
                    "nodes": [],
                }
            ],
            "incomplete": [],
            "inapplicable": [],
        }
        audit = Audit(
            target="https://example.com",
            audit_type="url",
            violations_count=1,
            passes_count=1,
            incomplete_count=0,
            inapplicable_count=0,
            score=50.0,
            results_json=json.dumps(results),
            status="success",
        )
        db.session.add(audit)
        db.session.commit()
        audit_id = audit.id
    return audit_id


# ---------------------------------------------------------------------------
# Helper / Utility Tests
# ---------------------------------------------------------------------------


class TestSecretKey:
    @pytest.mark.parametrize(
        "key",
        [None, "", "dev-secret-change-in-production", "dev-secret-key-change-in-production"],
    )
    def test_missing_or_known_key_prevents_startup(self, key):
        env = os.environ.copy()
        if key is None:
            env.pop("SECRET_KEY", None)
        else:
            env["SECRET_KEY"] = key
        result = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "SECRET_KEY must be set to a secure, unique value" in result.stderr

    def test_configured_key_is_used(self):
        env = os.environ.copy()
        env["SECRET_KEY"] = secrets.token_hex(32)
        env["AUDITOR_USERNAME"] = "test-admin"
        env["AUDITOR_PASSWORD"] = secrets.token_urlsafe(32)
        result = subprocess.run(
            [sys.executable, "-c", "import os; from app import app; assert app.secret_key == os.environ['SECRET_KEY']"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr


class TestAuthenticationConfiguration:
    def test_application_fails_closed_without_authentication_credentials(self):
        env = os.environ.copy()
        env["SECRET_KEY"] = secrets.token_hex(32)
        env.pop("AUDITOR_USERNAME", None)
        env.pop("AUDITOR_PASSWORD", None)
        result = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "AUDITOR_USERNAME and an AUDITOR_PASSWORD" in result.stderr


class TestHelpers:
    def test_normalise_url_adds_https(self):
        assert _normalise_url("example.com") == "https://example.com"

    def test_normalise_url_keeps_https(self):
        assert _normalise_url("https://example.com") == "https://example.com"

    def test_normalise_url_keeps_http(self):
        assert _normalise_url("http://example.com") == "http://example.com"

    def test_normalise_url_strips_whitespace(self):
        assert _normalise_url("  example.com  ") == "https://example.com"

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1",
            "http://8.8.8.8",
            "http://10.0.0.1",
            "http://169.254.169.254",
            "http://[::1]",
            "http://[fe80::1]",
            "file:///etc/passwd",
            "ftp://example.com",
        ],
    )
    def test_validate_public_http_url_rejects_unsafe_urls(self, url):
        with pytest.raises(ValueError):
            _validate_public_http_url(url)

    @patch("app.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 443))])
    def test_validate_public_http_url_accepts_public_hosts(self, _mock_getaddrinfo):
        _validate_public_http_url("https://example.com")

    @patch(
        "app.socket.getaddrinfo",
        return_value=[
            (2, 1, 6, "", ("8.8.8.8", 443)),
            (2, 1, 6, "", ("10.0.0.1", 443)),
        ],
    )
    def test_validate_public_http_url_rejects_mixed_public_and_private_dns(
        self, _mock_getaddrinfo
    ):
        with pytest.raises(ValueError):
            _validate_public_http_url("https://mixed.example")

    def test_allowed_file_pdf(self):
        assert allowed_file("report.pdf") is True

    def test_allowed_file_html(self):
        assert allowed_file("page.html") is True

    def test_allowed_file_htm(self):
        assert allowed_file("page.htm") is True

    def test_allowed_file_txt_rejected(self):
        assert allowed_file("notes.txt") is False

    def test_allowed_file_no_extension(self):
        assert allowed_file("noextension") is False

    def test_compute_score_no_violations(self):
        score = _compute_score([], [{"id": "test"}] * 5, [])
        assert score == 100.0

    def test_compute_score_all_violations(self):
        violations = [{"id": f"v{i}", "impact": "serious"} for i in range(5)]
        score = _compute_score(violations, [], [])
        assert score == 0.0

    def test_compute_score_mixed(self):
        violations = [{"id": "v1", "impact": "serious"}]
        passes = [{"id": "p1"}] * 3
        score = _compute_score(violations, passes, [])
        assert 0 < score < 100

    def test_compute_score_empty(self):
        score = _compute_score([], [], [])
        assert score == 100.0


class TestBrowserSandbox:
    @pytest.mark.parametrize(
        ("checker", "args"),
        [
            (check_html_accessibility, ("<html></html>", "test.html")),
            (check_url_accessibility, ("https://example.com",)),
        ],
    )
    @patch("app._load_axe_script", return_value="axe")
    @patch("app.sync_playwright")
    def test_chromium_sandbox_enabled(self, mock_playwright, _mock_axe, checker, args):
        browser = mock_playwright.return_value.__enter__.return_value.chromium.launch.return_value
        page = browser.new_page.return_value
        context = browser.new_context.return_value
        context.new_page.return_value = page
        page.evaluate.side_effect = [
            None,
            {"violations": [], "passes": [], "incomplete": [], "inapplicable": []},
        ]

        checker(*args)

        mock_playwright.return_value.__enter__.return_value.chromium.launch.assert_called_once_with(
            headless=True, chromium_sandbox=True
        )

    @patch("app._load_axe_script", return_value="axe")
    @patch("app.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 443))])
    @patch("app.sync_playwright")
    def test_url_audit_guards_http_and_websocket_requests(
        self, mock_playwright, _mock_getaddrinfo, _mock_axe
    ):
        browser = mock_playwright.return_value.__enter__.return_value.chromium.launch.return_value
        page = browser.new_context.return_value.new_page.return_value
        page.evaluate.side_effect = [
            None,
            {"violations": [], "passes": [], "incomplete": [], "inapplicable": []},
        ]

        check_url_accessibility("https://example.com")

        context = browser.new_context.return_value
        _, request_handler = context.route.call_args.args
        blocked_request = MagicMock()
        blocked_request.request.url = "http://127.0.0.1/"
        request_handler(blocked_request)
        blocked_request.abort.assert_called_once()

        allowed_request = MagicMock()
        allowed_request.request.url = "https://example.com/resource"
        request_handler(allowed_request)
        allowed_request.continue_.assert_called_once()

        _, websocket_handler = context.route_web_socket.call_args.args
        blocked_websocket = MagicMock()
        blocked_websocket.url = "ws://[::1]/"
        websocket_handler(blocked_websocket)
        blocked_websocket.close.assert_called_once()

        allowed_websocket = MagicMock()
        allowed_websocket.url = "wss://example.com/socket"
        websocket_handler(allowed_websocket)
        allowed_websocket.connect_to_server.assert_called_once()

    @patch("app.sync_playwright")
    def test_url_audit_rejects_private_initial_destination_before_launch(
        self, mock_playwright
    ):
        with pytest.raises(ValueError):
            check_url_accessibility("http://127.0.0.1")

        mock_playwright.assert_not_called()

    @patch("app._load_axe_script", return_value="axe")
    @patch("app.sync_playwright")
    def test_uploaded_html_cannot_make_network_requests(self, mock_playwright, _mock_axe):
        browser = mock_playwright.return_value.__enter__.return_value.chromium.launch.return_value
        page = browser.new_page.return_value
        page.evaluate.side_effect = [
            None,
            {"violations": [], "passes": [], "incomplete": [], "inapplicable": []},
        ]

        check_html_accessibility("<html></html>", "test.html")

        pattern, handler = page.route.call_args.args
        route = MagicMock()
        handler(route)
        assert pattern == "**/*"
        route.abort.assert_called_once_with()


# ---------------------------------------------------------------------------
# Route Tests
# ---------------------------------------------------------------------------

class TestSecurityEvents:
    @pytest.mark.parametrize(
        "route,data",
        [
            ("/audit/url", {"url": "https://example.com/private?token=secret"}),
            ("/audit/file", {"file": (BytesIO(b"private file contents"), "private.html")}),
            ("/audit/{id}/rerun", {}),
            ("/convert/url", {"url": "https://example.com/private?token=secret", "consent_jina": "yes"}),
            ("/audit/{id}/convert-markdown", {"consent_jina": "yes"}),
            ("/audit/{id}/delete", {}),
        ],
    )
    @patch("app.convert_to_markdown", return_value={"markdown": "ok", "error": None})
    @patch("app.check_html_accessibility", return_value={"violations": [], "passes": [], "incomplete": [], "inapplicable": []})
    @patch("app.check_url_accessibility", return_value={"violations": [], "passes": [], "incomplete": [], "inapplicable": []})
    def test_action_is_logged_without_sensitive_data(
        self, mock_url, mock_html, mock_convert, client, sample_audit, route, data
    ):
        response = client.post(
            route.format(id=sample_audit), data=data,
            environ_overrides={"REMOTE_ADDR": "192.0.2.5", "HTTP_X_FORWARDED_FOR": "198.51.100.1"},
        )
        assert response.status_code in (200, 302)
        with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log:
            lines = log.readlines()
        attempt, result = [json.loads(line) for line in lines]
        assert [attempt["event"], result["event"]] == ["action_attempt", "action_result"]
        assert attempt["request_id"] == result["request_id"]
        assert attempt["source_ip"] == "192.0.2.5"
        assert attempt["route"] == route.replace("{id}", "<int:audit_id>")
        assert attempt["params"] == ({"audit_id": sample_audit} if "{id}" in route else {})
        assert attempt["timestamp"].endswith("+00:00")
        assert result["outcome"] == "completed"
        assert result["status"] == response.status_code
        assert "secret" not in "".join(lines)
        assert "private" not in "".join(lines)

    @patch("app.check_url_accessibility", side_effect=RuntimeError("secret error"))
    def test_failed_and_rejected_actions_are_recorded(self, mock_check, client):
        client.post("/audit/url", data={"url": ""})
        client.post("/audit/url", data={"url": "https://example.com"})
        client.post("/audit/999999/delete")
        client.get("/unknown?token=secret")
        with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log:
            lines = log.readlines()
        events = [json.loads(line) for line in lines]
        assert [event.get("outcome") for event in events if event["event"] == "action_result"] == [
            "rejected", "error", "rejected"
        ]
        assert events[-1]["event"] == "request_error"
        assert events[-1]["status"] == 404
        assert "secret" not in "".join(lines)

    @patch("app._write_security_event", return_value=False)
    def test_unavailable_log_blocks_deletion(self, mock_log, client, sample_audit):
        assert client.post(f"/audit/{sample_audit}/delete").status_code == 503
        with app.app_context():
            assert db.session.get(Audit, sample_audit) is not None

    def test_log_file_error_blocks_deletion(self, client, sample_audit, tmp_path):
        app.config["AUDIT_LOG_PATH"] = str(tmp_path)
        assert client.post(f"/audit/{sample_audit}/delete").status_code == 503
        with app.app_context():
            assert db.session.get(Audit, sample_audit) is not None

    @patch("app.convert_to_markdown", return_value={"markdown": None, "error": "private error"})
    def test_conversion_error_is_recorded(self, mock_convert, client):
        response = client.post(
            "/convert/url", data={"url": "https://example.com", "consent_jina": "yes"},
            follow_redirects=True
        )
        assert b"Unable to convert this page to Markdown. Please try again." in response.data
        assert b"private error" not in response.data
        with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log:
            lines = log.readlines()
        assert json.loads(lines[-1])["outcome"] == "error"
        assert "private error" not in "".join(lines)

    @patch("app._fetch_markdown", side_effect=aiohttp.ClientConnectionError("private resolver detail"))
    def test_conversion_exception_is_logged_with_audit_id_but_not_flashed(
        self, mock_get, client, sample_audit, caplog
    ):
        response = client.post(
            f"/audit/{sample_audit}/convert-markdown", data={"consent_jina": "yes"},
            follow_redirects=True
        )
        assert b"Unable to convert this page to Markdown. Please try again." in response.data
        assert b"private resolver detail" not in response.data
        assert f"audit_id={sample_audit}" in caplog.text
        assert "private resolver detail" in caplog.text

    @patch("app.check_url_accessibility", side_effect=Exception("unexpected"))
    def test_unhandled_error_is_recorded(self, mock_check, client, monkeypatch):
        monkeypatch.setitem(app.config, "TESTING", False)
        assert client.post("/audit/url", data={"url": "https://example.com"}).status_code == 500
        with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log:
            events = [json.loads(line) for line in log]
        assert events[-1]["event"] == "action_result"
        assert events[-1]["outcome"] == "error"
        assert events[-1]["status"] == 500


class TestRequestLimits:
    @pytest.mark.parametrize("route", [
        "/audit/url",
        "/audit/file",
        "/audit/1/rerun",
        "/convert/url",
        "/audit/1/convert-markdown",
    ])
    def test_expensive_routes_reject_when_another_process_is_busy(self, client, route):
        path = os.path.join(app.config["LIMIT_DIRECTORY"], "work.sqlite3")
        process = subprocess.Popen(
            [sys.executable, "-u", "-c",
             "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
             "c.execute('BEGIN EXCLUSIVE'); print('ready'); sys.stdin.read()",
             path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )
        try:
            assert process.stdout.readline() == b"ready\n"
            response = client.post(route)
            assert response.status_code == 503
            assert response.headers["Retry-After"] == "5"
            assert client.get("/health").status_code == 200
        finally:
            process.stdin.close()
            process.wait(timeout=5)
            process.stdout.close()

    def test_rate_limit_shared_across_routes_and_ips(self, client):
        app.config["RATE_LIMIT"] = 2
        for route in ("/audit/url", "/convert/url"):
            assert client.post(route, environ_base={"REMOTE_ADDR": "192.0.2.1"}).status_code == 302
        response = client.post("/audit/file", environ_base={"REMOTE_ADDR": "192.0.2.1"})
        assert response.status_code == 429
        assert int(response.headers["Retry-After"]) > 0
        assert client.post("/audit/url", environ_base={"REMOTE_ADDR": "192.0.2.2"}).status_code == 302
        assert client.get("/health", environ_base={"REMOTE_ADDR": "192.0.2.1"}).status_code == 200
        with patch("app.time.time", return_value=time.time() + 61):
            assert client.post("/audit/url", environ_base={"REMOTE_ADDR": "192.0.2.1"}).status_code == 302

    @patch("app.check_url_accessibility", side_effect=RuntimeError("failed"))
    def test_work_lock_released_after_failure(self, mock_check, client):
        assert client.post("/audit/url", data={"url": "example.com"}).status_code == 302
        with sqlite3.connect(os.path.join(app.config["LIMIT_DIRECTORY"], "work.sqlite3"), timeout=0) as conn:
            conn.execute("BEGIN EXCLUSIVE")

    @patch("app.check_url_accessibility", side_effect=ValueError("test"))
    def test_forwarded_header_does_not_bypass_limit(self, mock_check, client):
        app.config["RATE_LIMIT"] = 1
        assert client.post("/audit/url", headers={"X-Forwarded-For": "192.0.2.1"}).status_code == 302
        assert client.post("/audit/url", headers={"X-Forwarded-For": "192.0.2.2"}).status_code == 429


class TestMarkdownFetch:
    @pytest.fixture
    def reader_server(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/error":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.end_headers()
                try:
                    if self.path == "/slow":
                        for _ in range(20):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.05)
                    elif self.path == "/large":
                        self.wfile.write(b"x" * (4 * 1024 * 1024 + 1))
                    else:
                        self.wfile.write(b"# Example")
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()
        server.server_close()
        thread.join()

    @pytest.mark.parametrize("path, expected", [
        ("/ok", "# Example"),
        ("/error", "The page returned an error"),
        ("/large", "response is too large"),
        ("/slow", "Request timed out"),
    ])
    def test_fetch_responses_and_total_timeout(self, reader_server, path, expected):
        from app import convert_to_markdown

        original_get = aiohttp.ClientSession.get
        original_timeout = aiohttp.ClientTimeout

        def local_get(session, url, **kwargs):
            return original_get(session, reader_server + path, **kwargs)

        with patch("aiohttp.ClientSession.get", local_get), \
             patch("aiohttp.ClientTimeout", side_effect=lambda **kwargs: original_timeout(total=0.2)):
            result = convert_to_markdown("https://example.com")
        assert expected in (result["markdown"] or result["error"])


class TestMarkdownConsent:
    @pytest.mark.parametrize("audit_route", [False, True])
    @patch("app.convert_to_markdown", return_value={"markdown": "ok", "error": None})
    def test_conversion_requires_consent_and_csrf(
        self, mock_convert, client, sample_audit, monkeypatch, audit_route
    ):
        monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
        path = f"/audit/{sample_audit}" if audit_route else "/"
        action = f"/audit/{sample_audit}/convert-markdown" if audit_route else "/convert/url"
        soup = BeautifulSoup(client.get(path).data, "html.parser")
        form = soup.find("form", action=action)
        token = form.find("input", attrs={"name": "csrf_token"})["value"]
        data = {"url": "https://example.com", "consent_jina": "yes"}
        assert client.post(action, data=data).status_code == 400
        mock_convert.assert_not_called()
        data["csrf_token"] = token
        assert client.post(action, data=data).status_code == 200
        mock_convert.assert_called_once()

    @pytest.mark.parametrize("audit_route", [False, True])
    def test_form_discloses_third_party_and_requires_consent(self, client, sample_audit, audit_route):
        path = f"/audit/{sample_audit}" if audit_route else "/"
        action = f"/audit/{sample_audit}/convert-markdown" if audit_route else "/convert/url"
        soup = BeautifulSoup(client.get(path).data, "html.parser")
        form = soup.find("form", action=action)
        checkbox = form.find("input", attrs={"name": "consent_jina"})
        assert checkbox["type"] == "checkbox"
        assert checkbox["value"] == "yes"
        assert checkbox.has_attr("required")
        assert not checkbox.has_attr("checked")
        label = form.find("label", attrs={"for": checkbox["id"]}).get_text(" ", strip=True)
        assert "third-party Jina AI Reader (r.jina.ai)" in label
        assert "full URL" in label
        assert "internal hostnames" in label
        assert "query parameters or credentials" in label
        assert "own network" in label

    @pytest.mark.parametrize("audit_route", [False, True])
    @pytest.mark.parametrize("consent", [None, "", "no"])
    @patch("app.convert_to_markdown")
    def test_missing_or_invalid_consent_never_converts(
        self, mock_convert, client, sample_audit, audit_route, consent
    ):
        with app.app_context():
            db.session.get(Audit, sample_audit).target = "https://internal.example/private"
            db.session.commit()
        path = f"/audit/{sample_audit}/convert-markdown" if audit_route else "/convert/url"
        data = {"url": "https://internal.example/private"}
        if consent is not None:
            data["consent_jina"] = consent
        response = client.post(path, data=data, follow_redirects=True)
        assert response.status_code == 200
        assert b"Please agree to send the URL to Jina AI Reader" in response.data
        mock_convert.assert_not_called()
        with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as log:
            assert json.loads(log.readlines()[-1])["outcome"] == "rejected"

    @pytest.mark.parametrize("audit_route", [False, True])
    @patch("app.convert_to_markdown", return_value={"markdown": "ok", "error": None})
    def test_consent_converts_full_internal_url(self, mock_convert, client, sample_audit, audit_route):
        target = "https://internal.example/private?key=value"
        with app.app_context():
            db.session.get(Audit, sample_audit).target = target
            db.session.commit()
        path = f"/audit/{sample_audit}/convert-markdown" if audit_route else "/convert/url"
        response = client.post(path, data={"url": target, "consent_jina": "yes"})
        assert response.status_code == 200
        if audit_route:
            mock_convert.assert_called_once_with(target, audit_id=sample_audit)
        else:
            mock_convert.assert_called_once_with(target)


class TestMarkdownViewer:
    @pytest.mark.parametrize("audit_route", [False, True])
    @patch("app.convert_to_markdown")
    def test_viewer_uses_local_marked(self, mock_convert, client, sample_audit, audit_route):
        mock_convert.return_value = {"markdown": "# Example", "error": None}
        if audit_route:
            response = client.post(f"/audit/{sample_audit}/convert-markdown", data={"consent_jina": "yes"})
        else:
            response = client.post("/convert/url", data={"url": "https://example.com", "consent_jina": "yes"})

        assert response.status_code == 200
        scripts = BeautifulSoup(response.data, "html.parser").find_all("script", src=True)
        assert [script["src"] for script in scripts] == [
            "/static/js/main.js",
            "/static/js/marked.min.js",
            "/static/js/purify.min.js",
            "/static/js/markdown_viewer.js",
        ]
        asset = client.get(scripts[1]["src"])
        assert asset.status_code == 200
        assert b"marked v11.1.1" in asset.data
        assert b"# Example" in response.data
        assert response.headers["Content-Security-Policy"] == (
            "script-src 'self'; object-src 'none'; base-uri 'self'"
        )

    @pytest.mark.parametrize("audit_route", [False, True])
    @patch("app.convert_to_markdown")
    def test_preview_sanitizes_fetched_and_edited_markdown(
        self, mock_convert, client, sample_audit, audit_route
    ):
        mock_convert.return_value = {
            "markdown": (
                '# Safe heading\n\n**bold** and <kbd>Ctrl</kbd>\n\n'
                '<img src=x onerror="window.xss=1">\n\n'
                '[bad](javascript:alert(1))\n\n'
                '<svg onload="window.xss=2"></svg>'
            ),
            "error": None,
        }
        server = make_server("127.0.0.1", 0, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                executable = shutil.which("chromium") or shutil.which("chromium-browser")
                if not executable and not os.path.exists(playwright.chromium.executable_path):
                    pytest.skip("Chromium is not installed")
                browser = playwright.chromium.launch(
                    headless=True, executable_path=executable
                )
                try:
                    page = browser.new_context(
                        http_credentials={
                            "username": app.config["AUDITOR_USERNAME"],
                            "password": app.config["AUDITOR_PASSWORD"],
                        }
                    ).new_page()
                    page.goto(f"http://127.0.0.1:{server.server_port}/")
                    path = (
                        f"/audit/{sample_audit}/convert-markdown"
                        if audit_route else "/convert/url"
                    )
                    page.evaluate("""path => {
                        const form = document.createElement('form');
                        form.method = 'POST';
                        form.action = path;
                        const input = document.createElement('input');
                        input.name = 'url';
                        input.value = 'https://example.com';
                        form.appendChild(input);
                        const consent = document.createElement('input');
                        consent.name = 'consent_jina';
                        consent.value = 'yes';
                        form.appendChild(consent);
                        document.body.appendChild(form);
                        form.submit();
                    }""", path)
                    page.wait_for_selector("#markdown-preview h1", state="attached")
                    preview = page.locator("#markdown-preview")
                    assert preview.locator("h1").inner_text() == "Safe heading"
                    assert preview.locator("strong").inner_text() == "bold"
                    assert preview.locator("kbd").inner_text() == "Ctrl"
                    assert preview.locator("[onerror], [onload], a[href^='javascript:']").count() == 0
                    assert page.evaluate("window.xss") is None

                    page.get_by_role("button", name="Split View").click()
                    page.locator("#markdown-editor").fill(
                        '# Edited\n\n<img src=x onerror="window.xss=3">\n\n'
                        '[bad](javascript:alert(1))'
                    )
                    assert preview.locator("h1").inner_text() == "Edited"
                    assert preview.locator("[onerror], a[href^='javascript:']").count() == 0
                    page.evaluate("""() => {
                        const script = document.createElement('script');
                        script.textContent = 'window.inlineRan = true';
                        document.body.appendChild(script);
                    }""")
                    assert page.evaluate("window.inlineRan") is None
                    assert page.evaluate("window.xss") is None
                    page.get_by_role("button", name="Preview", exact=False).click()
                    assert page.locator("#preview-view").is_visible()
                    page.get_by_role("button", name="Edit", exact=False).click()
                    assert page.locator("#editor-view").is_visible()
                    page.evaluate("""() => {
                        navigator.clipboard.writeText = text => {
                            window.copiedText = text;
                            return Promise.resolve();
                        };
                    }""")
                    page.get_by_role("button", name="Copy").click()
                    assert page.evaluate("window.copiedText").startswith("# Edited")
                    with page.expect_download() as download:
                        page.get_by_role("button", name="Download").click()
                    assert download.value.suggested_filename == "example_com.md"

                    page.evaluate("""() => {
                        marked.parse = () => { throw new Error('<img src=x onerror=alert(1)>'); };
                    }""")
                    page.get_by_role("button", name="Preview", exact=False).click()
                    assert preview.locator("img").count() == 0
                    assert "<img src=x onerror=alert(1)>" in preview.inner_text()
                finally:
                    browser.close()
        finally:
            server.shutdown()
            thread.join()


class TestIndexRoute:
    def test_index_returns_200(self, client):
        response = client.get("/")
        assert response.status_code == 200

    def test_index_contains_form(self, client):
        data = client.get("/").data.decode()
        assert "Check a Website URL" in data
        assert "Check a File" in data

    def test_index_shows_audit_history(self, client, sample_audit):
        response = client.get("/")
        assert response.status_code == 200
        assert b"example.com" in response.data


class TestRequestSecurity:
    def test_application_requires_authentication_but_health_is_public(self, client):
        response = client.get("/", headers={"Authorization": "Basic d3Jvbmc6d3Jvbmc="})
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"].startswith("Basic ")
        assert client.get("/health", headers={"Authorization": ""}).status_code == 200

    def test_post_requires_valid_csrf_token(self, client, monkeypatch):
        monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
        response = client.get("/")
        token = BeautifulSoup(response.data, "html.parser").select_one(
            'form[action="/audit/url"] input[name="csrf_token"]'
        )["value"]

        rejected = client.post("/audit/url", data={"url": "https://example.com"})
        assert rejected.status_code == 400

        mock_results = {
            "violations": [],
            "passes": [],
            "incomplete": [],
            "inapplicable": [],
        }
        with patch("app.check_url_accessibility", return_value=mock_results):
            accepted = client.post(
                "/audit/url",
                data={"url": "https://example.com", "csrf_token": token},
            )
        assert accepted.status_code == 302

    def test_delete_requires_valid_csrf_token(self, client, sample_audit, monkeypatch):
        monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
        response = client.post(f"/audit/{sample_audit}/delete")
        assert response.status_code == 400

        with app.app_context():
            assert db.session.get(Audit, sample_audit) is not None

    def test_audits_are_scoped_to_the_configured_owner(self, client):
        with app.app_context():
            audit = Audit(
                target="private.example",
                audit_type="url",
                status="success",
                owner="another-operator",
            )
            db.session.add(audit)
            db.session.commit()
            audit_id = audit.id

        assert client.get("/").status_code == 200
        assert b"private.example" not in client.get("/").data
        assert client.get(f"/audit/{audit_id}").status_code == 404
        assert client.post(f"/audit/{audit_id}/delete").status_code == 404

        with app.app_context():
            assert db.session.get(Audit, audit_id) is not None


class TestAuditUrlRoute:
    def test_empty_url_redirects_with_flash(self, client):
        response = client.post("/audit/url", data={"url": ""})
        assert response.status_code == 302
        follow = client.post("/audit/url", data={"url": ""}, follow_redirects=True)
        assert b"Please enter a URL" in follow.data

    @patch("app.sync_playwright")
    def test_private_url_is_rejected_before_browser_launch(self, mock_playwright, client):
        response = client.post(
            "/audit/url",
            data={"url": "http://127.0.0.1"},
            follow_redirects=True,
        )

        assert response.status_code == 200
        mock_playwright.assert_not_called()
        with app.app_context():
            audit = Audit.query.first()
            assert audit.target == "http://127.0.0.1"
            assert audit.status == "error"

    @patch("app.check_url_accessibility")
    def test_valid_url_creates_audit(self, mock_check, client):
        mock_check.return_value = {
            "violations": [],
            "passes": [{"id": "html-has-lang", "impact": None, "tags": ["wcag2a"], "description": "ok", "helpUrl": "", "nodes": []}],
            "incomplete": [],
            "inapplicable": [],
        }
        response = client.post("/audit/url", data={"url": "https://example.com"})
        assert response.status_code == 302

        with app.app_context():
            audit = Audit.query.first()
            assert audit is not None
            assert audit.target == "https://example.com"
            assert audit.status == "success"

    @patch("app.check_url_accessibility")
    def test_url_check_error_creates_redacted_error_audit(self, mock_check, client, caplog):
        mock_check.side_effect = RuntimeError("private resolver detail")
        response = client.post(
            "/audit/url",
            data={"url": "https://broken.example"},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert b"The browser could not complete the audit." in response.data
        assert b"private resolver detail" not in response.data

        with app.app_context():
            audit = Audit.query.first()
            assert audit.status == "error"
            assert audit.error_message == "The browser could not complete the audit."
            audit_id = audit.id

        assert f"audit_id={audit_id}" in caplog.text
        assert "private resolver detail" in caplog.text

    @patch("app.check_url_accessibility")
    def test_url_without_scheme_is_normalised(self, mock_check, client):
        mock_check.return_value = {"violations": [], "passes": [], "incomplete": [], "inapplicable": []}
        client.post("/audit/url", data={"url": "example.com"})
        with app.app_context():
            audit = Audit.query.first()
            assert audit.target.startswith("https://")


class TestAuditFileRoute:
    def test_no_file_redirects_with_flash(self, client):
        response = client.post("/audit/file", follow_redirects=True)
        assert b"No file part" in response.data

    def test_unsupported_extension_rejected(self, client):
        data = {"file": (BytesIO(b"hello"), "notes.txt")}
        response = client.post(
            "/audit/file",
            data=data,
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert b"Unsupported file type" in response.data

    @patch("app.check_html_accessibility")
    def test_html_file_creates_audit(self, mock_check, client):
        mock_check.return_value = {
            "violations": [],
            "passes": [],
            "incomplete": [],
            "inapplicable": [],
        }
        html_content = b"<html><head><title>Test</title></head><body><h1>Hello</h1></body></html>"
        data = {"file": (BytesIO(html_content), "test.html")}
        response = client.post(
            "/audit/file",
            data=data,
            content_type="multipart/form-data",
        )
        assert response.status_code == 302
        with app.app_context():
            audit = Audit.query.first()
            assert audit is not None
            assert audit.audit_type == "html"

    @patch("app._run_document_parser")
    def test_pdf_file_creates_audit(self, mock_check, client):
        mock_check.return_value = {
            "violations": [
                {"id": "pdf-title", "impact": "serious", "description": "No title",
                 "help": "...", "helpUrl": "...", "tags": [], "nodes": []}
            ],
            "passes": [],
            "incomplete": [],
            "inapplicable": [],
        }
        # Minimal valid-looking file (actual PDF parsing mocked)
        data = {"file": (BytesIO(b"%PDF-1.4 fake content"), "report.pdf")}
        response = client.post(
            "/audit/file",
            data=data,
            content_type="multipart/form-data",
        )
        assert response.status_code == 302
        with app.app_context():
            audit = Audit.query.first()
            assert audit is not None
            assert audit.audit_type == "pdf"

    @patch("app.check_html_accessibility", side_effect=ValueError("private parser detail"))
    def test_file_error_creates_redacted_error_audit(self, mock_check, client, caplog):
        data = {"file": (BytesIO(b"<html></html>"), "private.html")}
        response = client.post(
            "/audit/file",
            data=data,
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert b"The provided file or page could not be processed." in response.data
        assert b"private parser detail" not in response.data

        with app.app_context():
            audit = Audit.query.first()
            assert audit.status == "error"
            assert audit.error_message == "The provided file or page could not be processed."
            audit_id = audit.id

        assert f"audit_id={audit_id}" in caplog.text
        assert "private parser detail" in caplog.text

    @patch("app._run_document_parser")
    def test_same_filename_uploads_use_distinct_temporary_files(self, mock_check, client):
        uploaded_files = []

        def capture_upload(parser_name, path):
            assert parser_name == "pdf"
            with open(path, "rb") as uploaded_file:
                uploaded_files.append((path, uploaded_file.read()))
            return {"violations": [], "passes": [], "incomplete": [], "inapplicable": []}

        mock_check.side_effect = capture_upload
        for content in (b"first upload", b"second upload"):
            data = {"file": (BytesIO(content), "report.pdf")}
            response = client.post(
                "/audit/file",
                data=data,
                content_type="multipart/form-data",
            )
            assert response.status_code == 302

        assert [content for _, content in uploaded_files] == [b"first upload", b"second upload"]
        paths = [path for path, _ in uploaded_files]
        assert paths[0] != paths[1]
        assert all(not os.path.exists(path) for path in paths)


class TestAuditDetailRoute:
    def test_detail_returns_200(self, client, sample_audit):
        response = client.get(f"/audit/{sample_audit}")
        assert response.status_code == 200

    def test_detail_shows_violations(self, client, sample_audit):
        response = client.get(f"/audit/{sample_audit}")
        assert b"color-contrast" in response.data
        assert b"Violations" in response.data

    def test_detail_shows_passes(self, client, sample_audit):
        response = client.get(f"/audit/{sample_audit}")
        assert b"html-has-lang" in response.data

    def test_detail_404_for_missing(self, client):
        response = client.get("/audit/99999")
        assert response.status_code == 404

    def test_detail_does_not_render_legacy_exception_text(self, client):
        with app.app_context():
            audit = Audit(
                target="https://example.com",
                audit_type="url",
                status="error",
                error_message="private resolver detail",
            )
            db.session.add(audit)
            db.session.commit()
            audit_id = audit.id

        response = client.get(f"/audit/{audit_id}")
        assert b"The audit could not be completed." in response.data
        assert b"private resolver detail" not in response.data


class TestRerunAuditRoute:
    @patch("app.sync_playwright")
    def test_rerun_rejects_private_stored_target_before_browser_launch(
        self, mock_playwright, client, sample_audit
    ):
        with app.app_context():
            audit = db.session.get(Audit, sample_audit)
            audit.target = "http://127.0.0.1"
            db.session.commit()

        response = client.post(
            f"/audit/{sample_audit}/rerun", follow_redirects=True
        )

        assert response.status_code == 200
        mock_playwright.assert_not_called()
        with app.app_context():
            rerun = Audit.query.filter_by(parent_audit_id=sample_audit).first()
            assert rerun.status == "error"

    @patch("app.check_url_accessibility", side_effect=RuntimeError("private resolver detail"))
    def test_rerun_failure_creates_redacted_error_audit(
        self, mock_check, client, sample_audit, caplog
    ):
        response = client.post(
            f"/audit/{sample_audit}/rerun", follow_redirects=True
        )
        assert b"The browser could not complete the audit." in response.data
        assert b"private resolver detail" not in response.data

        with app.app_context():
            audit = Audit.query.filter_by(parent_audit_id=sample_audit).first()
            assert audit.status == "error"
            assert audit.error_message == "The browser could not complete the audit."
            audit_id = audit.id

        assert f"audit_id={audit_id}" in caplog.text
        assert "private resolver detail" in caplog.text


class TestDeleteAuditRoute:
    def test_delete_removes_audit(self, client, sample_audit):
        with app.app_context():
            assert db.session.get(Audit, sample_audit) is not None

        response = client.post(f"/audit/{sample_audit}/delete")
        assert response.status_code == 302

        with app.app_context():
            assert db.session.get(Audit, sample_audit) is None

    def test_delete_404_for_missing(self, client):
        response = client.post("/audit/99999/delete")
        assert response.status_code == 404


# ---------------------------------------------------------------------------
# Database Model Tests
# ---------------------------------------------------------------------------


class TestAuditModel:
    def test_results_returns_dict(self, client):
        with app.app_context():
            results_data = {"violations": [], "passes": [], "incomplete": [], "inapplicable": []}
            audit = Audit(
                target="https://test.com",
                audit_type="url",
                status="success",
                results_json=json.dumps(results_data),
            )
            db.session.add(audit)
            db.session.commit()
            fetched = db.session.get(Audit, audit.id)
            assert fetched.results() == results_data

    def test_results_returns_empty_dict_when_none(self, client):
        with app.app_context():
            audit = Audit(target="x", audit_type="url", status="error", error_message="oops")
            db.session.add(audit)
            db.session.commit()
            fetched = db.session.get(Audit, audit.id)
            assert fetched.results() == {}

    def test_repr(self, client):
        with app.app_context():
            audit = Audit(target="https://example.com", audit_type="url")
            db.session.add(audit)
            db.session.commit()
            assert "Audit" in repr(audit)
            assert "example.com" in repr(audit)


# ---------------------------------------------------------------------------
# PDF Accessibility Check Tests (mocked fitz)
# ---------------------------------------------------------------------------


class TestPDFAccessibilityLogic:
    @patch("app.fitz.open")
    def test_pdf_with_title_passes(self, mock_fitz_open):
        mock_doc = MagicMock()
        mock_doc.metadata = {"title": "My Report", "language": "en"}
        mock_doc.__len__ = lambda self: 1
        page_mock = MagicMock()
        page_mock.get_text.return_value = "Some text content here."
        page_mock.get_links.return_value = []
        mock_doc.__iter__ = lambda self: iter([page_mock])
        mock_doc.get_toc.return_value = [("Chapter 1", 1)]
        mock_doc.get_xml_metadata.return_value = ""
        mock_fitz_open.return_value.__enter__ = lambda s: s
        mock_fitz_open.return_value = mock_doc

        from app import check_pdf_accessibility
        results = check_pdf_accessibility("/tmp/fake.pdf")

        pass_ids = [p["id"] for p in results["passes"]]
        assert "pdf-title" in pass_ids

    @patch("app.fitz.open")
    def test_pdf_without_title_violation(self, mock_fitz_open):
        mock_doc = MagicMock()
        mock_doc.metadata = {"title": "", "language": ""}
        mock_doc.__len__ = lambda self: 1
        page_mock = MagicMock()
        page_mock.get_text.return_value = "Some text."
        page_mock.get_links.return_value = []
        mock_doc.__iter__ = lambda self: iter([page_mock])
        mock_doc.get_toc.return_value = []
        mock_doc.get_xml_metadata.return_value = ""
        mock_fitz_open.return_value = mock_doc

        from app import check_pdf_accessibility
        results = check_pdf_accessibility("/tmp/fake.pdf")

        violation_ids = [v["id"] for v in results["violations"]]
        assert "pdf-title" in violation_ids


class TestDocumentParserLimits:
    def test_parser_resource_limits_are_applied(self, monkeypatch):
        resource_calls = []
        monkeypatch.setattr(
            app_module.resource,
            "setrlimit",
            lambda limit, values: resource_calls.append((limit, values)),
        )

        _set_document_parser_resource_limits()

        limits = dict(resource_calls)
        assert limits[app_module.resource.RLIMIT_AS][1] == (
            limits[app_module.resource.RLIMIT_AS][0]
        )
        assert limits[app_module.resource.RLIMIT_AS][0] > DOCUMENT_PARSER_MEMORY_LIMIT
        assert limits[app_module.resource.RLIMIT_CPU][0] <= 30

    def test_pdf_and_docx_parse_in_resource_limited_processes(self, tmp_path):
        pdf_path = tmp_path / "small.pdf"
        pdf = app_module.fitz.open()
        pdf.new_page().insert_text((72, 72), "Accessible document")
        pdf.save(pdf_path)
        pdf.close()

        from docx import Document as DocxDocument

        docx_path = tmp_path / "small.docx"
        docx = DocxDocument()
        docx.save(docx_path)

        assert "violations" in _run_document_parser("pdf", str(pdf_path))
        docx_results = _run_document_parser("docx", str(docx_path))
        assert any(
            violation["id"] == "docx-content"
            for violation in docx_results["violations"]
        )

    def test_parser_timeout_is_reported_as_a_controlled_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(app_module, "DOCUMENT_PARSER_TIMEOUT", 0)

        with pytest.raises(RuntimeError, match="resource limits"):
            _run_document_parser("pdf", str(tmp_path / "unused.pdf"))
