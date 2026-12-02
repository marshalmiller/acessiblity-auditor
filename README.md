# accessibility-auditor

A Flask-based web application for auditing websites and documents for accessibility issues, compliant with **WCAG 2.2 Level AA** standards.

## Features

- **URL Auditing**: Check live websites for accessibility violations using axe-core
- **File Auditing**: Upload and analyze HTML, PDF, and Word (.docx) files
- **Markdown Conversion**: Convert any webpage to accessible Markdown format using Jina AI Reader
- **Rerun Capability**: Re-audit URLs to track improvements over time
- **Historical Trends**: View score changes and violation trends across multiple audits
- **WCAG 2.2 AA Compliance**: Tests against the latest WCAG 2.2 Level AA standards
- **Markdown Cheat Sheet**: Built-in reference guide for Markdown syntax and accessibility best practices

## Supported Formats

- **Websites**: Any publicly accessible URL
- **HTML Files**: .html, .htm
- **PDF Documents**: .pdf
- **Word Documents**: .docx

## Markdown Conversion

The Markdown converter uses Jina AI Reader API to transform web pages into clean, accessible Markdown format. This makes content:
- Easier to read and navigate
- More accessible for screen readers
- Portable and editable
- Compatible with documentation tools

Conversion requires your consent to send the full URL to the third-party Jina AI Reader (r.jina.ai), which fetches the page from its own network. This includes internal hostnames and any sensitive information in the URL, such as query parameters or credentials. Do not consent if the URL should not be shared with Jina.

The built-in cheat sheet provides quick reference for Markdown syntax and accessibility tips.

## Standards

This auditor uses:
- **axe-core** for automated web accessibility testing (WCAG 2.2 AA)
- **PyMuPDF** for PDF document analysis
- **python-docx** for Word document analysis
- **Playwright** for browser-based testing
- **Jina AI Reader** for Markdown conversion

## Deployment

Set `SECRET_KEY` to a private, securely generated value, and configure
`AUDITOR_USERNAME` plus a unique `AUDITOR_PASSWORD` of at least 16 characters
before starting the application. For example, generate values with
`python -c "import secrets; print(secrets.token_hex(32))"` for the key and
`python -c "import secrets; print(secrets.token_urlsafe(32))"` for the password.
Use the same key and credentials across workers and restarts; replace any old
example key when upgrading. Audit records are restricted to the configured
operator. Docker Compose binds to localhost by default; use an authenticated
HTTPS reverse proxy for remote access.

### Docker (Recommended)

Pre-built images are automatically published to GitHub Container Registry on every commit.

**Quick Start with Pre-built Image:**
```bash
docker pull ghcr.io/marshalmiller/acessiblity-auditor@sha256:92de62aa9a6943892aaf372d46e65bfee04b1d9d08cd211455e8bbd580270d67
docker-compose -f docker-compose.ghcr.yml up -d
```

**Or build locally:**
```bash
docker-compose up -d
```

See [DOCKER.md](DOCKER.md) for complete deployment instructions, including:
- Using pre-built images from GitHub Container Registry
- Building from source
- Production configuration
- Health monitoring

### Manual Setup

1. Install Python 3.13+
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   playwright install chromium
   ```
3. Run the application:
   ```bash
   export SECRET_KEY="<generated-key>"
   export AUDITOR_USERNAME="your-user"
   export AUDITOR_PASSWORD="<generated-password>"
   python app.py
   ```

## Branding

This application is branded for Northampton Community College with:
- NCC color scheme (Blue #004C8E, Orange #FC5000, White #FFFFFF)
- Open Innovation Office attribution

To customize for your organization, edit [static/css/style.css](static/css/style.css).

## License

See [LICENSE](LICENSE) for details.