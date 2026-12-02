# Docker Deployment Guide

This guide explains how to deploy the Accessibility Auditor using Docker.

## Prerequisites

- Docker Engine 20.10 or later
- Docker Compose V2 or later

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/marshalmiller/acessiblity-auditor.git
cd acessiblity-auditor
```

### 2. Set up environment variables

```bash
cp .env.example .env
# Generate a key, then edit .env and set SECRET_KEY to that value
python -c "import secrets; print(secrets.token_hex(32))"
# Generate a password, then set AUDITOR_USERNAME and AUDITOR_PASSWORD in .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

The application requires a non-empty, unique `SECRET_KEY`. If upgrading, replace
any old example key in `.env`; the previously published defaults are rejected.
Keep the same key across workers and restarts, and keep it private.
Set a unique `AUDITOR_USERNAME` and an `AUDITOR_PASSWORD` of at least 16
characters. The application uses HTTP Basic authentication and restricts each
audit record to its configured operator. The default Compose port is bound to
localhost; use an authenticated HTTPS reverse proxy if remote access is needed.

### 3. Build and run with Docker Compose

The container runs as UID 10001. Create the bind-mounted database directory
and make it writable by that user:

```bash
mkdir -p instance
sudo chown -R 10001:10001 instance
```

For an existing installation, the recursive `chown` above also updates the
database and security log created by older root-running containers. An existing
uploads volume may likewise need its ownership updated once before starting:

```bash
docker-compose run --rm --no-deps --user 0 --cap-add CHOWN \
  --cap-add DAC_OVERRIDE --entrypoint chown web \
  -R 10001:10001 /tmp/accessibility_uploads
```

For the pre-built image Compose file, add `-f docker-compose.ghcr.yml` to the
command. Newly created uploads volumes inherit the image directory's ownership.

Then start the application:

```bash
docker-compose up -d
```

This will:
- Build the Docker image
- Start the application on http://localhost:5000
- Create a volume for database persistence

Uploaded HTML is audited without external network requests, so externally hosted
assets are not loaded during those audits.

### 4. Access the application

Open your browser and navigate to:
```
http://localhost:5000
```

## Using Pre-built Images

Instead of building locally, you can use pre-built images from GitHub Container Registry:

### 1. Pull the published image by digest

```bash
docker pull ghcr.io/marshalmiller/acessiblity-auditor@sha256:92de62aa9a6943892aaf372d46e65bfee04b1d9d08cd211455e8bbd580270d67
```

### 2. Run with Docker

Prepare the database directory for the container's non-root user:
```bash
mkdir -p instance
sudo chown -R 10001:10001 instance
```

```bash
docker run -d \
  --name accessibility-auditor \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:5000:5000 \
  -v $(pwd)/instance:/app/instance \
  -e SECRET_KEY="$SECRET_KEY" \
  -e AUDITOR_USERNAME="$AUDITOR_USERNAME" \
  -e AUDITOR_PASSWORD="$AUDITOR_PASSWORD" \
  ghcr.io/marshalmiller/acessiblity-auditor@sha256:92de62aa9a6943892aaf372d46e65bfee04b1d9d08cd211455e8bbd580270d67
```

Set `SECRET_KEY`, `AUDITOR_USERNAME`, and `AUDITOR_PASSWORD` before running
this command. Docker Compose reads them from your shell or `.env`.

### 3. Or use with Docker Compose

Use the pre-configured compose file:
```bash
docker-compose -f docker-compose.ghcr.yml up -d
```

Alternatively, update your `docker-compose.yml` by replacing the `build: .` line with:
```yaml
image: ghcr.io/marshalmiller/acessiblity-auditor@sha256:92de62aa9a6943892aaf372d46e65bfee04b1d9d08cd211455e8bbd580270d67
```

Available tags:
- `v1.0.0`, `v1.0`, `v1` - Semantic version tags
- `main-<sha>` - Specific commit from main branch

Update the digest when intentionally upgrading the image; do not use a mutable
tag for production deployments.

## Management Commands

To verify a locally built production image, run:
```bash
docker build -t accessibility-auditor-test .
AUDITOR_TEST_IMAGE=accessibility-auditor-test python -m unittest discover -s tests -p test_container.py -v
```

### Start the application
```bash
docker-compose up -d
```

### Stop the application
```bash
docker-compose down
```

### View logs
```bash
docker-compose logs -f
```

### Restart the application
```bash
docker-compose restart
```

### Rebuild after code changes
```bash
docker-compose up -d --build
```

### Stop and remove all data (including database)
```bash
docker-compose down -v
```

## Customization

### Change the Port

Edit `docker-compose.yml` and modify the ports section:
```yaml
ports:
  - "127.0.0.1:8080:5000"  # Change 8080 to your desired local port
```
Keep the host address on loopback unless access is protected by a trusted
authenticated HTTPS reverse proxy.

### Generate a Secure Secret Key

Run this command to generate a secure secret key:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Add it to your `.env` file:
```
SECRET_KEY=your-generated-key-here
```

## Database Persistence

The SQLite database is stored in the `./instance` folder on your host machine, which is mounted as a volume. This ensures your audit data persists across container restarts.

## Security Event Logging

The application appends JSON lines to `instance/security-events.jsonl` by default,
independently of the audit database. Set `AUDIT_LOG_PATH` to an absolute writable
file path to use a different location. Persist that location outside the container
and forward it to a protected, append-only log service with appropriate retention;
the local file itself is not tamper-proof and must be monitored and rotated.
The default Compose instance mount persists the file. Gunicorn's normal logs
remain available through `docker-compose logs`.

Events record UTC timestamps, request IDs, the direct peer IP, HTTP method, route
pattern, audit ID (when present), status, and action outcome. Action attempts are
recorded before deletion, auditing, rerunning, or conversion; HTTP errors are also
recorded. URLs, query strings, filenames, file contents, and error messages are not
included. The peer IP is the proxy's address when behind a reverse proxy; forwarded
headers are not trusted. An unavailable log prevents these actions from starting,
and subsequent write failures are reported in the application error log.

## Production Deployment

For production:

1. **Always set a secure SECRET_KEY** in your `.env` file
2. **Set AUDITOR_USERNAME and a unique AUDITOR_PASSWORD** in your `.env` file
3. **Use a reverse proxy** (nginx, Caddy, Traefik) for HTTPS and remote access
4. **Increase workers** in Dockerfile if needed, retaining multiple threads per worker:
   ```dockerfile
   CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "4", "--threads", "4", "--timeout", "120", "app:app"]
   ```
5. **Set up monitoring** and logging
6. **Regular backups** of the `instance/` folder

Audit and Markdown conversion submissions share a limit of 10 requests per client IP
per 60 seconds and one active expensive request per instance. Excess requests return
HTTP 429 or 503, respectively, with a `Retry-After` header. Jina conversions have a
15-second total timeout and a 4 MiB response limit. Other requests, including health
checks, remain available while an audit runs.

The limits use local SQLite files in `LIMIT_DIRECTORY` (default
`/tmp/accessibility_limits`); all Gunicorn workers in an instance must use the same
writable directory on a filesystem with SQLite locking. Independent containers have
independent limits: enforce deployment-wide limits at a shared gateway. Client IPs
come from the direct connection, not `X-Forwarded-For`. Behind a reverse proxy, all
clients may therefore share one limit; configure trusted proxy handling separately
and never trust forwarding headers from arbitrary clients.

## Troubleshooting

### Container fails to start

Check logs:
```bash
docker-compose logs
```

### Port already in use

Change the port in `docker-compose.yml` or stop the service using port 5000.

### Chromium browser issues

The Dockerfile installs Chromium and its dependencies. If issues occur, rebuild
the image rather than installing browsers as the non-root runtime user:
```bash
docker-compose up -d --build
```

Chromium's sandbox also requires the host and container runtime to permit
unprivileged user namespaces. If the default seccomp profile blocks those
operations, configure a restrictive profile that permits the required
user-namespace operations; do not disable Chromium's sandbox.

### Database migration

If you need to run database migrations:
```bash
docker-compose exec web python migrate_db.py
```

## Architecture

- **Base Image**: Python 3.13-slim
- **Web Server**: Gunicorn with 2 workers and 4 threads per worker (configurable)
- **Browser**: Chromium via Playwright
- **Database**: SQLite (upgradeable to PostgreSQL)
- **Port**: 5000 (internal), mapped to host

## Support

For issues or questions, please open an issue on the GitHub repository.
