"""Opt-in integration test for the production container image."""

import os
import secrets
import subprocess
import time
import unittest
import uuid


IMAGE = os.environ.get("AUDITOR_TEST_IMAGE")


@unittest.skipUnless(IMAGE, "Set AUDITOR_TEST_IMAGE to a locally built image")
class TestContainer(unittest.TestCase):
    def test_non_root_runtime_and_writable_volumes(self):
        volume = f"auditor-test-{uuid.uuid4().hex}"
        container = None
        try:
            subprocess.run(["docker", "volume", "create", volume], check=True, capture_output=True)
            container = subprocess.run(
                [
                    "docker", "run", "-d", "--rm",
                    "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                    "-e", f"SECRET_KEY={secrets.token_hex(32)}",
                    "-e", "AUDITOR_USERNAME=container-test",
                    "-e", f"AUDITOR_PASSWORD={secrets.token_urlsafe(32)}",
                    "-v", f"{volume}:/tmp/accessibility_uploads",
                    IMAGE,
                ],
                check=True, capture_output=True, text=True,
            ).stdout.strip()

            for _ in range(40):
                health = subprocess.run(
                    ["docker", "exec", container, "curl", "-fsS", "http://localhost:5000/health"],
                    capture_output=True, text=True,
                )
                if health.returncode == 0:
                    break
                time.sleep(0.5)
            self.assertEqual(health.returncode, 0, health.stderr)

            check = """
import os
import tempfile
from playwright.sync_api import sync_playwright
from app import app, db

assert os.getuid() == 10001
with open('/proc/1/status') as status:
    assert next(line for line in status if line.startswith('Uid:')).split()[1] == '10001'
assert not os.access('/app/app.py', os.W_OK)
with tempfile.TemporaryFile(dir=app.config['UPLOAD_FOLDER']) as upload:
    upload.write(b'test')
with tempfile.TemporaryFile(dir=app.instance_path) as log:
    log.write(b'test')
with app.app_context():
    db.create_all()
with sync_playwright() as playwright:
    assert os.access(playwright.chromium.executable_path, os.X_OK)
    assert not os.access(playwright.chromium.executable_path, os.W_OK)
"""
            result = subprocess.run(
                ["docker", "exec", container, "python", "-c", check],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            if container:
                subprocess.run(["docker", "rm", "-f", container], capture_output=True)
            subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True)
