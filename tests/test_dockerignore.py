"""Tests for the Docker build context."""

from pathlib import Path


def test_environment_files_are_excluded_from_docker_context():
    patterns = set(
        (Path(__file__).resolve().parents[1] / ".dockerignore").read_text().splitlines()
    )

    assert {"**/.env", "**/*.env", "**/.env.*"} <= patterns
