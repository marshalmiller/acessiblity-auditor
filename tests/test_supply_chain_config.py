from pathlib import Path
import re


ROOT = Path(__file__).parents[1]


def test_python_dependencies_are_exactly_pinned():
    requirements = (ROOT / "requirements.txt").read_text().splitlines()

    assert requirements
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[^#\s]+", line) for line in requirements)


def test_docker_and_compose_references_are_immutable():
    dockerfile = (ROOT / "Dockerfile").read_text()
    compose = (ROOT / "docker-compose.ghcr.yml").read_text()

    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE)
    assert re.search(r"image: \S+@sha256:[0-9a-f]{64}$", compose, re.MULTILINE)
    assert "playwright install chromium" in dockerfile


def test_workflow_actions_use_commit_shas_and_attestation_has_build_id():
    workflow = (ROOT / ".github/workflows/docker-publish.yml").read_text()
    actions = re.findall(r"uses:\s+\S+@([0-9a-f]{40})(?:\s+#.*)?$", workflow, re.MULTILINE)

    assert len(actions) == 6

    build = re.search(r"^      - name: Build and push Docker image\n(.*?)(?=^      - name:|\Z)", workflow, re.MULTILINE | re.DOTALL)
    attestation = re.search(r"^      - name: Generate artifact attestation\n(.*?)(?=^      - name:|\Z)", workflow, re.MULTILINE | re.DOTALL)
    assert build and attestation
    assert re.search(r"^        id: build$", build[1], re.MULTILINE)
    assert re.search(r"^        uses: docker/build-push-action@", build[1], re.MULTILINE)
    assert "push: ${{ github.event_name != 'pull_request' }}" in build[1]
    assert re.search(r"^        uses: actions/attest-build-provenance@", attestation[1], re.MULTILINE)
    assert "if: github.event_name != 'pull_request'" in attestation[1]
    assert "subject-digest: ${{ steps.build.outputs.digest }}" in attestation[1]
    assert "push-to-registry: true" in attestation[1]
    assert re.search(r"^      attestations: write$", workflow, re.MULTILINE)
