"""Every container image the build or the stack pulls is pinned by digest (code review F-030).

A tag can be moved upstream; a digest cannot. The images the stack builds itself
(`tia-backend:local`, `tia-web:local`) are the only references without one.
"""

from __future__ import annotations

import re

import yaml

from tia.config.settings import REPO_ROOT

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\b")
LOCAL_IMAGES = {"tia-backend:local", "tia-web:local"}


def _from_lines() -> list[str]:
    lines = []
    for dockerfile in sorted((REPO_ROOT / "docker").glob("Dockerfile*")):
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            if line.startswith("FROM "):
                lines.append(f"{dockerfile.name}: {line}")
    return lines


def _compose_images() -> list[str]:
    images = []
    for compose in sorted(REPO_ROOT.glob("docker-compose*.yml")):
        services = (yaml.safe_load(compose.read_text(encoding="utf-8")) or {}).get("services", {})
        for name, service in services.items():
            image = (service or {}).get("image")
            if image and image not in LOCAL_IMAGES:
                images.append(f"{compose.name} {name}: {image}")
    return images


def _workflow_images() -> list[str]:
    images = []
    for workflow in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        jobs = (yaml.safe_load(workflow.read_text(encoding="utf-8")) or {}).get("jobs", {})
        for name, job in jobs.items():
            container = (job or {}).get("container")
            image = container.get("image") if isinstance(container, dict) else container
            if image:
                images.append(f"{workflow.name} {name}: {image}")
    return images


def test_every_base_image_is_pinned_by_digest() -> None:
    lines = _from_lines()
    assert lines, "no Dockerfile found"
    assert [line for line in lines if not DIGEST.search(line)] == []


def test_every_pulled_image_is_pinned_by_digest() -> None:
    images = _compose_images() + _workflow_images()
    assert images, "no image reference found"
    assert [image for image in images if not DIGEST.search(image)] == []


def test_uv_is_not_installed_unpinned() -> None:
    api = (REPO_ROOT / "docker" / "Dockerfile.api").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(RUN|&&)[^#]*\bpip install\b", api, re.MULTILINE)
    assert re.search(r"FROM ghcr\.io/astral-sh/uv:\d+\.\d+\.\d+@sha256:[0-9a-f]{64} AS uv", api)


def test_every_image_a_workflow_runs_is_pinned_by_digest() -> None:
    """Trivy and Syft run as `docker run <image>` steps (T0.07): pinned like the rest."""
    refs = []
    for workflow in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        refs += re.findall(
            r"^\s+([a-z0-9./-]+/[a-z0-9._-]+:[\w.-]+(?:@sha256:[0-9a-f]+)?)\s*\\?$", text, re.M
        )
    assert any("trivy" in r for r in refs) and any("syft" in r for r in refs), refs
    assert [r for r in refs if not DIGEST.search(r)] == []


def test_every_action_is_pinned_by_commit() -> None:
    for workflow in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            if "uses:" in line and not line.strip().startswith("#"):
                assert re.search(r"@[0-9a-f]{40}(\s|$)", line), line
