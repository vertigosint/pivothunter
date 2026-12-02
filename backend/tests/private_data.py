"""The project's benchmark cases are private: tests that read them skip where they are absent.

The public repository ships the eval engine but not the maintainers' worlds, expected answers and
recordings (`eval/README.md`). In the private repository every path exists and nothing skips; the
public tree runs the rest of the suite. A skip names the missing path, so it is never silent.
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

# Material a shipped pack may cite as a source that only the private repository holds: the
# analyst's notes and lessons, the Pivot Atlas import (no upstream licence), the product spec and
# the research notes. A missing citation outside this list is still an error.
PRIVATE_SOURCES = (
    "skills/analyst-notes",
    "skills/c2-families",
    "skills/pivot-atlas",
    "CODING_AGENT_PROMPT.md",
    "docs/research/",
)


def missing(*paths: str) -> list[str]:
    """The repository-relative paths that do not exist."""
    return [p for p in paths if not (REPO_ROOT / p).exists()]


def is_private_source(path: str) -> bool:
    """True for a citation of private material (`PRIVATE_SOURCES`)."""
    return path.startswith(PRIVATE_SOURCES)


def _reason(gone: list[str]) -> str:
    return "private benchmark data, not in the public tree: " + ", ".join(gone)


def requires(*paths: str) -> pytest.MarkDecorator:
    """Mark a test that reads private benchmark data."""
    gone = missing(*paths)
    return pytest.mark.skipif(bool(gone), reason=_reason(gone))


def module_requires(*paths: str) -> None:
    """Skip a whole module that reads private benchmark data (call it before loading any)."""
    gone = missing(*paths)
    if gone:
        pytest.skip(_reason(gone), allow_module_level=True)
