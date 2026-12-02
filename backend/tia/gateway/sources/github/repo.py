"""Canonical GitHub repository references (T1.32.b, ADR-0008 decision 1).

Every value that later becomes part of a GitHub API path is validated here, before any network
call. Names follow GitHub's own rules as far as they are documented; anything outside the
allowlisted shapes is refused rather than repaired.

- Owner: 1 to 39 characters, ASCII letters, digits and single hyphens, not starting with a
  hyphen (GitHub's sign-up rule).
- Repository: ASCII letters, digits, ``.``, ``_`` and ``-``, at most 100 characters, not ``.``
  or ``..``.
- Ref: a 40-hex commit SHA, or ``heads/<branch>`` / ``tags/<tag>`` as the commits endpoint
  takes them (https://docs.github.com/en/rest/commits/commits#get-a-commit, checked
  2026-11-13). A bare branch name is accepted and becomes ``heads/<name>``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

GITHUB_WEB_HOSTS = frozenset({"github.com", "www.github.com"})

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_REF_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
MAX_URL_CHARS = 2048


class RepoRefError(ValueError):
    """The repository URL or ref is not one TIA accepts."""


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str
    ref: str | None = None  # canonical: a SHA, heads/… or tags/…; None = default branch

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"


def canonical_sha(value: object) -> str:
    """A 40-hex git object id (lower case)."""
    if not isinstance(value, str) or not _SHA_RE.match(value.strip().lower()):
        raise RepoRefError("not a 40-character hexadecimal git SHA")
    return value.strip().lower()


def canonical_ref(value: object) -> str:
    """A commit SHA, ``heads/<branch>`` or ``tags/<tag>``; a bare name means a branch."""
    if not isinstance(value, str):
        raise RepoRefError("ref must be text")
    ref = value.strip()
    if _SHA_RE.match(ref.lower()):
        return ref.lower()
    if not _REF_NAME_RE.match(ref):
        raise RepoRefError("ref may only contain letters, digits, '.', '_', '-' and '/'")
    if ".." in ref or "//" in ref or ref.startswith("/") or ref.endswith("/"):
        raise RepoRefError("ref must not contain '..' or '//' or start or end with '/'")
    if ref.endswith(".lock") or ref.startswith(".") or "/." in ref:
        raise RepoRefError("ref is not a valid git ref name")
    if ref.startswith(("heads/", "tags/")):
        if len(ref.split("/", 1)[1]) == 0:
            raise RepoRefError("ref names no branch or tag")
        return ref
    return f"heads/{ref}"


def _owner(value: str) -> str:
    if not _OWNER_RE.match(value):
        raise RepoRefError("not a valid GitHub owner name")
    return value


def _repo(value: str) -> str:
    if value.endswith(".git"):
        value = value[: -len(".git")]
    if not _REPO_RE.match(value) or value in {".", ".."}:
        raise RepoRefError("not a valid GitHub repository name")
    return value


def parse_repo_url(url: object, ref: object | None = None) -> RepoRef:
    """``https://github.com/<owner>/<repo>[.git][/tree/<ref>]`` → :class:`RepoRef`.

    A ``/tree/<ref>`` suffix is accepted only for a ref of one path segment (a branch name with
    a slash is ambiguous in a web URL): use the separate ``ref`` argument for those. When both
    are given they must agree.
    """
    if not isinstance(url, str):
        raise RepoRefError("repository URL must be text")
    text = url.strip()
    if not text or len(text) > MAX_URL_CHARS:
        raise RepoRefError("repository URL is empty or too long")
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in text):
        raise RepoRefError("repository URL must be plain ASCII with no spaces")
    parts = urlsplit(text)
    if parts.scheme != "https":
        raise RepoRefError("repository URL must start with https://")
    if parts.username or parts.password or parts.port is not None:
        raise RepoRefError("repository URL must not carry credentials or a port")
    if (parts.hostname or "").lower() not in GITHUB_WEB_HOSTS:
        raise RepoRefError("only github.com repositories are supported")
    if parts.query or parts.fragment:
        raise RepoRefError("repository URL must not carry a query or a fragment")
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) < 2:
        raise RepoRefError("repository URL must name an owner and a repository")
    owner, repo = _owner(segments[0]), _repo(segments[1])
    url_ref: str | None = None
    rest = segments[2:]
    if rest:
        if len(rest) != 2 or rest[0] != "tree":
            raise RepoRefError(
                "repository URL may only end with /tree/<ref>; give other refs separately"
            )
        url_ref = canonical_ref(rest[1])
    given = canonical_ref(ref) if ref not in (None, "") else None
    if url_ref and given and url_ref != given:
        raise RepoRefError("the URL's ref and the ref given separately differ")
    return RepoRef(owner=owner, repo=repo, ref=given or url_ref)
