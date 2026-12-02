"""GitHub REST client for framework code analysis (T1.32.b, ADR-0008 decision 1).

Read-only, five GET calls, nothing else (no clone, no archive, no search):

1. Repository facts: ``GET /repos/{owner}/{repo}``
   https://docs.github.com/en/rest/repos/repos#get-a-repository
2. Ref → commit SHA: ``GET /repos/{owner}/{repo}/commits/{ref}`` with
   ``Accept: application/vnd.github.sha``
   https://docs.github.com/en/rest/commits/commits#get-a-commit
3. Commit → tree SHA: ``GET /repos/{owner}/{repo}/git/commits/{commit_sha}``
   https://docs.github.com/en/rest/git/commits#get-a-commit-object
4. Tree, no content: ``GET /repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1``
   https://docs.github.com/en/rest/git/trees#get-a-tree
5. One file: ``GET /repos/{owner}/{repo}/git/blobs/{file_sha}``
   https://docs.github.com/en/rest/git/blobs#get-a-blob

All docs checked 2026-11-13.

Repository facts also carry ``description``, ``topics`` and ``language`` (T2.28, the repository
qualification): checked against the same doc and live on 2026-11-30 (``manaflow-ai/cmux``,
``vxcontrol/pentagi``, unauthenticated): ``description`` a string or null, ``topics`` a list of
lower-case strings, ``language`` a string or null. All three are the owner's free text: kept
clipped here, screened by ``tia.codeanalysis.qualification`` before any prompt.

Live check 2026-11-13, unauthenticated, ``octocat/Hello-World`` and ``octocat/Spoon-Knife``: 200
on each, ``X-RateLimit-Limit: 60``, ``X-RateLimit-Resource: core``; tree entries carry ``path,
mode, type, sha, size, url`` and ``truncated``; a blob is base64 ``content`` with its ``size``.
The fixtures under ``tests/fixtures/github/`` are verbatim subsets of those responses.

Rules (ADR-0008):

- Only ``https://api.github.com``; the path is built from parts validated in ``repo.py``;
  redirects are not followed.
- A ref is pinned to a commit SHA first; trees and blobs are then read by SHA only, and a blob
  is checked against its git object id (``sha1("blob <size>\\0" + data)``), so what the analysis
  reads is exactly what the tree listed.
- Symlinks (``120000``), submodules (``160000``) and sub-trees are never fetched.
- Rate limits (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api):
  60 requests/hour per IP without a key, 5,000 with one. A 403/429 with ``x-ratelimit-remaining:
  0`` (or a ``retry-after``) raises :class:`GitHubRateLimitError` and is **never retried**: GitHub
  warns that requests sent while limited may get an integration banned. Only transport errors and
  5xx are retried.
- The optional key is sent only in ``Authorization: Bearer``. Responses are streamed with a byte
  cap and nothing is written to disk.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from tia.gateway.sources.base import RateLimiter, SourceQuotaError, with_retry
from tia.gateway.sources.github.repo import (
    RepoRef,
    RepoRefError,
    canonical_ref,
    canonical_sha,
    parse_repo_url,
)

API_BASE = "https://api.github.com"
API_VERSION = "2026-03-10"
USER_AGENT = "tia"
# Git modes (https://docs.github.com/en/rest/git/trees#create-a-tree).
FILE_MODES = frozenset({"100644", "100755"})
SYMLINK_MODE = "120000"
SUBMODULE_MODE = "160000"
# (ANALYST TUNING, ADR-0008 decision 2) byte caps.
DEFAULT_MAX_TREE_BYTES = 8 * 1024 * 1024  # GitHub's recursive tree is capped at 7 MB
DEFAULT_MAX_META_BYTES = 1024 * 1024
DEFAULT_MAX_BLOB_BYTES = 1024 * 1024  # largest file the client reads (favicons included)
MAX_PATH_CHARS = 4096
MAX_DESCRIPTION_CHARS = 350  # GitHub's UI caps a description at 350 characters
MAX_TOPICS = 20  # GitHub allows at most 20 topics per repository
_TOPIC_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,49}$")  # GitHub's topic format


def _text(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _topics(value: object) -> tuple[str, ...]:
    """Topics in GitHub's own format only (lower case, digits, dashes, 50 characters)."""
    if not isinstance(value, list):
        return ()
    return tuple(t for t in value if isinstance(t, str) and _TOPIC_RE.match(t))[:MAX_TOPICS]


class GitHubError(RuntimeError):
    """Non-retryable GitHub failure (not found, private, empty, malformed or oversized)."""


class GitHubRateLimitError(SourceQuotaError):
    """GitHub's rate limit is spent: stop, never retry before ``reset_at``."""

    def __init__(self, message: str, *, reset_at: int | None = None) -> None:
        super().__init__(message)
        self.reset_at = reset_at


class _Transient(httpx.TransportError):
    """A 5xx answer: worth one more try."""


def _retryable(exc: BaseException) -> bool:
    return isinstance(exc, httpx.TransportError)


@dataclass(frozen=True)
class RepoFacts:
    full_name: str
    default_branch: str
    private: bool
    archived: bool
    fork: bool
    # T2.28: the owner's free text (untrusted), clipped; screened before any prompt.
    description: str = ""
    topics: tuple[str, ...] = ()
    language: str = ""


@dataclass(frozen=True)
class Commit:
    sha: str
    tree_sha: str


@dataclass(frozen=True)
class TreeEntry:
    path: str
    mode: str
    sha: str
    size: int


@dataclass(frozen=True)
class Tree:
    entries: tuple[TreeEntry, ...]  # regular files only
    truncated: bool
    skipped: dict[str, int]  # reason -> count (symlink, submodule, malformed)


@dataclass
class RateState:
    limit: int | None = None
    remaining: int | None = None
    reset_at: int | None = None


def git_blob_sha(data: bytes) -> str:
    """The git object id of a blob holding ``data``."""
    # Not a security hash: it reproduces git's object id to check what GitHub sent.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _int_header(headers: httpx.Headers, name: str) -> int | None:
    value = headers.get(name)
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


class GitHubClient:
    """Read-only access to one public repository's tree and files."""

    name = "github"

    def __init__(
        self,
        token: str | None = None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = 0.2,
        attempts: int = 3,
        retry_base_delay: float = 1.0,
        max_tree_bytes: int = DEFAULT_MAX_TREE_BYTES,
        max_meta_bytes: int = DEFAULT_MAX_META_BYTES,
        max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES,
    ) -> None:
        self._token = token or None
        self._http = http or httpx.AsyncClient(
            timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=False
        )
        self._owns_client = http is None
        self._limiter = RateLimiter(min_interval_seconds)
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_tree_bytes = max_tree_bytes
        self._max_meta_bytes = max_meta_bytes
        self._max_blob_bytes = max_blob_bytes
        # Trees and blobs are addressed by SHA, so they never change: cache them for the process.
        self._cache: dict[tuple[str, ...], Any] = {}
        self.rate = RateState()

    @property
    def authenticated(self) -> bool:
        return self._token is not None

    def rekey(self, token: str | None) -> None:
        """Swap the token in place (T1.36: set, replaced or removed from Settings).

        Called by `tia.secrets.reload` before a job. The rate state belonged to the old token
        (60/hour without one, 5,000 with), so it starts over; cached trees and blobs stay valid
        (they are addressed by SHA).
        """
        self._token = token or None
        self.rate = RateState()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    # --- HTTP ------------------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _record_rate(self, headers: httpx.Headers) -> None:
        limit = _int_header(headers, "x-ratelimit-limit")
        remaining = _int_header(headers, "x-ratelimit-remaining")
        reset = _int_header(headers, "x-ratelimit-reset")
        if limit is not None:
            self.rate.limit = limit
        if remaining is not None:
            self.rate.remaining = remaining
        if reset is not None:
            self.rate.reset_at = reset

    def _raise_for(self, response: httpx.Response) -> None:
        status = response.status_code
        if status in (403, 429):
            remaining = _int_header(response.headers, "x-ratelimit-remaining")
            retry_after = _int_header(response.headers, "retry-after")
            if status == 429 or remaining == 0 or retry_after is not None:
                reset = self.rate.reset_at
                if retry_after is not None:
                    reset = int(time.time()) + retry_after
                raise GitHubRateLimitError(
                    "GitHub rate limit reached"
                    + ("" if self.authenticated else " (60 requests/hour without a key)"),
                    reset_at=reset,
                )
            raise GitHubError("GitHub refused the request (403)")
        if status == 404:
            raise GitHubError("repository, ref or object not found (or not public)")
        if status == 409:
            raise GitHubError("the repository is empty")
        if status == 422:
            raise GitHubError("GitHub could not process the request (422)")
        if status >= 500:
            raise _Transient(f"GitHub answered {status}")
        if status != 200:
            raise GitHubError(f"unexpected GitHub answer {status}")

    async def _get(
        self,
        path: str,
        *,
        params: dict[str, str] | None = None,
        max_bytes: int,
        accept: str = "application/vnd.github+json",
    ) -> bytes:
        url = f"{API_BASE}{path}"
        headers = self._headers() | {"Accept": accept}

        async def attempt() -> bytes:
            await self._limiter.acquire()
            async with self._http.stream("GET", url, params=params, headers=headers) as response:
                self._record_rate(response.headers)
                if response.status_code != 200:
                    await response.aread()
                    self._raise_for(response)
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        raise GitHubError(f"GitHub response exceeds {max_bytes} bytes")
                    chunks.append(chunk)
            return b"".join(chunks)

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=_retryable,
        )

    async def _get_json(
        self, path: str, *, params: dict[str, str] | None = None, max_bytes: int
    ) -> Any:
        raw = await self._get(path, params=params, max_bytes=max_bytes)
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise GitHubError("GitHub returned a body that is not JSON") from exc

    @staticmethod
    def _repo_path(ref: RepoRef) -> str:
        # Re-validated here so that a RepoRef built by hand cannot smuggle a path.
        checked = parse_repo_url(f"https://github.com/{ref.owner}/{ref.repo}")
        return f"/repos/{checked.owner}/{checked.repo}"

    # --- calls -----------------------------------------------------------------------------

    def ensure_budget(self, requests: int) -> None:
        """Fail before a batch of ``requests`` calls that the rate limit cannot cover."""
        remaining = self.rate.remaining
        if remaining is not None and remaining < requests:
            raise GitHubRateLimitError(
                f"GitHub allows {remaining} more requests in this window, {requests} are needed"
                + ("" if self.authenticated else "; set the optional `github` key for more"),
                reset_at=self.rate.reset_at,
            )

    async def repo_facts(self, ref: RepoRef) -> RepoFacts:
        data = await self._get_json(self._repo_path(ref), max_bytes=self._max_meta_bytes)
        if not isinstance(data, dict):
            raise GitHubError("repository answer is not an object")
        branch = data.get("default_branch")
        full_name = data.get("full_name")
        if not isinstance(branch, str) or not isinstance(full_name, str):
            raise GitHubError("repository answer lacks its name or default branch")
        try:
            canonical_ref(branch)
        except RepoRefError as exc:
            raise GitHubError("the default branch name is not one TIA accepts") from exc
        return RepoFacts(
            full_name=full_name[:200],
            default_branch=branch,
            private=data.get("private") is not False,
            archived=data.get("archived") is True,
            fork=data.get("fork") is True,
            description=_text(data.get("description"), MAX_DESCRIPTION_CHARS),
            topics=_topics(data.get("topics")),
            language=_text(data.get("language"), 40),
        )

    async def pin(self, ref: RepoRef, branch_or_ref: str) -> Commit:
        """Resolve a ref (SHA, heads/…, tags/…) to its commit and tree SHAs.

        Two small calls: ``commits/{ref}`` with the ``application/vnd.github.sha`` media type
        answers the commit SHA alone (the JSON form carries the whole diff, which can weigh
        megabytes); ``git/commits/{sha}`` answers its tree without any diff
        (https://docs.github.com/en/rest/git/commits#get-a-commit-object, checked 2026-11-13).
        A ref that is already a SHA skips the first call.
        """
        canonical = canonical_ref(branch_or_ref)
        base = self._repo_path(ref)
        try:
            sha = canonical_sha(canonical)
        except RepoRefError:
            raw = await self._get(
                f"{base}/commits/{canonical}", max_bytes=256, accept="application/vnd.github.sha"
            )
            try:
                sha = canonical_sha(raw.decode("ascii", errors="strict"))
            except (UnicodeDecodeError, RepoRefError) as exc:
                raise GitHubError("GitHub did not answer a commit SHA for this ref") from exc
        data = await self._get_json(f"{base}/git/commits/{sha}", max_bytes=self._max_meta_bytes)
        try:
            if canonical_sha(data["sha"]) != sha:
                raise GitHubError("GitHub answered another commit than the one asked")
            tree_sha = canonical_sha(data["tree"]["sha"])
        except (KeyError, TypeError, RepoRefError) as exc:
            raise GitHubError("commit answer lacks a valid tree SHA") from exc
        return Commit(sha=sha, tree_sha=tree_sha)

    async def tree(self, ref: RepoRef, tree_sha: str) -> Tree:
        sha = canonical_sha(tree_sha)
        key = ("tree", ref.owner.lower(), ref.repo.lower(), sha)
        if key in self._cache:
            cached: Tree = self._cache[key]
            return cached
        data = await self._get_json(
            f"{self._repo_path(ref)}/git/trees/{sha}",
            params={"recursive": "1"},
            max_bytes=self._max_tree_bytes,
        )
        if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
            raise GitHubError("tree answer lacks its entry list")
        entries: list[TreeEntry] = []
        skipped: dict[str, int] = {}
        for raw in data["tree"]:
            reason = _entry_problem(raw)
            if reason is None:
                entries.append(
                    TreeEntry(path=raw["path"], mode=raw["mode"], sha=raw["sha"], size=raw["size"])
                )
            elif reason != "directory":
                skipped[reason] = skipped.get(reason, 0) + 1
        tree = Tree(
            entries=tuple(entries), truncated=data.get("truncated") is True, skipped=skipped
        )
        self._cache[key] = tree
        return tree

    async def blob(self, ref: RepoRef, entry: TreeEntry) -> bytes:
        """The content of one tree entry, checked against its git object id."""
        sha = canonical_sha(entry.sha)
        if entry.mode not in FILE_MODES:
            raise GitHubError("only regular files are read")
        if entry.size > self._max_blob_bytes:
            raise GitHubError(f"file is larger than {self._max_blob_bytes} bytes")
        key = ("blob", ref.owner.lower(), ref.repo.lower(), sha)
        if key in self._cache:
            cached: bytes = self._cache[key]
            return cached
        # base64 grows the content by 4/3 and GitHub wraps it in lines: leave room for both.
        cap = entry.size * 3 // 2 + 4096
        data = await self._get_json(f"{self._repo_path(ref)}/git/blobs/{sha}", max_bytes=cap)
        if not isinstance(data, dict) or data.get("encoding") != "base64":
            raise GitHubError("blob answer is not base64 content")
        content = data.get("content")
        if not isinstance(content, str):
            raise GitHubError("blob answer lacks its content")
        try:
            raw = base64.b64decode(content.replace("\n", ""), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise GitHubError("blob content is not valid base64") from exc
        if len(raw) != entry.size or git_blob_sha(raw) != sha:
            raise GitHubError("blob content does not match the tree entry")
        self._cache[key] = raw
        return raw


def _entry_problem(raw: object) -> str | None:
    """Why a tree entry is not a readable regular file (``None`` when it is)."""
    if not isinstance(raw, dict):
        return "malformed"
    mode, kind = raw.get("mode"), raw.get("type")
    if kind == "tree":
        return "directory"
    if mode == SYMLINK_MODE:
        return "symlink"
    if mode == SUBMODULE_MODE or kind == "commit":
        return "submodule"
    path, sha, size = raw.get("path"), raw.get("sha"), raw.get("size")
    if (
        kind != "blob"
        or mode not in FILE_MODES
        or not isinstance(path, str)
        or not path
        or len(path) > MAX_PATH_CHARS
        or "\x00" in path
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size < 0
    ):
        return "malformed"
    try:
        canonical_sha(sha)
    except RepoRefError:
        return "malformed"
    return None
