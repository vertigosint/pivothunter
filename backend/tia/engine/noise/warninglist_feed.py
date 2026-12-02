"""MISP warning lists read live from GitHub (T1.47, ADR-0014 amendment 2026-11-28).

The analyst wants the lists of https://github.com/MISP/misp-warninglists as they are upstream, not
a copy committed in the repository that drifts. Both the API and the worker hold one
`WarningListFeed`; it checks GitHub every `warninglists_refresh_hours` and serves the last good
download in between (and while GitHub cannot be reached).

Requests (verified 2026-11-28 against the docs and a live call):
- the commit `ref` points at: `GET https://api.github.com/repos/MISP/misp-warninglists/commits/{ref}`
  with `Accept: application/vnd.github.sha`, whose body is the bare 40-hex SHA
  (https://docs.github.com/en/rest/commits/commits#get-a-commit, "media types"). One REST call per
  check; unauthenticated callers get 60 an hour
  (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api);
- a list, only when the commit changed: `GET https://raw.githubusercontent.com/MISP/
  misp-warninglists/{sha}/lists/{list}/list.json` (an immutable path: the SHA, never a branch).
  raw.githubusercontent.com does not count against the REST limit.
No case value is ever sent: the URLs are built from the config's list names (`SLUG_RE`) and a
validated SHA, and the client name is generic (`tia-warninglists`).

Cache (`warninglist_cache_dir`, the stack's data volume, shared by the API and the worker): the
verbatim `list.json` bytes under `<sha>/<list>.json` and `state.json` (commit, last check, last
download). Every load re-parses the bytes with `parse_misp_list` (same caps and guards as a
download), so a file on the volume is never trusted as already validated. A process that finds a
fresher state written by the other one loads it instead of downloading again.

Failure: a download is all or nothing (one bad list keeps the previous commit), the last good
lists keep serving, and the status says `stale`; with no download yet it says `unavailable` and
nothing is matched (fail open: a seed then gets no warning, and the UI says the check is off).
Events and logs carry list names, counts and the SHA only.
"""

from __future__ import annotations

import asyncio
import json
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx
import structlog

from tia.engine.noise.warninglists import (
    COMMIT_RE,
    REPOSITORY,
    WarningHit,
    WarningList,
    WarningListConfig,
    WarningListError,
    WarningLists,
    _normalise,
    parse_misp_list,
)

log = structlog.get_logger(__name__)

GITHUB_API = "https://api.github.com"
GITHUB_RAW = "https://raw.githubusercontent.com"
HEADERS = {
    "X-GitHub-Api-Version": "2022-11-28",
    # A generic client name: nothing about the analyst leaves the machine.
    "User-Agent": "tia-warninglists",
}
MAX_LIST_BYTES = 16 * 1024 * 1024
MAX_SHA_BYTES = 256
STATE_FILE = "state.json"
# Two `refresh_after` without a successful check: the lists may be out of date.
STALE_FACTOR = 2
# An admin's "check now" cannot hammer GitHub.
MIN_FORCED_INTERVAL = timedelta(seconds=60)
TIMEOUT = httpx.Timeout(60.0, connect=10.0)

State = Literal["fresh", "stale", "unavailable", "off"]


class FeedError(RuntimeError):
    """GitHub could not be read, or what it returned is not usable (message: no data)."""


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


async def _get(http: httpx.AsyncClient, url: str, *, limit: int, headers: dict[str, str]) -> bytes:
    """A streamed GET with a byte cap; any transport or HTTP failure is a FeedError."""
    try:
        async with http.stream("GET", url, headers=headers) as response:
            if response.status_code != 200:
                raise FeedError(f"GitHub answered HTTP {response.status_code}")
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw += chunk
                if len(raw) > limit:
                    raise FeedError(f"answer larger than {limit} bytes")
            return bytes(raw)
    except httpx.HTTPError as exc:
        raise FeedError(f"GitHub unreachable ({type(exc).__name__})") from exc


async def resolve_commit(http: httpx.AsyncClient, ref: str) -> str:
    """The commit SHA a branch, tag or SHA of MISP/misp-warninglists points at."""
    body = await _get(
        http,
        f"{GITHUB_API}/repos/{REPOSITORY}/commits/{ref}",
        limit=MAX_SHA_BYTES,
        headers={**HEADERS, "Accept": "application/vnd.github.sha"},
    )
    sha = body.decode("ascii", errors="replace").strip()
    if not COMMIT_RE.match(sha):
        raise FeedError("GitHub returned no commit SHA for the warning lists ref")
    return sha


def list_url(slug: str, commit: str) -> str:
    return f"{GITHUB_RAW}/{REPOSITORY}/{commit}/lists/{slug}/list.json"


@dataclass
class WarningListFeed:
    """The selected lists as GitHub serves them, refreshed in place (`match` never does I/O)."""

    config: WarningListConfig
    cache_dir: Path | None
    refresh_after: timedelta = timedelta(hours=6)
    _lists: WarningLists = field(default_factory=WarningLists, init=False)
    commit: str | None = field(default=None, init=False)
    checked_at: datetime | None = field(default=None, init=False)
    fetched_at: datetime | None = field(default=None, init=False)
    error: str | None = field(default=None, init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)
    _last_forced: datetime | None = field(default=None, init=False)

    # --- matching (what NoiseFilter calls) -----------------------------------------------------

    def match(self, entity_type: str, value: str) -> list[WarningHit]:
        return self._lists.match(entity_type, value)

    def __len__(self) -> int:
        return len(self._lists)

    @property
    def lists(self) -> dict[str, tuple[WarningList, Any]]:
        return self._lists.lists

    # --- cache ---------------------------------------------------------------------------------

    def _state_path(self) -> Path | None:
        return self.cache_dir / STATE_FILE if self.cache_dir else None

    def _read_state(self) -> dict[str, Any]:
        path = self._state_path()
        if path is None or not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_state(self) -> None:
        path = self._state_path()
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{STATE_FILE}.tmp")
        tmp.write_text(
            json.dumps(
                {
                    "commit": self.commit,
                    "checked_at": _iso(self.checked_at),
                    "fetched_at": _iso(self.fetched_at),
                }
            ),
            encoding="utf-8",
        )
        tmp.replace(path)

    def _cached(self, commit: str) -> dict[str, WarningList]:
        """The selected lists cached for `commit`, each re-parsed (a missing or bad one is left
        out, so the next refresh downloads it)."""
        out: dict[str, WarningList] = {}
        if self.cache_dir is None:
            return out
        folder = self.cache_dir / commit
        for slug in self.config.lists:
            path = folder / f"{slug}.json"
            if not path.is_file():
                continue
            try:
                out[slug] = parse_misp_list(path.read_bytes(), slug=slug, commit=commit)
            except (OSError, WarningListError):
                log.warning("warninglists.cache_invalid", list=slug, commit=commit)
        return out

    def _install(self, commit: str, lists: dict[str, WarningList]) -> None:
        choices = self.config.lists
        self._lists = WarningLists(
            {slug: (wl, choices[slug].effect) for slug, wl in lists.items()},
            {s: c.block_only for s, c in choices.items() if c.block_only},
        )
        self.commit = commit

    def load_cache(self) -> bool:
        """Serve what the cache holds (written by this process or the other one). True when it
        changed what is served."""
        state = self._read_state()
        commit = state.get("commit")
        if not isinstance(commit, str) or not COMMIT_RE.match(commit):
            return False
        checked = _parse_time(state.get("checked_at"))
        if checked and (self.checked_at is None or checked > self.checked_at):
            self.checked_at = checked
            self.fetched_at = _parse_time(state.get("fetched_at")) or self.fetched_at
        if commit == self.commit and self._cached_names(commit) <= set(self._lists.lists):
            return False
        lists = self._cached(commit)
        if not lists:
            return False
        self._install(commit, lists)
        return True

    def _cached_names(self, commit: str) -> set[str]:
        if self.cache_dir is None:
            return set()
        folder = self.cache_dir / commit
        return {s for s in self.config.lists if (folder / f"{s}.json").is_file()}

    def _prune(self, keep: str) -> None:
        if self.cache_dir is None:
            return
        for child in self.cache_dir.iterdir():
            if child.is_dir() and COMMIT_RE.match(child.name) and child.name != keep:
                shutil.rmtree(child, ignore_errors=True)

    # --- refresh -------------------------------------------------------------------------------

    def due(self, now: datetime | None = None) -> bool:
        if not self.config.lists:
            return False
        if self.checked_at is None or len(self._lists) < len(self.config.lists):
            return True
        return (now or _now()) - self.checked_at >= self.refresh_after

    async def refresh(
        self, *, http: httpx.AsyncClient | None = None, force: bool = False
    ) -> dict[str, Any]:
        """Check GitHub when due (or forced), download the lists only for a new commit, and serve
        them. Never raises for a GitHub or cache failure: the status reports it."""
        async with self._lock:
            self.load_cache()
            now = _now()
            if force:
                if self._last_forced and now - self._last_forced < MIN_FORCED_INTERVAL:
                    return self.status()
                self._last_forced = now
            elif not self.due(now):
                return self.status()
            client = http or httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False)
            try:
                await self._refresh(client, now)
                self.error = None
            except FeedError as exc:
                self.error = str(exc)
                log.warning("warninglists.refresh_failed", error=self.error, commit=self.commit)
            except OSError as exc:
                self.error = f"cache not writable ({type(exc).__name__})"
                log.warning("warninglists.cache_failed", error=self.error)
            finally:
                if http is None:
                    await client.aclose()
            return self.status()

    async def _refresh(self, http: httpx.AsyncClient, now: datetime) -> None:
        commit = await resolve_commit(http, self.config.ref)
        have = self._cached(commit) if commit != self.commit else dict(self._lists_by_slug())
        missing = [slug for slug in self.config.lists if slug not in have]
        downloaded: dict[str, tuple[bytes, WarningList]] = {}
        for slug in missing:
            body = await _get(http, list_url(slug, commit), limit=MAX_LIST_BYTES, headers=HEADERS)
            try:
                downloaded[slug] = (body, parse_misp_list(body, slug=slug, commit=commit))
            except WarningListError as exc:
                raise FeedError(f"list {slug} is not usable: {exc}") from exc
        if self.cache_dir is not None and downloaded:
            folder = self.cache_dir / commit
            folder.mkdir(parents=True, exist_ok=True)
            for slug, (body, _) in downloaded.items():
                tmp = folder / f".{slug}.json.tmp"
                tmp.write_bytes(body)
                tmp.replace(folder / f"{slug}.json")
        lists = {**have, **{slug: wl for slug, (_, wl) in downloaded.items()}}
        previous = self.commit
        self._install(commit, lists)
        self.checked_at = now
        if downloaded or previous != commit:
            self.fetched_at = now
        self._write_state()
        if previous != commit:
            self._prune(commit)
            log.info(
                "warninglists.updated",
                commit=commit,
                previous=previous,
                lists={slug: len(wl.entries) for slug, wl in lists.items()},
            )

    def _lists_by_slug(self) -> dict[str, WarningList]:
        return {slug: wl for slug, (wl, _) in self._lists.lists.items()}

    # --- status --------------------------------------------------------------------------------

    def state(self, now: datetime | None = None) -> State:
        if not self.config.lists:
            return "off"
        if not len(self._lists):
            return "unavailable"
        if self.checked_at is None:
            return "stale"
        if (now or _now()) - self.checked_at >= self.refresh_after * STALE_FACTOR:
            return "stale"
        return "fresh" if len(self._lists) == len(self.config.lists) else "stale"

    def missing_pins(self) -> dict[str, list[str]]:
        """`block_only` entries no longer on their list upstream: they block nothing."""
        out: dict[str, list[str]] = {}
        for slug, choice in self.config.lists.items():
            if not choice.block_only or slug not in self._lists.lists:
                continue
            wl = self._lists.lists[slug][0]
            on_list = set(wl.entries)
            gone = [e for e in choice.block_only if _normalise(e, wl.type) not in on_list]
            if gone:
                out[slug] = gone
        return out

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state(),
            "repository": REPOSITORY,
            "ref": self.config.ref,
            "commit": self.commit,
            "checked_at": _iso(self.checked_at),
            "fetched_at": _iso(self.fetched_at),
            "refresh_hours": self.refresh_after.total_seconds() / 3600,
            "error": self.error,
            "lists": [
                {
                    "list": slug,
                    "name": wl.name,
                    "effect": effect,
                    "entries": len(wl.entries),
                }
                for slug, (wl, effect) in sorted(self._lists.lists.items())
            ],
            "selected": len(self.config.lists),
            "missing_lists": sorted(set(self.config.lists) - set(self._lists.lists)),
            "missing_pins": self.missing_pins(),
        }
