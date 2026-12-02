"""Shared source client infrastructure."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.blob_store import RawBlobStore, blob_ref, redact
from tia.gateway.sources.quota import QuotaTracker


class SourceQuotaError(RuntimeError):
    """The provider refused the request because the key's quota is spent. Callers skip the
    pivot (retryable later) instead of failing the run."""


class LocalQuotaExceeded(SourceQuotaError):
    """This client's own in-process request quota is spent: nothing was sent (code review F-040:
    an empty answer here read as "no results", a false negative)."""


class RateLimiter:
    def __init__(self, min_interval_seconds: float) -> None:
        self._interval = min_interval_seconds
        self._lock = asyncio.Lock()
        self._last: float = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._interval - (now - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()


class ResponseCache:
    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._ttl = ttl_seconds
        self._store: dict[str, tuple[float, SourceResult]] = {}

    def _key(self, query: SourceQuery) -> str:
        raw = json.dumps(
            {"source": query.source, "key": query.normalised_key, "params": query.params},
            sort_keys=True,
        )
        return hashlib.sha256(raw.encode()).hexdigest()

    def get(self, query: SourceQuery) -> SourceResult | None:
        key = self._key(query)
        entry = self._store.get(key)
        if not entry:
            return None
        expires, result = entry
        if time.monotonic() > expires:
            del self._store[key]
            return None
        return result

    def set(self, query: SourceQuery, result: SourceResult) -> None:
        self._store[self._key(query)] = (time.monotonic() + self._ttl, result)


_FETCHES: ContextVar[list[bool] | None] = ContextVar("tia_source_fetches", default=None)


@contextmanager
def trace_fetches() -> Iterator[list[bool]]:
    """Record, for each `fetch` awaited inside the block, whether it went to the network (True)
    or was served from the cache (False). A cached answer spends no quota (code review F-009)."""
    calls: list[bool] = []
    token = _FETCHES.set(calls)
    try:
        yield calls
    finally:
        _FETCHES.reset(token)


class BaseSourceClient(ABC):
    """Rate limiting, cache, and normalised-key lookup for OSINT clients."""

    name: str
    enabled: bool = True

    def __init__(
        self,
        *,
        min_interval_seconds: float = 0.2,
        cache_ttl_seconds: float = 300.0,
        blob_store: RawBlobStore | None = None,
        quota: QuotaTracker | None = None,
    ) -> None:
        self._limiter = RateLimiter(min_interval_seconds)
        self._cache = ResponseCache(cache_ttl_seconds)
        self._blob_store = blob_store
        self._quota = quota

    # Where a keyed client keeps its key (`rekey()` sets it); read only to redact the blobs.
    _KEY_ATTRIBUTES = ("_key", "_api_key", "_pat")

    def use_blob_store(self, store: RawBlobStore | None) -> None:
        """Keep every raw response from now on (code review F-003; `build_source_clients`)."""
        self._blob_store = store

    def _secret_values(self) -> list[str]:
        values = (getattr(self, name, None) for name in self._KEY_ATTRIBUTES)
        return [v for v in values if isinstance(v, str) and v]

    def persist_raw(self, raw: bytes) -> str:
        """Store the raw response and return its ref; the client's key never reaches a blob."""
        if self._blob_store is None:
            return blob_ref(redact(raw, self._secret_values()))
        return self._blob_store.put(raw, secrets=self._secret_values())

    @abstractmethod
    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult: ...

    async def fetch(self, query: SourceQuery) -> SourceResult:
        if not self.enabled:
            return SourceResult(entities=[], relationships=[])
        if self._quota is not None and self._quota.would_exceed(self.name):
            raise LocalQuotaExceeded(f"{self.name} request quota reached in this process")
        cached = self._cache.get(query)
        trace = _FETCHES.get()
        if cached is not None:
            if trace is not None:
                trace.append(False)
            return cached
        # No limiter here: each client passes `self._limiter` to `with_retry`, which spaces every
        # HTTP request, retries and sub-requests included (code review F-041).
        if trace is not None:
            trace.append(True)  # sent: a failed request counts against the quota too
        result = await self._fetch_uncached(query)
        if self._quota is not None:
            self._quota.record(self.name)
        self._cache.set(query, result)
        return result


def is_transient_http_error(exc: BaseException) -> bool:
    """Network failures, timeouts, 429 and 5xx are worth retrying; other 4xx are not."""
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or status >= 500
    return isinstance(exc, httpx.TransportError)


MAX_RETRY_AFTER_S = 120.0
"""Longest `Retry-After` a retry waits for. A provider asking for more (a window that resets in an
hour) gets no retry: the error is raised at once (code review F-041)."""

_sleep = asyncio.sleep  # replaced by a fake clock in tests


def retry_after_seconds(exc: BaseException, now: datetime | None = None) -> float | None:
    """The delay a 429 or 503 asks for in `Retry-After` (RFC 9110 §10.2.3: delay-seconds or an
    HTTP-date; https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3), or None."""
    if not isinstance(exc, httpx.HTTPStatusError):
        return None
    if exc.response.status_code not in (429, 503):
        return None
    value = exc.response.headers.get("retry-after", "").strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


async def with_retry[T](
    fn: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.5,
    jitter: bool = True,
    retry_on: Callable[[BaseException], bool] | None = None,
    limiter: RateLimiter | None = None,
    max_retry_after: float = MAX_RETRY_AFTER_S,
) -> T:
    """Exponential backoff with full jitter; ``retry_on`` limits which errors are retried.

    ``limiter`` is acquired before every attempt, so a retry is spaced like any other request.
    A 429/503 with a ``Retry-After`` waits at least that long, or is raised at once when it asks
    for more than ``max_retry_after`` (code review F-041)."""
    last_exc: Exception | None = None
    for attempt in range(attempts):
        if limiter is not None:
            await limiter.acquire()
        try:
            return await fn()
        except Exception as exc:  # noqa: BLE001 — boundary for HTTP clients
            if retry_on is not None and not retry_on(exc):
                raise
            last_exc = exc
            if attempt + 1 < attempts:
                delay = base_delay * (2**attempt)
                # Not security-sensitive: jitter only spreads retries out.
                wait = random.uniform(0, delay) if jitter else delay  # noqa: S311
                asked = retry_after_seconds(exc)
                if asked is not None:
                    if asked > max_retry_after:
                        raise
                    wait = max(wait, asked)
                await _sleep(wait)
    assert last_exc is not None
    raise last_exc


class FakeSourceClient(BaseSourceClient):
    """Test double for contract tests."""

    name = "fake"

    def __init__(
        self,
        handler: Callable[[SourceQuery], SourceResult] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(min_interval_seconds=0.0, cache_ttl_seconds=60.0, **kwargs)
        self._handler = handler or (lambda _q: SourceResult(entities=[], relationships=[]))
        self.call_count = 0

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        self.call_count += 1
        return self._handler(query)
