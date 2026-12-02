from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources import base
from tia.gateway.sources.base import (
    FakeSourceClient,
    RateLimiter,
    SourceQuotaError,
    is_transient_http_error,
    retry_after_seconds,
    with_retry,
)
from tia.gateway.sources.blob_store import RawBlobStore
from tia.gateway.sources.provenance import ProvenanceRecord, format_query_for_audit
from tia.gateway.sources.quota import QuotaTracker


@pytest.mark.asyncio
async def test_fake_source_cache_reduces_calls() -> None:
    client = FakeSourceClient(
        handler=lambda _q: SourceResult(
            entities=[{"type": "domain", "value": "x.example"}], relationships=[]
        )
    )
    q = SourceQuery(source="fake", normalised_key="domain:x.example", params={"v": "x.example"})
    await client.fetch(q)
    await client.fetch(q)
    assert client.call_count == 1


@pytest.mark.asyncio
async def test_disabled_source_returns_empty() -> None:
    client = FakeSourceClient()
    client.enabled = False
    result = await client.fetch(SourceQuery(source="fake", normalised_key="k", params={}))
    assert result.entities == []


def test_blob_store_content_addressed(tmp_path) -> None:
    store = RawBlobStore(tmp_path / "blobs")
    ref1 = store.put(b'{"a":1}')
    ref2 = store.put(b'{"a":1}')
    assert ref1 == ref2
    assert store.get(ref1) == b'{"a":1}'


def test_quota_tracker_enforces_limit() -> None:
    q = QuotaTracker()
    q.set_limit("shodan", 2)
    assert not q.would_exceed("shodan")
    q.record("shodan")
    q.record("shodan")
    assert q.remaining("shodan") == 0
    assert q.would_exceed("shodan")


@pytest.mark.asyncio
async def test_fetch_raises_a_quota_error_when_quota_exhausted() -> None:
    """Code review F-040: a spent quota is a skip with a reason, never an empty answer (which
    the analyst would read as "no results")."""
    quota = QuotaTracker()
    quota.set_limit("fake", 0)
    client = FakeSourceClient(quota=quota)
    with pytest.raises(SourceQuotaError, match="quota"):
        await client.fetch(SourceQuery(source="fake", normalised_key="k", params={}))
    assert client.call_count == 0


def _status_error(status: int, headers: dict[str, str] | None = None) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://api.example.test/x")
    return httpx.HTTPStatusError(
        f"HTTP {status}",
        request=request,
        response=httpx.Response(status, headers=headers or {}, request=request),
    )


class FakeClock:
    def __init__(self) -> None:
        self.slept: list[float] = []

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(base, "_sleep", fake.sleep)
    return fake


def _failing_then_ok(errors: list[BaseException]) -> tuple[list[int], Any]:
    calls: list[int] = []

    async def fn() -> str:
        calls.append(1)
        if errors:
            raise errors.pop(0)
        return "ok"

    return calls, fn


async def test_retry_waits_at_least_the_retry_after_seconds(clock: FakeClock) -> None:
    calls, fn = _failing_then_ok([_status_error(429, {"Retry-After": "3"})])
    assert await with_retry(fn, base_delay=0.01, retry_on=is_transient_http_error) == "ok"
    assert len(calls) == 2 and clock.slept[0] >= 3.0


async def test_retry_after_as_an_http_date() -> None:
    now = datetime(2026, 11, 22, 12, 0, 0, tzinfo=UTC)
    exc = _status_error(503, {"Retry-After": "Sun, 22 Nov 2026 12:00:07 GMT"})
    assert retry_after_seconds(exc, now) == 7.0
    assert retry_after_seconds(_status_error(503, {"Retry-After": "soon"}), now) is None
    assert retry_after_seconds(_status_error(500, {"Retry-After": "5"}), now) is None


async def test_a_retry_after_beyond_the_cap_is_raised_at_once(clock: FakeClock) -> None:
    calls, fn = _failing_then_ok([_status_error(429, {"Retry-After": "3600"})])
    with pytest.raises(httpx.HTTPStatusError):
        await with_retry(fn, retry_on=is_transient_http_error)
    assert len(calls) == 1 and clock.slept == []


async def test_the_limiter_spaces_every_attempt(clock: FakeClock) -> None:
    class CountingLimiter(RateLimiter):
        def __init__(self) -> None:
            super().__init__(0.0)
            self.acquired = 0

        async def acquire(self) -> None:
            self.acquired += 1

    limiter = CountingLimiter()
    calls, fn = _failing_then_ok([_status_error(503), _status_error(503)])
    await with_retry(fn, base_delay=0.0, retry_on=is_transient_http_error, limiter=limiter)
    assert len(calls) == 3 and limiter.acquired == 3, "retries go through the limiter too"


def test_provenance_strips_secrets_from_query() -> None:
    q = SourceQuery(
        source="rdap",
        normalised_key="domain:example.com",
        params={"domain": "example.com", "api_key": "sekret"},
    )
    text = format_query_for_audit(q)
    assert "sekret" not in text
    assert "***" in text
    rec = ProvenanceRecord.from_fetch(q, raw_blob_ref="sha256:abc")
    assert rec.raw_blob_ref == "sha256:abc"
    assert rec.source == "rdap"


@pytest.mark.asyncio
async def test_with_retry_eventually_succeeds() -> None:
    attempts = {"n": 0}

    async def flaky() -> SourceResult:
        attempts["n"] += 1
        if attempts["n"] < 2:
            raise RuntimeError("transient")
        return SourceResult(entities=[], relationships=[])

    result = await with_retry(flaky, attempts=3, base_delay=0.01)
    assert result.entities == []
    assert attempts["n"] == 2


@pytest.mark.asyncio
async def test_with_retry_stops_on_non_retryable_error() -> None:
    attempts = {"n": 0}

    async def fails() -> SourceResult:
        attempts["n"] += 1
        raise ValueError("permanent")

    with pytest.raises(ValueError):
        await with_retry(fails, attempts=3, base_delay=0.0, retry_on=lambda e: False)
    assert attempts["n"] == 1


def test_is_transient_http_error() -> None:
    import httpx

    from tia.gateway.sources.base import is_transient_http_error

    request = httpx.Request("GET", "https://example.org/")

    def status(code: int) -> httpx.HTTPStatusError:
        return httpx.HTTPStatusError(
            "x", request=request, response=httpx.Response(code, request=request)
        )

    assert is_transient_http_error(status(429))
    assert is_transient_http_error(status(503))
    assert not is_transient_http_error(status(404))
    assert is_transient_http_error(httpx.ReadTimeout("t", request=request))
    assert not is_transient_http_error(ValueError("x"))
