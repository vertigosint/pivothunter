"""Netlas client (T2.22): `responses` count and search, count first.

Verified against the official OpenAPI spec, the field reference and live calls with the
analyst's free key on 2026-11-21 (https://cdn.netlas.io/netlas-openapi-3.0.json,
https://docs.netlas.io/automation/, https://docs.netlas.io/knowledge-base/field-reference/responses/):

- Base ``https://app.netlas.io/api``; the key travels as ``Authorization: Bearer <key>`` (the
  ``X-API-Key`` header is deprecated), never in a URL, and is never put in error text.
- Endpoints used (allowlist, nothing else is reachable; in particular never ``/scanner/``, which
  starts scans that reach the target, nor downloads):
  - ``GET /responses_count/?q=`` -> ``{"count": n}`` (exact under 1,000, estimated within 3%
    above). Live: 1 request of the day's 50, no coin.
  - ``GET /responses/?q=&start=0`` -> ``{"items": [{"data": …}]}``: up to 20 documents and **no
    total**. Live: 1 request plus 1 coin per document returned (2,500 coins a month).
  - ``GET /users/profile_data/`` -> ``requests_left {remained, limit}``, ``coins {left…}``.
    Live: free (the counter did not move).
- Analyst 2026-11-21 ("Count, then search"): count first; search only when 0 < total <= 20, so
  a broad pivot costs 1 request and no coin. The agent plans every transform within
  `netlas_daily_request_budget`.
- Free-plan limit, verified live 2026-11-21: searching certificate fields answers **403**
  "Search by the selected field is not available for this plan" and still spends a request, so
  no certificate field is on the allowlist; a 403 maps to `NetlasPlanError` (a skip).
- Rate limit: 60 search/count requests a minute (OpenAPI); 429 carries ``Retry-After``.

Queries (Lucene query syntax): the planner and the analyst may write it, but it never reaches the
API as written. It is parsed (`tia.engine.query_native`, the urlscan grammar with Netlas's
fields), every field checked against `FIELDS` and every value through its validator, then
re-rendered by `render_query`. Field names checked live with counts above 0 on 8.8.8.8
(2026-11-21: `ip`, `port`, `geo.country`, `whois.asn.number`, `host`, `jarm`,
`http.title.keyword`, `http.body_sha256`, `http.headers.server`; an unknown field counted 0).
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import (
    BaseSourceClient,
    SourceQuotaError,
    is_transient_http_error,
    with_retry,
)
from tia.gateway.sources.netlas.normalise import (
    MAX_DOCUMENTS,
    normalise_search,
    normalise_search_page,
)
from tia.gateway.sources.quota import QuotaStatus
from tia.trust.facts import FactValidationError, validate_domain

NETLAS_BASE = "https://app.netlas.io/api"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_QUERY_CHARS = 1000
PAGE_SIZE = MAX_DOCUMENTS  # documented: up to 20 results per search call
MIN_INTERVAL_S = 1.1  # 60 requests a minute
QUOTA_CACHE_S = 60.0

_TEXT_RE = re.compile(r'^[^"\\\x00-\x1f\x7f]{1,256}$')
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (62, 64)}


class NetlasError(RuntimeError):
    """Non-retryable Netlas failure. Messages never contain the key or a request URL."""


class NetlasQuotaError(NetlasError, SourceQuotaError):
    """The day's requests or the month's coins are spent: the engine skips (retryable)."""


class NetlasPlanError(NetlasError, SourceQuotaError):
    """403: the key's plan does not allow this search (certificate fields on a free key)."""


class NetlasTransientError(httpx.TransportError):
    """Non-JSON body from Netlas: retry."""


# --- Lucene rendering -----------------------------------------------------------------------


def _quoted(value: Any) -> str:
    """Text literal: always double-quoted; quotes, backslashes and control characters are
    refused, not escaped (Lucene has escapes, but refusing is safer)."""
    text = str(value).strip()
    if not _TEXT_RE.match(text):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{text}"'


def _hex(length: int) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        text = str(value).strip().lower()
        if not _HEX[length].match(text):
            raise ValueError(f"expected {length} hexadecimal characters")
        return text

    return check


def _ip(value: Any) -> str:
    try:
        return f'"{ipaddress.ip_address(str(value).strip()).compressed}"'
    except ValueError as exc:
        raise ValueError("expected an IP address") from exc


def _port(value: Any) -> str:
    if isinstance(value, bool):
        raise ValueError("expected a port in 1..65535")
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("expected a port in 1..65535") from None
    if not 0 < number < 65536:
        raise ValueError("expected a port in 1..65535")
    return str(number)


def _asn(value: Any) -> str:
    match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", str(value).strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        raise ValueError("expected an AS number")
    return str(int(match.group(1)))


def _country(value: Any) -> str:
    text = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", text):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return text


def _domain(value: Any) -> str:
    try:
        return f'"{validate_domain(str(value).strip().lower())}"'
    except FactValidationError as exc:
        raise ValueError(str(exc)) from None


# Lucene field -> value validator/renderer. Hashes, numbers and countries render bare like the
# documented examples (`jarm:2ad2…`, `port:443`, `geo.country:AU`); IPs, names and text quoted.
FIELDS: dict[str, Callable[[Any], str]] = {
    "ip": _ip,
    "host": _domain,
    "port": _port,
    "geo.country": _country,
    "whois.asn.number": _asn,
    "jarm": _hex(62),
    "http.body_sha256": _hex(64),
    # Documented (field reference); not counted live yet (no value at hand): TODO(verify).
    "http.favicon.hash_sha256": _hex(64),
    "http.headers.server": _quoted,
    "http.title": _quoted,  # full text (a phrase)
    "http.title.keyword": _quoted,  # the whole title, exact (documented example)
    "http.body": _quoted,  # full text only: HTML tags are not searchable (field reference)
}
LIST_FIELDS = frozenset({"ip", "host", "port", "geo.country", "whois.asn.number"})
MAX_LIST_VALUES = 10
MAX_CLAUSES = 8


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, op) | (name, [values], "in") -> one Lucene clause."""
    if not isinstance(item, list | tuple) or len(item) not in (2, 3):
        raise ValueError("each clause must be (field, value) or (field, value, op)")
    name, value = str(item[0]), item[1]
    op = str(item[2]) if len(item) == 3 else "eq"
    render = FIELDS.get(name)
    if render is None:
        raise ValueError(f"field {name!r} is not allowed; expected one of {sorted(FIELDS)}")
    if op == "in":
        if name not in LIST_FIELDS:
            raise ValueError(f"field {name!r} does not take a set (only {sorted(LIST_FIELDS)})")
        if not isinstance(value, list | tuple) or not 0 < len(value) <= MAX_LIST_VALUES:
            raise ValueError(f"`in` needs 1 to {MAX_LIST_VALUES} values")
        rendered = " OR ".join(dict.fromkeys(render(v) for v in value))
        return f"{name}:({rendered})"
    if op not in ("eq", "neq"):
        raise ValueError("op must be eq, neq or in")
    if isinstance(value, list | tuple | dict):
        raise ValueError("eq/neq take a single value")
    token = f"{name}:{render(value)}"
    return f"NOT {token}" if op == "neq" else token


def render_query(clauses: list[Any]) -> str:
    """Clauses -> `field:"v" AND field:(a OR b) AND NOT field:v`; junk raises ValueError.
    At least one positive clause is required (negations alone match the world)."""
    if not isinstance(clauses, list) or not 0 < len(clauses) <= MAX_CLAUSES:
        raise ValueError(f"a Netlas query needs 1 to {MAX_CLAUSES} clauses")
    parts = [render_clause(item) for item in clauses]
    if all(p.startswith("NOT ") for p in parts):
        raise ValueError("a query needs at least one positive clause")
    query = " AND ".join(parts)
    if len(query) > MAX_QUERY_CHARS:
        raise ValueError("query too long")
    return query


def _subject(params: dict[str, Any]) -> dict[str, Any]:
    subject = params.get("subject")
    if (
        not isinstance(subject, dict)
        or not isinstance(subject.get("type"), str)
        or not isinstance(subject.get("value"), str)
        or not 0 < len(subject["value"]) <= 512
    ):
        raise ValueError("search needs subject={type, value}: the entity being pivoted on")
    return {"type": subject["type"], "value": subject["value"]}


# --- client ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class NetlasRequest:
    op: str  # count | search
    path: str
    params: dict[str, str]
    subject: dict[str, Any] | None
    total: int | None = None  # the count a search follows, for its stats


class NetlasSourceClient(BaseSourceClient):
    name = "netlas"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = MIN_INTERVAL_S,
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 2.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds, cache_ttl_seconds=cache_ttl_seconds, **kwargs
        )
        self._key = api_key or None
        self.enabled = self._key is not None
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes
        self._account_cache: tuple[float, dict[str, int] | None] | None = None

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings)."""
        self._key = api_key or None
        self.enabled = self._key is not None
        self._account_cache = None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    # --- live quota (steps._quota_block) -------------------------------------------------

    async def _account(self) -> dict[str, int] | None:
        """`GET /users/profile_data/`, cached a minute; None when unknown. Free (live)."""
        if self._key is None:
            return None
        now = time.monotonic()
        if self._account_cache and now - self._account_cache[0] < QUOTA_CACHE_S:
            return self._account_cache[1]
        state: dict[str, int] | None = None
        try:
            response = await self._http.get(
                f"{NETLAS_BASE}/users/profile_data/",
                headers={"Authorization": f"Bearer {self._key}"},
            )
            if response.status_code == 200:
                data = response.json()
                left = data.get("requests_left") if isinstance(data, dict) else None
                coins = data.get("coins") if isinstance(data, dict) else None
                values = (
                    left.get("remained") if isinstance(left, dict) else None,
                    left.get("limit") if isinstance(left, dict) else None,
                    coins.get("left") if isinstance(coins, dict) else None,
                )
                if all(isinstance(v, int) and not isinstance(v, bool) for v in values):
                    state = {"remained": values[0], "limit": values[1], "coins": values[2]}  # type: ignore[dict-item]
        except (httpx.HTTPError, ValueError):
            state = None
        self._account_cache = (now, state)
        return state

    async def quota_status(self) -> QuotaStatus | None:
        """Requests left today, as the engine reads it before a counted call."""
        state = await self._account()
        if state is None:
            return None
        return QuotaStatus("daily", state["limit"] - state["remained"], state["limit"])

    def spend(self, n: int = 1) -> None:
        """Count requests just sent until the next refresh (`steps._record_requests`)."""
        if self._account_cache is None:
            return
        at, state = self._account_cache
        if state is None:
            return
        self._account_cache = (at, {**state, "remained": state["remained"] - n})

    # --- calls ---------------------------------------------------------------------------

    def build_request(self, query: SourceQuery) -> NetlasRequest:
        """Validated params -> one allowlisted request. Nothing here is ever concatenated."""
        p = query.params
        op = p.get("op")
        if op not in ("count", "search"):
            raise ValueError("op must be one of: count, search")
        q = render_query(p.get("filters") or [])
        subject = _subject(p)
        if op == "count":
            return NetlasRequest("count", "/responses_count/", {"q": q}, subject)
        total = p.get("total")
        if isinstance(total, bool) or not isinstance(total, int) or not 0 < total <= PAGE_SIZE:
            raise ValueError(f"a search follows a count of 1..{PAGE_SIZE} (count first)")
        return NetlasRequest("search", "/responses/", {"q": q, "start": "0"}, subject, total)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        request = self.build_request(query)
        if request.op == "count":
            # The frozen `SourceResult` has no stats: the total rides on the subject entity.
            total = await self._count(request)
            assert request.subject is not None
            subject = {**request.subject, "attributes": {"netlas_count": {"total": total}}}
            return SourceResult(entities=[subject], relationships=[])
        result, _ = await self._search(request)
        return result

    async def count(self, filters: list[Any]) -> int:
        """One count (1 request, no coin). Never cached: a pivot wants today's answer."""
        if not self.enabled:
            raise NetlasError("Netlas is not configured (no API key)")
        request = NetlasRequest("count", "/responses_count/", {"q": render_query(filters)}, None)
        return await self._count(request)

    async def search_page(
        self, filters: list[Any], *, total: int
    ) -> tuple[SourceResult, dict[str, Any]]:
        """One search after a count of `total` (1..20), no subject entity: the result plus its
        stats for composite-query runs. Never cached."""
        if not self.enabled:
            raise NetlasError("Netlas is not configured (no API key)")
        q = render_query(filters)
        if isinstance(total, bool) or not 0 < total <= PAGE_SIZE:
            raise ValueError(f"a search follows a count of 1..{PAGE_SIZE} (count first)")
        result, stats = await self._search(
            NetlasRequest("search", "/responses/", {"q": q, "start": "0"}, None, total)
        )
        return result, stats or {"total": total, "returned": 0}

    async def probe(self, filters: list[Any]) -> tuple[SourceResult, dict[str, Any]]:
        """Composite-query runs: count (1 request), then search only when 0 < total <= 20
        (1 more request, coins = documents). Stats: {total, searched, requests}."""
        total = await self.count(filters)
        if not 0 < total <= PAGE_SIZE:
            empty = SourceResult(entities=[], relationships=[])
            return empty, {"total": total, "returned": 0, "searched": False, "requests": 1}
        result, stats = await self.search_page(filters, total=total)
        return result, {**stats, "searched": True, "requests": 2}

    async def _count(self, request: NetlasRequest) -> int:
        async def attempt() -> int:
            raw = await self._send(request)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise NetlasTransientError("Netlas returned a non-JSON body") from exc
            count = data.get("count") if isinstance(data, dict) else None
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise NetlasError("unexpected Netlas count shape")
            return count

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )

    async def _search(self, request: NetlasRequest) -> tuple[SourceResult, dict[str, Any] | None]:
        state = await self._account()
        if state is not None and state["coins"] < PAGE_SIZE:
            raise NetlasQuotaError("Netlas coins spent for this month (a search costs up to 20)")
        total = int(request.total or 0)
        page_stats: dict[str, Any] | None = None

        async def attempt() -> SourceResult:
            nonlocal page_stats
            raw = await self._send(request)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise NetlasTransientError("Netlas returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise NetlasError("unexpected Netlas response shape")
            blob_ref = self.persist_raw(raw)
            if request.subject is not None:
                entities, relationships = normalise_search(data, request.subject, total=total)
            else:
                entities, relationships, page_stats = normalise_search_page(data, total=total)
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=blob_ref
            )

        result = await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )
        return result, page_stats

    async def _send(self, request: NetlasRequest) -> bytes:
        if self._key is None:
            raise NetlasError("Netlas is not configured")
        headers = {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}
        url = f"{NETLAS_BASE}{request.path}"
        try:
            async with self._http.stream(
                "GET", url, params=request.params, headers=headers
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise NetlasError(f"Netlas response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if (status == 429 and not _daily_limit(bytes(raw))) or status >= 500:
                    response.raise_for_status()  # retried; the message is never surfaced
                if status >= 400:
                    raise _http_error(status, bytes(raw))
                return bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (Authorization holds the key) and without the query.
            raise httpx.HTTPStatusError(
                f"Netlas HTTP {exc.response.status_code}",
                request=httpx.Request("GET", url),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"Netlas transport error: {type(exc).__name__}") from None


def _problem(raw: bytes) -> str:
    try:
        body = json.loads(raw)
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    text = str(body.get("detail") or body.get("title") or "")
    return text[:160]


def _daily_limit(raw: bytes) -> bool:
    """A 429 is either a throttle (retry) or the day's limit (skip): the OpenAPI lists
    "Daily request limit exceeded" and "Request throttled"."""
    return "daily" in _problem(raw).lower()


def _http_error(status: int, raw: bytes) -> NetlasError:
    """Map a 4xx to a typed error with a fixed message (Netlas's text may echo the query)."""
    if status == 401:
        return NetlasError("Netlas rejected the API key (401)")
    if status == 402:
        return NetlasQuotaError("Netlas coins spent for this month (402)")
    if status == 403:
        return NetlasPlanError("this Netlas search is not available on the key's plan (403)")
    if status == 429:
        return NetlasQuotaError("Netlas daily request limit reached (429)")
    if status == 400:
        return NetlasError("Netlas refused the query (400)")
    return NetlasError(f"Netlas HTTP {status}")
