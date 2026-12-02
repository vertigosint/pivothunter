"""urlscan.io Search API client (T2.04): historical scan search only — never a scan submission.

Verified against the official docs and one live call on 2026-11-01:

- Base ``https://urlscan.io/api/v1/``; the API key goes in the ``API-Key`` header
  (https://docs.urlscan.io/pages/api-intro, checked 2026-11-01). The key travels in a header,
  never in the URL, and never in error text (httpx exceptions are re-raised with a
  header-stripped request). Live 2026-11-01: ``GET /api/v1/search/?q=domain:"example.com"&size=3``
  answered 200 with ``X-Rate-Limit-Action: search``.
- Search endpoint (https://docs.urlscan.io/apis/urlscan-openapi/search and
  https://docs.urlscan.io/pages/search-api-reference, checked 2026-11-01; live 200 on
  2026-11-01): ``GET /api/v1/search/?q=<query string>&size=<1..10000>&datasource=scans``
  (`q` is an Elasticsearch query string).
  Response: ``{"results": [...], "total": <exact count up to 10,000>, "took", "has_more"}``, plus
  ``search_date_limit_days`` when the history is limited — 365 days on the analyst's free account
  (seen live 2026-11-01). Each result is a scan summary (see ``normalise.py``); the verbatim live
  response is ``tests/fixtures/urlscan/search_domain_example_com.json``.
- Quotas (https://docs.urlscan.io/pages/api-rate-limits, checked 2026-11-01): per-action windows
  per minute / hour / day, fixed, resetting at UTC midnight; only HTTP 200 responses count; 429
  beyond. Every answer carries ``X-Rate-Limit-*`` headers (live 2026-11-01: scope ``user``,
  action ``search``, window ``minute``, limit 120, remaining 119 — the tightest window is shown,
  so the per-day number is not always visible). The analyst's key allows 1,000 searches/day
  (HR-05); TIA enforces that as ``urlscan_daily_search_budget`` through the ``api_calls`` table
  (like VirusTotal's daily cap) and maps a 429 to `UrlscanQuotaError` so the pivot skips as
  retryable instead of failing the run.
- OPSEC: search only. ``POST /api/v1/scan/`` (submission) is **never** called — the op allowlist
  below contains ``search`` only, so there is no code path to it. Submitting a scan would reach
  the target infrastructure (analyst rule 2026-11-01). TIA also never pages (``search_after`` is
  refused): one search returns ``total`` plus the first page, capped at `MAX_SIZE`.

The planner and the analyst may write the query-string syntax (ADR-0006 decision 2), but it
never reaches the API as written: `tia.engine.query_native` parses it (subset with UPPER-CASE
operators), checks every field against the allowlist below and every value through its own
validator, and this module re-renders the query canonically. What is sent is always
`render_query`'s output, never the text someone wrote. Values are always double-quoted; quotes,
backslashes and control characters are refused, not escaped. The quoted phrasing
``field:"value"`` was verified live on 2026-11-01 for ``domain``; the other fields' phrasing is
TODO(verify) with one search each on first use (same pattern as Censys T2.01).
"""

from __future__ import annotations

import ipaddress
import json
import re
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
from tia.gateway.sources.urlscan.normalise import (
    canonical_url,
    normalise_search,
    normalise_search_page,
)
from tia.trust.facts import FactValidationError, validate_domain

URLSCAN_BASE = "https://urlscan.io/api/v1"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
MAX_QUERY_CHARS = 1000
MAX_SIZE = 100  # one page per search, like the engine's SEARCH_PAGE_SIZE; the API allows 10,000
MAX_CLAUSES = 8

_TEXT_RE = re.compile(r'^[^"\\\x00-\x1f\x7f]{1,256}$')
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ASN_RE = re.compile(r"(?i)(?:AS)?([0-9]{1,10})")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")


class UrlscanError(RuntimeError):
    """Non-retryable urlscan failure. Messages never contain the API key or the request URL."""


class UrlscanQuotaError(UrlscanError, SourceQuotaError):
    """429: the search quota of the key is spent for this window. A `SourceQuotaError`, so the
    engine skips the pivot (retryable) instead of failing the run."""


class UrlscanTransientError(httpx.TransportError):
    """Non-JSON body from urlscan: retry."""


# --- query-string rendering ----------------------------------------------------------------


def _quoted(value: Any) -> str:
    """Text literal: always double-quoted; quotes, backslashes and control chars are refused,
    not escaped (Elasticsearch query strings have escapes, but refusing is safer)."""
    text = str(value).strip()
    if not _TEXT_RE.match(text):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{text}"'


def _domain(value: Any) -> str:
    try:
        return f'"{validate_domain(str(value).strip().lower())}"'
    except FactValidationError as exc:
        raise ValueError(str(exc)) from None


def _ip_or_cidr(value: Any) -> str:
    # The quoted phrasing of an ip/CIDR value is TODO(verify) live; the validator only lets
    # hex digits, dots, colons and one slash through, so no query-string metacharacter can pass.
    text = str(value).strip()
    try:
        if "/" in text:
            return f'"{ipaddress.ip_network(text, strict=False).compressed}"'
        return f'"{ipaddress.ip_address(text).compressed}"'
    except ValueError as exc:
        raise ValueError("expected an IP address or CIDR block") from exc


def _asn(value: Any) -> str:
    match = _ASN_RE.fullmatch(str(value).strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        raise ValueError("expected an AS number (AS prefix optional)")
    return f'"AS{int(match.group(1))}"'  # the docs say to search ASNs with the AS prefix


def _sha256(value: Any) -> str:
    text = str(value).strip().lower()
    if not _HEX64_RE.match(text):
        raise ValueError("expected a 64-hex SHA-256")
    return f'"{text}"'


def _url(value: Any) -> str:
    normalised = canonical_url(value)
    if normalised is None:
        raise ValueError("expected an http(s) URL with a domain or IP host")
    return f'"{normalised}"'


def _country(value: Any) -> str:
    text = str(value).strip().upper()
    if not _COUNTRY_RE.match(text):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return f'"{text}"'


# Search fields allowlist, checked against https://docs.urlscan.io/pages/search-api-reference
# (2026-11-01). `domain` = any contacted domain/subdomain; `page.*` = the page itself;
# `hash` = any SHA-256 of an HTTP response; `files.sha256` = downloaded files; `filename` =
# any requested URL. Wildcard/regex fields need a signed-in user and are not allowlisted.
FIELDS: dict[str, Callable[[Any], str]] = {
    "domain": _domain,
    "page.domain": _domain,
    "page.apexDomain": _domain,
    "ip": _ip_or_cidr,
    "page.ip": _ip_or_cidr,
    "asn": _asn,
    "page.asn": _asn,
    "hash": _sha256,
    "files.sha256": _sha256,
    "task.url": _url,
    "page.url": _url,
    "filename": _quoted,
    "page.country": _country,
}

# Fields accepting an OR set, e.g. `domain:("a.example" OR "b.example")`.
LIST_FIELDS = frozenset(
    {"domain", "page.domain", "page.apexDomain", "ip", "page.ip", "asn", "hash"}
)
MAX_LIST_VALUES = 10


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, op) | (name, [values], "in") -> one query-string clause."""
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
    """Clauses -> `field:"v" AND field:("a" OR "b") AND NOT field:"v"`; junk raises ValueError.

    At least one positive clause is required (a query of negations only matches the world).
    """
    if not isinstance(clauses, list) or not 0 < len(clauses) <= MAX_CLAUSES:
        raise ValueError(f"an urlscan query needs 1 to {MAX_CLAUSES} (field, value) clauses")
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
        or not 0 < len(subject["value"]) <= 2048
    ):
        raise ValueError("search needs subject={type, value}: the entity being pivoted on")
    return {"type": subject["type"], "value": subject["value"]}


# --- client -------------------------------------------------------------------------------


@dataclass(frozen=True)
class UrlscanRequest:
    op: str  # search — the only op; there is no code path to POST /scan/
    params: dict[str, str]
    subject: dict[str, Any] | None


def _search_request(filters: Any, size: Any, subject: dict[str, Any] | None) -> UrlscanRequest:
    """The only request urlscan ever gets: one page of a search, never a scan submission."""
    if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_SIZE:
        raise ValueError(f"size must be an integer in 1..{MAX_SIZE}")
    return UrlscanRequest(
        op="search",
        params={"q": render_query(filters or []), "size": str(size), "datasource": "scans"},
        subject=subject,
    )


class UrlscanSourceClient(BaseSourceClient):
    name = "urlscan"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = 1.0,  # live minute window: 120 searches (2026-11-01)
        cache_ttl_seconds: float = 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 1.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds, cache_ttl_seconds=cache_ttl_seconds, **kwargs
        )
        self._api_key = api_key or None
        self.enabled = self._api_key is not None  # no key: the source is disabled
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes
        # X-Rate-Limit-* headers of the last answer (observability only, never persisted).
        self.last_rate_limit: dict[str, str] = {}

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings).

        Called by `tia.secrets.reload` before a job; no key disables the source.
        """
        self._api_key = api_key or None
        self.enabled = self._api_key is not None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> UrlscanRequest:
        """Validated params -> one allowlisted request. Params go to httpx, never concatenated."""
        p = query.params
        op = p.get("op")
        if op != "search":  # allowlist: search only, submissions (POST /scan/) are impossible
            raise ValueError("op must be 'search' (urlscan submissions are never sent)")
        if p.get("search_after") is not None or p.get("collapse") is not None:
            raise ValueError("paging (search_after) and collapse are not used")
        datasource = p.get("datasource", "scans")
        if datasource != "scans":
            raise ValueError("datasource must be 'scans' (Pro-only datasources are not used)")
        return _search_request(p.get("filters"), p.get("size", MAX_SIZE), _subject(p))

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        result, _ = await self._execute(self.build_request(query))
        return result

    async def search_page(
        self, filters: list[Any], *, size: int = MAX_SIZE
    ) -> tuple[SourceResult, dict[str, Any]]:
        """One search (one request of the daily quota) with no subject entity: the result plus
        its stats ({total, has_more, returned, truncated, ...}) for composite-query runs
        (T2.07.b). Never cached: a hunting signature wants today's answer."""
        if not self.enabled:
            raise UrlscanError("urlscan is not configured (no API key)")
        request = _search_request(filters, size, None)
        result, stats = await self._execute(request)
        return result, stats or {"total": 0, "has_more": False, "returned": 0}

    async def _execute(self, request: UrlscanRequest) -> tuple[SourceResult, dict[str, Any] | None]:
        """Send the search; the stats are set only for a subject-less search."""
        page_stats: dict[str, Any] | None = None

        async def attempt() -> SourceResult:
            nonlocal page_stats
            status, raw = await self._send(request)
            if status == 404:
                return SourceResult(entities=[], relationships=[])
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise UrlscanTransientError("urlscan returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise UrlscanError("unexpected urlscan response shape")
            blob_ref = self.persist_raw(raw)
            max_results = int(request.params["size"])
            if request.subject is not None:
                entities, relationships = normalise_search(
                    data, request.subject, max_results=max_results
                )
            else:
                entities, relationships, page_stats = normalise_search_page(
                    data, max_results=max_results
                )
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

    async def _send(self, request: UrlscanRequest) -> tuple[int, bytes]:
        if self._api_key is None:  # fetch() already returns early when disabled
            raise UrlscanError("urlscan is not configured")
        headers = {"API-Key": self._api_key, "Accept": "application/json"}
        try:
            async with self._http.stream(
                "GET", f"{URLSCAN_BASE}/search/", params=request.params, headers=headers
            ) as response:
                self.last_rate_limit = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower().startswith("x-rate-limit")
                }
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise UrlscanError(f"urlscan response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 404:
                    return status, bytes(raw)
                if status == 429:
                    # Quota spent for this fixed window: not transient, do not retry — skip.
                    raise _http_error(status, bytes(raw))
                if status >= 500:
                    response.raise_for_status()  # retried; message never surfaced
                if status >= 400:
                    raise _http_error(status, bytes(raw))
                return status, bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (the API-Key header holds the key) but keep it retryable.
            raise httpx.HTTPStatusError(
                f"urlscan HTTP {exc.response.status_code}",
                request=httpx.Request("GET", f"{URLSCAN_BASE}/search/"),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"urlscan transport error: {type(exc).__name__}") from None


def _http_error(status: int, raw: bytes) -> UrlscanError:
    """Map a 4xx to a typed error. The body's message is clipped (it may echo our query) and
    never carries the key."""
    detail = ""
    try:
        body = json.loads(raw)
        if isinstance(body, dict):
            detail = str(body.get("message") or body.get("detail") or body.get("error") or "")[:160]
    except ValueError:
        pass
    if status == 401:
        return UrlscanError("urlscan rejected the API key (401)")
    if status == 403:
        return UrlscanError(f"urlscan HTTP 403 (Pro-only field or datasource?): {detail}")
    if status == 429:
        return UrlscanQuotaError(
            "urlscan search quota spent for this window (429): try again after the reset"
        )
    if status == 400:
        return UrlscanError(f"urlscan rejected the query (400): {detail}")
    return UrlscanError(f"urlscan HTTP {status}: {detail}" if detail else f"urlscan HTTP {status}")
