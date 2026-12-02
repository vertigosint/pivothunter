"""Modat Magnify API client (T2.21): host lookups (free) and host-level searches (quota).

Verified against the official OpenAPI spec and live calls with the analyst's free key on
2026-11-21 (https://api.magnify.modat.io/openapi.json, v1.90.0; account page
https://cms.magnify.modat.io/docs/account-management.md):

- Base ``https://api.magnify.modat.io``; the key travels in the ``Authorization`` header
  ("Prefixing the API key with ``Bearer`` is optional", spec description), never in a URL, and
  is never put in error text (httpx exceptions are re-raised with a header-stripped request).
- Endpoints used (allowlist, nothing else is reachable):
  - ``GET /host/{ip}/v1``: host details (``{"data": <host>}``). Live: a lookup spends no search
    quota (``/search/quotas/v1`` unchanged after it).
  - ``POST /host/search/v1``: JSON body ``{"query", "page", "page_size" 10..100, "facets"}``;
    answers ``page_nr, total_pages, total_records, page[]``. Live: each search spends one of the
    key's searches and one result per host returned (free key: 100 searches and 1,000 results a
    month, reset with the subscription; the counter lags about 30 s).
  - ``GET /search/quotas/v1``: ``search_quota, search_results_quota, remaining_search_quota,
    remaining_results_quota`` (management bucket, 10 requests/s, free).
  - Not used: service search (one row per service, a host-level pivot is what TIA needs),
    exports (Enterprise), facets (``dynamic-facets`` entitlement), DNS and history.
- Rate limit: the free key allows **1 request per 3 seconds** (live 429 body: "limit is 1
  request per 3 seconds", ``Retry-After: 3``). The client spaces calls by `MIN_INTERVAL_S` and
  retries 429 with a 3 s base delay.
- Analyst 2026-11-21: searches are planned by the agent with a daily cap
  (`modat_daily_search_budget`) and at most `MAX_PAGE_SIZE` hosts each; lookups are free.
- TODO(verify): the status Modat answers once a monthly allowance is spent (402 or 429 with
  another ``error_code`` assumed): both map to `ModatQuotaError`; the client also refuses a
  search when `/search/quotas/v1` shows no search or too few results left.

Queries (Magnify Query Language, MQL; field list from ``GET /search/spec/v1``, 2026-11-21): the
planner and the analyst may write MQL, but it never reaches the API as written. It is parsed,
every field checked against `FIELDS` and every value through its validator, then re-rendered by
`render_query`. What is sent is always the canonical render.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import (
    BaseSourceClient,
    SourceQuotaError,
    is_transient_http_error,
    with_retry,
)
from tia.gateway.sources.modat.normalise import (
    canonical_ip,
    normalise_host,
    normalise_search,
    normalise_search_page,
)
from tia.gateway.sources.query_regex import validate_pattern
from tia.gateway.sources.quota import QuotaStatus

MODAT_BASE = "https://api.magnify.modat.io"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_QUERY_CHARS = 1000  # the API allows 2,000 (SearchRequest.query maxLength)
MIN_PAGE_SIZE = 10  # documented minimum of `page_size`
MAX_PAGE_SIZE = 10  # analyst 2026-11-21: at most 10 hosts per search (1,000 results a month)
MIN_INTERVAL_S = 3.2  # free key: 1 request per 3 s (live 429, 2026-11-21)
QUOTA_CACHE_S = 60.0

_TEXT_RE = re.compile(r'^[^"\\\x00-\x1f\x7f]{1,128}$')
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (40, 62, 64)}
_INT32 = (-(2**31), 2**31 - 1)


class ModatError(RuntimeError):
    """Non-retryable Modat failure. Messages never contain the key or a request URL."""


class ModatQuotaError(ModatError, SourceQuotaError):
    """The key's monthly searches or results are spent: the engine skips the pivot (retryable)."""


class ModatTransientError(httpx.TransportError):
    """Non-JSON body from Modat: retry."""


# --- MQL rendering --------------------------------------------------------------------------


def _quoted(value: Any) -> str:
    """Text literal: always double-quoted. MQL has no documented escape, so quotes, backslashes
    and control characters are refused, never escaped."""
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


def _int_in(low: int, high: int, what: str) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if isinstance(value, bool):
            raise ValueError(f"expected {what}")
        try:
            number = int(str(value).strip())
        except ValueError:
            raise ValueError(f"expected {what}") from None
        if not low <= number <= high:
            raise ValueError(f"expected {what}")
        return str(number)

    return check


def _asn(value: Any) -> str:
    match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", str(value).strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        raise ValueError("expected an AS number")
    return str(int(match.group(1)))


def _ip(value: Any) -> str:
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError as exc:
        raise ValueError("expected an IP address") from exc


def _country(value: Any) -> str:
    text = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", text):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return text


@dataclass(frozen=True)
class Field:
    render: Callable[[Any], str]
    eq: str  # the MQL operator for TIA's `eq`
    exact: str | None = None  # the operator for `exact`, when the field has one
    in_list: bool = False  # `supports_value_list` in the spec
    regex: bool = False  # T2.25.c2: the spec lists `=~` and `==~` for the field
    numeric: bool = False  # T2.25.c2: the spec lists `>`, `<`, `>=`, `<=`


_CONTAINS = Field(_quoted, "~", exact="=")
_CONTAINS_RE = Field(_quoted, "~", exact="=", regex=True)  # text fields with `=~` / `==~`
HEADERS_FIELD = "http.headers"
COMPARISONS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")


def _header_group(value: Any, op: str) -> str:
    """`Name: value` -> `http.headers: (key = "Name" and value ~ "value")` (`=` for exact)."""
    name, sep, text = str(value).partition(":")
    name, text = name.strip(), text.strip()
    if not sep or not _HEADER_TOKEN.match(name) or not text:
        raise ValueError("expected a header line `Name: value`")
    if op not in ("eq", "neq", "exact"):
        raise ValueError("a header takes eq, neq or exact")
    token = (
        f"{HEADERS_FIELD}: (key = {_quoted(name)} and value "
        f"{'=' if op == 'exact' else '~'} {_quoted(text)})"
    )
    return f"not {token}" if op == "neq" else token  # text: case-insensitive contains / exact


# MQL field -> validator and operators. Names, types and operators from `GET /search/spec/v1`
# (host level, 2026-11-21); fields needing an entitlement the free key lacks (protocol, rdns,
# fqdns, JA4) are left out. Hashes, numbers, IPs and countries render bare like the spec's
# examples (`tls.jarm=07d1…`, `port=443`, `geo.country=US`); text is always quoted.
FIELDS: dict[str, Field] = {
    "ip": Field(_ip, "=", in_list=True),
    "port": Field(_int_in(1, 65535, "a port in 1..65535"), "=", in_list=True, numeric=True),
    "asn.number": Field(_asn, "=", in_list=True),
    "geo.country": Field(_country, "=", in_list=True),
    "tls.jarm": Field(_hex(62), "="),
    "tls.fingerprint_sha256": Field(_hex(64), "="),
    "tls.subject.common_name": _CONTAINS_RE,
    "tls.issuer.common_name": _CONTAINS_RE,
    "tls.subject.organization": _CONTAINS_RE,
    "tls.issuer.organization": _CONTAINS_RE,
    "tls.subject.organizational_unit": _CONTAINS_RE,
    "http.title": _CONTAINS_RE,
    "http.favicon.mmh3": Field(_int_in(*_INT32, "a 32-bit integer"), "="),
    "http.body_sha256": Field(_hex(64), "="),
    "http.body": Field(_quoted, "~"),  # contains only: `=` would be the whole body
    "banner": Field(_quoted, "~"),  # `~` (contains) and `==` only: no case-insensitive exact
    # T2.25 (ADR-0016 §2): the fields Athar's taxonomy needs, from `GET /search/spec/v1` read
    # live on 2026-11-29 (service and host levels, no entitlement required; operators as listed).
    "http.favicon.sha256": Field(_hex(64), "="),  # Athar http.favicon.sha256; spec: `=` only
    "http.body_mmh3": Field(_int_in(*_INT32, "a 32-bit integer"), "="),  # Athar http.body.mmh3
    "http.status_code": Field(_int_in(100, 599, "an HTTP status code"), "=", numeric=True),
    "tls.fingerprint_sha1": Field(_hex(40), "="),  # Athar tls.cert.sha1
    "tls.raw_subject": _CONTAINS_RE,  # Athar tls.cert.subject.dn
    "tls.raw_issuer": _CONTAINS_RE,  # Athar tls.cert.issuer.dn
    "tls.extensions.subject_alt_name.dns": _CONTAINS_RE,  # Athar tls.cert.san (DNS names)
    "ssh.server_id": _CONTAINS,  # Athar ssh.banner (`SSH-2.0-…`); spec operators `=`, `~`
    # T2.25.c: one header by name and value, the spec's key/value group ("http.headers: (key =
    # "Server" and value =~ …)", `supports_key_value_group`). The value is a `Name: value` line
    # (TIA's `http_header` token); rendered by `_header_group`.
    HEADERS_FIELD: Field(_quoted, "~", exact="="),
}
LIST_FIELDS = frozenset(name for name, f in FIELDS.items() if f.in_list)
MAX_LIST_VALUES = 10
MAX_CLAUSES = 8


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, "eq"|"neq"|"exact") | (name, [values], "in") -> one MQL
    clause. `neq` uses the `not` keyword, which the spec defines for every clause."""
    if not isinstance(item, list | tuple) or len(item) not in (2, 3):
        raise ValueError("each clause must be (field, value) or (field, value, op)")
    name, value = str(item[0]), item[1]
    op = str(item[2]) if len(item) == 3 else "eq"
    field = FIELDS.get(name)
    if field is None:
        raise ValueError(f"field {name!r} is not allowed; expected one of {sorted(FIELDS)}")
    if op == "in":
        if not field.in_list:
            raise ValueError(f"field {name!r} does not take a set")
        if not isinstance(value, list | tuple) or not 0 < len(value) <= MAX_LIST_VALUES:
            raise ValueError(f"`in` needs 1 to {MAX_LIST_VALUES} values")
        rendered = ",".join(dict.fromkeys(field.render(v) for v in value))
        return f"{name}={{{rendered}}}"
    if isinstance(value, list | tuple | dict):
        raise ValueError(f"{op} takes a single value")
    if name == HEADERS_FIELD:
        return _header_group(value, op)
    if op == "regex":
        # The value is RE2 text with Athar's semantics: case-sensitive unless `(?i)`. Modat's
        # `=~` is the case-insensitive match and `==~` the case-sensitive one (spec operators).
        if not field.regex:
            raise ValueError(f"field {name!r} does not take a regex")
        pattern = validate_pattern(value)
        if pattern.startswith("(?i)"):
            return f'{name}=~"{validate_pattern(pattern[4:])}"'
        return f'{name}==~"{pattern}"'
    if op in COMPARISONS:
        if not field.numeric:
            raise ValueError(f"field {name!r} does not take a comparison")
        return f"{name}{COMPARISONS[op]}{field.render(value)}"
    if op == "exact":
        if field.exact is None:
            raise ValueError(f"field {name!r} has no exact match")
        return f"{name}{field.exact}{field.render(value)}"
    if op not in ("eq", "neq"):
        raise ValueError("op must be eq, neq, exact, in, regex or a comparison")
    token = f"{name}{field.eq}{field.render(value)}"
    return f"not {token}" if op == "neq" else token


def render_query(clauses: list[Any], *, same_service: bool = False) -> str:
    """Clauses -> `field=value and field~"text" and not field=value`; junk raises ValueError.
    At least one positive clause is required (negations alone match the world).
    `same_service` (T2.25.c2) keeps the clauses on one service: `same_service( … )` (spec
    `not_keyword`; live count 2026-11-29: `same_service(port=443 and http.title~"nginx")`)."""
    if not isinstance(clauses, list) or not 0 < len(clauses) <= MAX_CLAUSES:
        raise ValueError(f"a Modat query needs 1 to {MAX_CLAUSES} clauses")
    parts = [render_clause(item) for item in clauses]
    if all(p.startswith("not ") for p in parts):
        raise ValueError("a query needs at least one positive clause")
    query = " and ".join(parts)
    if same_service:
        query = f"same_service({query})"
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
class ModatRequest:
    op: str  # host | search
    method: str
    path: str
    body: dict[str, Any] | None
    subject: dict[str, Any] | None


def _search_request(
    filters: Any,
    page_size: Any,
    params: dict[str, Any] | None,
    same_service: bool = False,
) -> ModatRequest:
    if isinstance(page_size, bool) or not isinstance(page_size, int):
        raise ValueError("page_size must be an integer")
    if not 0 < page_size <= MAX_PAGE_SIZE:
        raise ValueError(f"page_size must be 1..{MAX_PAGE_SIZE}")
    body = {
        "query": render_query(filters or [], same_service=same_service),
        "page": 1,
        "page_size": max(page_size, MIN_PAGE_SIZE),
        "facets": [],
    }
    subject = _subject(params) if params is not None else None
    return ModatRequest("search", "POST", "/host/search/v1", body, subject)


class ModatSourceClient(BaseSourceClient):
    name = "modat"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = MIN_INTERVAL_S,
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 3.0,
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
        self._quota_cache: tuple[float, dict[str, int] | None] | None = None

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings)."""
        self._key = api_key or None
        self.enabled = self._key is not None
        self._quota_cache = None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> ModatRequest:
        """Validated params -> one allowlisted request. Nothing here is ever concatenated."""
        p = query.params
        op = p.get("op")
        if op == "host":
            _, ip = canonical_ip(p.get("ip") or "")
            return ModatRequest("host", "GET", f"/host/{quote(ip, safe='')}/v1", None, None)
        if op == "search":
            return _search_request(p.get("filters"), p.get("page_size", MAX_PAGE_SIZE), p)
        raise ValueError("op must be one of: host, search")

    # --- live quota (steps._quota_block) -------------------------------------------------

    async def _quota_state(self) -> dict[str, int] | None:
        """`GET /search/quotas/v1`, cached a minute; None when unknown (callers fall back to
        the local daily cap). Free: management bucket, no search spent."""
        if self._key is None:
            return None
        now = time.monotonic()
        if self._quota_cache and now - self._quota_cache[0] < QUOTA_CACHE_S:
            return self._quota_cache[1]
        state: dict[str, int] | None = None
        try:
            response = await self._http.get(
                f"{MODAT_BASE}/search/quotas/v1", headers={"Authorization": self._key}
            )
            if response.status_code == 200:
                data = response.json()
                keys = (
                    "search_quota",
                    "remaining_search_quota",
                    "search_results_quota",
                    "remaining_results_quota",
                )
                if isinstance(data, dict) and all(
                    isinstance(data.get(k), int) and not isinstance(data.get(k), bool) for k in keys
                ):
                    state = {k: int(data[k]) for k in keys}
        except (httpx.HTTPError, ValueError):
            state = None
        self._quota_cache = (now, state)
        return state

    async def quota_status(self) -> QuotaStatus | None:
        """Searches left this month, as the engine reads it before a counted call."""
        state = await self._quota_state()
        if state is None:
            return None
        allowed = state["search_quota"]
        return QuotaStatus("monthly", allowed - state["remaining_search_quota"], allowed)

    def spend(self, n: int = 1) -> None:
        """Count a search just sent until the next refresh (the provider's counter lags).
        Called by `tia.engine.steps._record_requests` after each counted call."""
        if self._quota_cache is None:
            return
        at, state = self._quota_cache
        if state is None:
            return
        self._quota_cache = (
            at,
            {**state, "remaining_search_quota": state["remaining_search_quota"] - n},
        )

    async def _check_results_left(self, page_size: int) -> None:
        state = await self._quota_state()
        if state is None:
            return
        if state["remaining_search_quota"] < 1:
            raise ModatQuotaError("Modat monthly searches spent for this key")
        if state["remaining_results_quota"] < page_size:
            raise ModatQuotaError("Modat monthly search results spent for this key")

    # --- calls ---------------------------------------------------------------------------

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        result, _ = await self._execute(self.build_request(query))
        return result

    async def search_page(
        self, filters: list[Any], *, page_size: int = MAX_PAGE_SIZE, same_service: bool = False
    ) -> tuple[SourceResult, dict[str, Any]]:
        """One host search with no subject entity: the result plus its stats ({total, returned,
        truncated, has_next_page}) for composite-query runs. Never cached."""
        if not self.enabled:
            raise ModatError("Modat is not configured (no API key)")
        # T2.25.e: `same_service` keeps the clauses on one service of the host
        request = _search_request(filters, page_size, None, same_service)
        result, stats = await self._execute(request)
        return result, stats or {"total": 0, "returned": 0}

    async def _execute(self, request: ModatRequest) -> tuple[SourceResult, dict[str, Any] | None]:
        page_stats: dict[str, Any] | None = None
        max_hits = int((request.body or {}).get("page_size", MAX_PAGE_SIZE))
        if request.op == "search":
            await self._check_results_left(max_hits)

        async def attempt() -> SourceResult:
            nonlocal page_stats
            status, raw = await self._send(request)
            if status == 404:
                return SourceResult(entities=[], relationships=[])  # unknown host
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise ModatTransientError("Modat returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise ModatError("unexpected Modat response shape")
            blob_ref = self.persist_raw(raw)
            if request.op == "host":
                entities, relationships = normalise_host(data)
            elif request.subject is not None:
                entities, relationships = normalise_search(
                    data, request.subject, max_hits=MAX_PAGE_SIZE
                )
            else:
                entities, relationships, page_stats = normalise_search_page(
                    data, max_hits=MAX_PAGE_SIZE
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

    async def _send(self, request: ModatRequest) -> tuple[int, bytes]:
        if self._key is None:
            raise ModatError("Modat is not configured")
        headers = {"Authorization": self._key, "Accept": "application/json"}
        try:
            async with self._http.stream(
                request.method, f"{MODAT_BASE}{request.path}", json=request.body, headers=headers
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise ModatError(f"Modat response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 404:
                    return status, bytes(raw)
                if (status == 429 and _rate_limited(bytes(raw))) or status >= 500:
                    response.raise_for_status()  # retried; the message is never surfaced
                if status >= 400:
                    raise _http_error(status, bytes(raw))
                return status, bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (the Authorization header holds the key), still retryable.
            raise httpx.HTTPStatusError(
                f"Modat HTTP {exc.response.status_code}",
                request=httpx.Request(request.method, f"{MODAT_BASE}{request.path}"),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"Modat transport error: {type(exc).__name__}") from None


def _detail(raw: bytes) -> dict[str, Any]:
    try:
        body = json.loads(raw)
    except ValueError:
        return {}
    detail = body.get("detail") if isinstance(body, dict) else None
    return detail if isinstance(detail, dict) else {}


def _rate_limited(raw: bytes) -> bool:
    """The live 429 of the per-3-seconds limit says `error_code: rate-limit-exceeded`."""
    return _detail(raw).get("error_code") == "rate-limit-exceeded"


def _http_error(status: int, raw: bytes) -> ModatError:
    """Map a 4xx to a typed error. Only Modat's own error code reaches the message, clipped:
    the free text and the `errors` list may echo the query."""
    code = str(_detail(raw).get("error_code") or "")[:48]
    if not re.fullmatch(r"[a-z0-9-]{0,48}", code):
        code = ""
    if status == 401:
        return ModatError("Modat rejected the API key (401)")
    if status in (402, 429):
        return ModatQuotaError(f"Modat quota spent ({status}{', ' + code if code else ''})")
    if status == 422:
        return ModatError("Modat refused the query (422)")
    return ModatError(f"Modat HTTP {status}{': ' + code if code else ''}")
