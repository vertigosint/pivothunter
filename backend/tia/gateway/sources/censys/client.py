"""Censys Platform API v3 client (T2.01): asset lookups (host by IP, certificate by SHA-256)
and CenQL search; credit-aware.

The legacy Search v2 API (search.censys.io) is retired for Free users; the current API is the
Platform API v3. Verified against the official docs and live calls on 2026-11-01:

- Base ``https://api.platform.censys.io/v3/``; auth is a Personal Access Token as
  ``Authorization: Bearer <PAT>`` (https://docs.censys.com/reference/get-started, checked
  2026-11-01; live 200 on 2026-11-01). The key travels in a header, never in the URL, and is
  never put in error text (httpx exceptions are re-raised with a header-stripped request).
- Endpoints used (https://docs.censys.com/reference/, checked 2026-11-01; live 200 on
  2026-11-01):
  - ``GET /v3/global/asset/host/{ip}`` — host ID is its IP (Accept
    ``application/vnd.censys.api.v3.host.v1+json``); response ``{"result": {"resource": …}}``.
  - ``GET /v3/global/asset/certificate/{sha256}`` — cert ID is its SHA-256 fingerprint (Accept
    ``application/vnd.censys.api.v3.certificate.v1+json``).
  - ``POST /v3/global/search/query`` — JSON body ``{"query": <CenQL>, "page_size": ≤100,
    "page_token": …}``; response ``result.hits`` / ``result.total_hits`` / ``next_page_token``
    (response shape TODO(verify) live: see credits below).
- Credits (https://docs.censys.com/docs/platform-credits-free-starter, checked 2026-11-01):
  **every** action costs 1 credit — entity lookup, any search query, each extra page, each
  aggregate. Censys Free = 100 credits/month plus 5 free API actions/day. There is **no free
  count** endpoint, so the count-first policy of Shodan cannot apply: one search with
  ``page_size=1``-style probing still costs 1 credit, and the search response itself carries
  ``total_hits`` (one call = count + first page).
- Tier limit verified live on 2026-11-01 with the analyst's key: ``POST /v3/global/search/query``
  answers **403 "This endpoint requires an organization ID for API access. Free users can only
  access this endpoint through the Platform UI."** A free PAT can therefore only use the asset
  lookup endpoints; search needs an organization (paid) plan. Search calls map that 403 to
  `CensysSearchUnavailable` (a `SourceQuotaError`), so the engine skips the pivot as retryable
  instead of failing the run.
- Rate limits (https://docs.censys.com/reference/get-started, checked 2026-11-22): "Requests
  that exceed your concurrency limit return a `429` error" (Free and Starter: 1 concurrent
  request per organization) and "Requests that exceed the RPS limit return a `503` error" (25
  RPS per client IP). Both are transient: retried with backoff, honouring a `Retry-After` if
  one is sent (none is documented). The client spaces every request, retries included, by 1 s
  (code review F-041). The docs give no status code for a spent credit wallet: 402 is mapped to
  `CensysCreditError` (TODO(verify): https://docs.censys.com/docs/platform-credits-free-starter).

The planner and the analyst may write CenQL (ADR-0006 decision 2), but it never reaches the API
as written: `tia.engine.query_native` parses it (AND/NOT subset), checks every field against the
allowlist below and every value through its own validator, and this module re-renders the query
canonically. What is sent is always `render_query`'s output, never the text someone wrote.
"""

from __future__ import annotations

import ipaddress
import json
import re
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
from tia.gateway.sources.censys.normalise import (
    canonical_ip,
    normalise_cert,
    normalise_host,
    normalise_search,
    normalise_search_page,
)
from tia.gateway.sources.query_regex import validate_pattern
from tia.gateway.sources.quota import CreditStore, QuotaTracker
from tia.trust.facts import FactValidationError, validate_domain

CENSYS_BASE = "https://api.platform.censys.io/v3"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_QUERY_CHARS = 1000
MAX_PAGE_SIZE = 100  # documented maximum of `page_size`

# Vendor Accept headers verified live 2026-11-01 (host and certificate lookups answered 200).
ACCEPT = {
    "host": "application/vnd.censys.api.v3.host.v1+json",
    "cert": "application/vnd.censys.api.v3.certificate.v1+json",
    "search": "application/json",
}

_TEXT_RE = re.compile(r'^[^"\\\x00-\x1f\x7f]{1,128}$')
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class CensysError(RuntimeError):
    """Non-retryable Censys failure. Messages never contain the token or the request URL."""


class CensysCreditError(CensysError, SourceQuotaError):
    """The call would spend credits the policy does not allow, or the wallet is empty (402/429).
    A `SourceQuotaError`, so the engine skips the pivot (retryable) instead of failing the run."""


class CensysSearchUnavailable(CensysError, SourceQuotaError):
    """403 from a free PAT: search needs an organization ID (paid plan). Retryable later."""


class CensysTransientError(httpx.TransportError):
    """Non-JSON body from Censys: retry."""


# --- CenQL rendering ----------------------------------------------------------------------


def _quoted(value: Any) -> str:
    """Text literal: always double-quoted; quotes, backslashes and control chars are refused,
    not escaped (CenQL has escape sequences, but refusing is safer than escaping)."""
    text = str(value).strip()
    if not _TEXT_RE.match(text):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{text}"'


def _hex64(value: Any) -> str:
    text = str(value).strip().lower()
    if not _HEX64_RE.match(text):
        raise ValueError("expected a 64-hex SHA-256 fingerprint")
    return f'"{text}"'


def _hex(length: int, what: str) -> Callable[[Any], str]:
    pattern = re.compile(rf"^[0-9a-f]{{{length}}}$")

    def check(value: Any) -> str:
        text = str(value).strip().lower()
        if not pattern.match(text):
            raise ValueError(f"expected {what} ({length} hex characters)")
        return f'"{text}"'

    return check


def _ip_or_cidr(value: Any) -> str:
    text = str(value).strip()
    try:
        if "/" in text:
            return f'"{ipaddress.ip_network(text, strict=False).compressed}"'
        return f'"{ipaddress.ip_address(text).compressed}"'
    except ValueError as exc:
        raise ValueError("expected an IP address or CIDR block") from exc


def _int(max_value: int) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if isinstance(value, bool):
            raise ValueError("expected an integer")
        try:
            number = int(str(value).strip())
        except ValueError:
            raise ValueError(f"expected an integer in 1..{max_value - 1}") from None
        if not 0 < number < max_value:
            raise ValueError(f"expected an integer in 1..{max_value - 1}")
        return str(number)

    return check


def _port(value: Any) -> str:
    return _int(65536)(value)


def _asn(value: Any) -> str:
    match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", str(value).strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        raise ValueError("expected an AS number")
    return str(int(match.group(1)))


def _domain(value: Any) -> str:
    try:
        return f'"{validate_domain(str(value).strip().lower())}"'
    except FactValidationError as exc:
        raise ValueError(str(exc)) from None


def _country(value: Any) -> str:
    text = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", text):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return f'"{text}"'


def _serial(value: Any) -> str:
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,80}", text):
        raise ValueError("expected the serial as a decimal integer")
    return f'"{text}"'


# CenQL field -> value validator/renderer. Field names checked against the Censys Query
# Language doc (https://docs.censys.com/docs/censys-query-language, 2026-11-01) and the live
# v3 host resource shape (2026-11-01). Live query validation needs an org plan:
# TODO(verify) each field with one search once an organization key is configured.
TEXT_FIELD = "text"  # T2.18.f pseudo-field: CenQL full text, rendered as a bare quoted term
FIELDS: dict[str, Callable[[Any], str]] = {
    "host.ip": _ip_or_cidr,
    "host.autonomous_system.asn": _asn,
    "host.services.port": _port,
    "host.services.protocol": _quoted,
    "host.services.cert.fingerprint_sha256": _hex64,
    # T1.32.g: SHA-256 of the first 64 KB of an HTTP body. Path from the Platform FAQ and
    # host dataset (https://docs.censys.com/docs/censys-platform-faq,
    # https://docs.censys.com/docs/platform-host-dataset, checked 2026-11-15).
    # TODO(verify): the value format (plain hex assumed; legacy Search used `sha256:<hex>`)
    # with one search once an organization key is configured.
    "host.services.endpoints.http.body_hash_sha256": _hex64,
    # T1.32.h: the page title and the first 64 KB of the body of an HTTP endpoint. Paths from the
    # host dataset doc (`host.services.endpoints.http.body`,
    # https://docs.censys.com/docs/platform-host-dataset) and the changelog that made the title a
    # CensEye pivot (`host.services.endpoints.http.html_title`,
    # https://docs.censys.com/changelog/july-21-2025), checked 2026-11-15; the analyst's own
    # Mythic rules use both. TODO(verify): contains-match semantics of `:` on these two fields
    # with one search once an organization key is configured.
    "host.services.endpoints.http.html_title": _quoted,
    "host.services.endpoints.http.body": _quoted,
    "host.dns.names": _domain,
    "host.location.country_code": _country,
    "cert.fingerprint_sha256": _hex64,
    "cert.names": _domain,
    "cert.parsed.subject_dn": _quoted,
    "cert.parsed.issuer_dn": _quoted,
    "cert.parsed.serial_number": _serial,
    # T2.25 (ADR-0016 §2): host paths the Censys docs write out, read 2026-11-29. Live query
    # validation still needs an organization key (TODO(verify) as above). Paths the docs only
    # imply (`host.services.cert.parsed.subject.common_name`, `…issuer_dn`, `…http.status_code`)
    # and the favicon mmh3 (`…favicons.hash_shodan`, used by Athar's converter, not in the docs)
    # stay out until checked in the in-app Data Definitions.
    # CenQL alias table, `org` row (https://docs.censys.com/docs/censys-query-language):
    "host.services.cert.parsed.subject.organization": _quoted,
    "host.services.cert.parsed.issuer.organization": _quoted,
    # CenQL alias table, `sha1` row:
    "host.services.cert.fingerprint_sha1": _hex(40, "a certificate SHA-1"),
    # "`*.jarm.fingerprint` | Text | The 62-byte JARM fingerprint of the service", for host
    # services (https://docs.censys.com/docs/platform-jarm-fingerprints). Not `…tls.jarm…`.
    "host.services.jarm.fingerprint": _hex(62, "a JARM fingerprint"),
    # "`host.services.endpoints.http.favicons.hash_md5`, and so on"
    # (https://docs.censys.com/docs/platform-host-dataset); SHA-256 in the alias table.
    "host.services.endpoints.http.favicons.hash_md5": _hex(32, "a favicon MD5"),
    "host.services.endpoints.http.favicons.hash_sha256": _hex(64, "a favicon SHA-256"),
    # "`*.tls.ja3s`" (platform-jarm-fingerprints page).
    "host.services.tls.ja3s": _hex(32, "a JA3S hash"),
    TEXT_FIELD: _quoted,
}

# T2.25.c2 (CenQL page, https://docs.censys.com/docs/censys-query-language, read 2026-11-29):
# `=~` "matches if the field's value matches against the given regex" (case-sensitive unless
# `(?i)`), on text fields; ranges `<`, `>`, `<=`, `>=` with quoted integers, on the port;
# `:*` "matches if the field contains any non-zero value". A one-service group is
# `host.services: ( … )` with the field names relative to the service ("Nested fields").
REGEX_FIELDS = frozenset(
    name for name, fn in FIELDS.items() if fn is _quoted and name != TEXT_FIELD
)
RANGE_FIELDS = frozenset({"host.services.port"})
COMPARISONS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
SERVICE_PREFIX = "host.services."

# Fields accepting a set (OR) in CenQL's documented syntax, e.g. `host.services.port:{80, 443}`.
LIST_FIELDS = frozenset({"host.services.port"})
MAX_LIST_VALUES = 10


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, "eq"|"neq"|"exact") | (name, [values], "in") -> one CenQL
    clause.

    Values go through the field's own validator: `eq` renders `field: value` (contains),
    `exact` renders `field = value` (T2.18.f), `neq` wraps in `not (…)`, `in` renders a set
    `field: {v1, v2}`. The full-text pseudo-field `text` renders as the bare quoted term.
    """
    if not isinstance(item, list | tuple) or len(item) not in (2, 3):
        raise ValueError("each clause must be (field, value) or (field, value, op)")
    name, value = str(item[0]), item[1]
    op = str(item[2]) if len(item) == 3 else "eq"
    render = FIELDS.get(name)
    if render is None:
        raise ValueError(f"field {name!r} is not allowed; expected one of {sorted(FIELDS)}")
    if name == TEXT_FIELD:
        if op != "eq" or isinstance(value, list | tuple | dict):
            raise ValueError("a full-text term is a single quoted phrase, not negated or a set")
        return render(value)
    if op == "in":
        if name not in LIST_FIELDS:
            raise ValueError(f"field {name!r} does not take a set (only {sorted(LIST_FIELDS)})")
        if not isinstance(value, list | tuple) or not 0 < len(value) <= MAX_LIST_VALUES:
            raise ValueError(f"`in` needs 1 to {MAX_LIST_VALUES} values")
        rendered = ", ".join(dict.fromkeys(render(v) for v in value))
        return f"{name}: {{{rendered}}}"
    if op == "exact":
        if isinstance(value, list | tuple | dict):
            raise ValueError("exact takes a single value")
        rendered = render(value)
        if rendered.isdigit():  # CenQL examples quote numbers and dates for `=`
            rendered = f'"{rendered}"'
        return f"{name} = {rendered}"
    if op == "regex":
        if name not in REGEX_FIELDS:
            raise ValueError(f"field {name!r} does not take a regex")
        return f'{name} =~ "{validate_pattern(value, anchored_ends=True)}"'
    if op in COMPARISONS:
        if name not in RANGE_FIELDS or isinstance(value, list | tuple | dict):
            raise ValueError(f"field {name!r} does not take a comparison")
        return f'{name} {COMPARISONS[op]} "{render(value)}"'
    if op == "exists":
        flag = str(value).lower()
        if flag not in ("true", "false"):
            raise ValueError("exists takes true or false")
        return f"{name}:*" if flag == "true" else f"not ({name}:*)"
    if op not in ("eq", "neq"):
        raise ValueError("op must be eq, neq, exact, in, regex, a comparison or exists")
    if isinstance(value, list | tuple | dict):
        raise ValueError("eq/neq take a single value")
    token = f"{name}: {render(value)}"
    return f"not ({token})" if op == "neq" else token


def render_query(clauses: list[Any], *, same_service: bool = False) -> str:
    """Clauses -> `field: value and field: {…} and not (field: value)`; junk raises ValueError.

    At least one positive clause is required (a query of negations only matches the world).
    `same_service` (T2.25.c2) keeps every clause on one service: `host.services: ( … )`, only
    for `host.services.*` fields, each clause rendered as above with its prefix moved out.
    """
    if not isinstance(clauses, list) or not 0 < len(clauses) <= 8:
        raise ValueError("a Censys query needs 1 to 8 (field, value) clauses")
    parts = [render_clause(item) for item in clauses]
    if all(p.startswith("not (") for p in parts):
        raise ValueError("a query needs at least one positive clause")
    if same_service:
        inner = []
        for part in parts:
            negated = part.startswith("not (")
            body = part[5:-1] if negated else part
            if not body.startswith(SERVICE_PREFIX):
                raise ValueError("only host.services fields go in a one-service group")
            body = body[len(SERVICE_PREFIX) :]
            inner.append(f"not ({body})" if negated else body)
        parts = ["host.services: (" + " and ".join(inner) + ")"]
    query = " and ".join(parts)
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


# --- client -------------------------------------------------------------------------------


@dataclass(frozen=True)
class CensysRequest:
    op: str  # host | cert | search
    method: str
    path: str
    body: dict[str, Any] | None
    subject: dict[str, Any] | None


def _search_request(
    filters: Any,
    page_size: Any,
    params: dict[str, Any] | None,
    same_service: bool = False,
) -> CensysRequest:
    """`params` given (catalog transforms): paging token allowed and a subject required; None
    (composite-query runs): first page only, stats returned beside the result."""
    body: dict[str, Any] = {"query": render_query(filters or [], same_service=same_service)}
    if isinstance(page_size, bool) or not isinstance(page_size, int):
        raise ValueError("page_size must be an integer")
    if not 0 < page_size <= MAX_PAGE_SIZE:
        raise ValueError(f"page_size must be 1..{MAX_PAGE_SIZE}")
    body["page_size"] = page_size
    subject = None
    if params is not None:
        page_token = params.get("page_token")
        if page_token is not None:
            if not isinstance(page_token, str) or not 0 < len(page_token) <= 512:
                raise ValueError("bad page_token")
            body["page_token"] = page_token
        subject = _subject(params)
    return CensysRequest("search", "POST", "/global/search/query", body, subject)


class CensysSourceClient(BaseSourceClient):
    name = "censys"

    def __init__(
        self,
        pat: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        credits: CreditStore | None = None,
        monthly_credit_budget: int | None = None,
        min_interval_seconds: float = 1.0,  # per-PAT rate limit: TODO(verify) exact value
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 1.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds, cache_ttl_seconds=cache_ttl_seconds, **kwargs
        )
        self._pat = pat or None
        self.enabled = self._pat is not None  # no key: the source is disabled
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
        self._owns_client = http is None
        # Monthly credit budget: Postgres in the stack (`DbCreditStore`, F-009), memory otherwise.
        self._credits: CreditStore = credits or QuotaTracker()
        self._monthly_credit_budget = monthly_credit_budget
        self._spent_here = 0  # credits this client spent in this process (tests, CLI output)
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings).

        Called by `tia.secrets.reload` before a job; no key disables the source.
        """
        self._pat = api_key or None
        self.enabled = self._pat is not None

    @property
    def credits_used(self) -> int:
        """Credits this client spent since it was built (the month's total is in the store)."""
        return self._spent_here

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> CensysRequest:
        """Validated params -> one allowlisted request. Nothing here is ever concatenated."""
        p = query.params
        op = p.get("op")
        if op == "host":
            _, ip = canonical_ip(p.get("ip") or "")
            return CensysRequest(
                "host", "GET", f"/global/asset/host/{quote(ip, safe='')}", None, None
            )
        if op == "cert":
            sha256 = str(p.get("sha256") or "").strip().lower()
            if not _HEX64_RE.match(sha256):
                raise ValueError("op=cert needs a 64-hex SHA-256 fingerprint")
            return CensysRequest("cert", "GET", f"/global/asset/certificate/{sha256}", None, None)
        if op == "search":
            return _search_request(p.get("filters"), p.get("page_size", MAX_PAGE_SIZE), p)
        raise ValueError("op must be one of: host, cert, search")

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        result, _ = await self._execute(self.build_request(query))
        return result

    async def search_page(
        self, filters: list[Any], *, page_size: int = MAX_PAGE_SIZE, same_service: bool = False
    ) -> tuple[SourceResult, dict[str, Any]]:
        """One search call (1 credit) with no subject entity: the result plus its stats
        ({total, returned, truncated, has_next_page, credits}) for composite-query runs
        (T2.07.b). Never cached: a hunting signature wants today's answer."""
        if not self.enabled:
            raise CensysError("Censys is not configured (no API key)")
        # T2.25.e: `same_service` keeps the clauses on one service of the host
        request = _search_request(filters, page_size, None, same_service)
        result, stats = await self._execute(request)
        return result, stats or {"total": 0, "returned": 0, "credits": 0}

    async def _execute(self, request: CensysRequest) -> tuple[SourceResult, dict[str, Any] | None]:
        """Send one allowlisted request; the stats are set only for a subject-less search."""
        # Every Censys action costs 1 credit (docs 2026-11-01): enforce the monthly budget first.
        hold = await self._credits.reserve(self.name, 1, self._monthly_credit_budget)
        if hold is None:
            raise CensysCreditError("monthly Censys credit budget reached")

        charged = False
        page_stats: dict[str, Any] | None = None

        async def attempt() -> SourceResult:
            nonlocal charged, page_stats
            status, raw = await self._send(request)
            if status == 404:
                return SourceResult(entities=[], relationships=[])  # unknown asset
            charged = True  # a 404 costs no credit; anything else does (docs 2026-11-01)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise CensysTransientError("Censys returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise CensysError("unexpected Censys response shape")
            blob_ref = self.persist_raw(raw)
            if request.op == "host":
                entities, relationships = normalise_host(data)
            elif request.op == "cert":
                entities, relationships = normalise_cert(data)
            elif request.subject is not None:
                entities, relationships = normalise_search(data, request.subject)
            else:
                max_hits = int((request.body or {}).get("page_size", MAX_PAGE_SIZE))
                entities, relationships, page_stats = normalise_search_page(data, max_hits=max_hits)
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=blob_ref
            )

        try:
            result = await with_retry(
                attempt,
                attempts=self._attempts,
                base_delay=self._retry_base_delay,
                retry_on=is_transient_http_error,
                limiter=self._limiter,
            )
        finally:
            # Settled even when the answer could not be read: it was charged all the same.
            await self._credits.settle(hold, 1 if charged else 0)
        if charged:
            self._spent_here += 1
        if page_stats is not None:
            page_stats["credits"] = 1 if charged else 0
        return result, page_stats

    async def _send(self, request: CensysRequest) -> tuple[int, bytes]:
        if self._pat is None:  # fetch() already returns early when disabled
            raise CensysError("Censys is not configured")
        headers = {
            "Authorization": f"Bearer {self._pat}",
            "Accept": ACCEPT[request.op],
        }
        try:
            async with self._http.stream(
                request.method,
                f"{CENSYS_BASE}{request.path}",
                json=request.body,
                headers=headers,
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise CensysError(f"Censys response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 404:
                    return status, bytes(raw)  # unknown asset: empty result, not an error
                if status == 429 or status >= 500:
                    response.raise_for_status()  # retried; message never surfaced
                if status >= 400:
                    raise _http_error(status, bytes(raw))
                return status, bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (the Authorization header holds the token) but keep it
            # retryable for with_retry.
            raise httpx.HTTPStatusError(
                f"Censys HTTP {exc.response.status_code}",
                request=httpx.Request(request.method, f"{CENSYS_BASE}{request.path}"),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"Censys transport error: {type(exc).__name__}") from None


def _http_error(status: int, raw: bytes) -> CensysError:
    """Map a 4xx to a typed error. Censys answers problem+json {"title", "status", "detail"};
    the detail is clipped (it may echo our input) and never carries the token."""
    detail = ""
    try:
        body = json.loads(raw)
        if isinstance(body, dict):
            detail = str(body.get("detail") or body.get("title") or "")[:160]
    except ValueError:
        pass
    if status == 401:
        return CensysError("Censys rejected the personal access token (401)")
    if status == 403 and "organization" in detail.lower():
        # Verified live 2026-11-01: a free PAT cannot search; lookups only.
        return CensysSearchUnavailable(
            "Censys search needs an organization (paid) plan; this free token can only look up "
            "hosts and certificates (403, verified 2026-11-01)"
        )
    if status == 402:  # 429 is the concurrency limit (retried above), not the wallet
        return CensysCreditError("Censys credit wallet spent (402): try again next month")
    return CensysError(f"Censys HTTP {status}: {detail}" if detail else f"Censys HTTP {status}")
