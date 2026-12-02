"""ZoomEye client (T2.23): `/v2/search`, a one-result probe first.

Verified against the official help centre ("Search Syntax" and "API Usage",
https://www.zoomeye.ai/help, read 2026-11-28 in the analyst's browser) and live calls with the
analyst's key the same day:

- Base ``https://api.zoomeye.ai``; the key travels in the ``API-KEY`` header, never in a URL, and
  is never put in error text (a 401 body echoes the key's last characters: it is never read
  out).
- Endpoints used (allowlist; nothing else is reachable, in particular never the on-demand scan,
  which reaches the target, nor exports or the bug-bounty search):
  - ``POST /v2/search`` with JSON ``{qbase64, page, pagesize, fields, sub_type}`` ->
    ``{code: 60000, total, data: [...], pagination, billing {charged, remaining}}``.
  - ``POST /v2/userinfo`` -> ``subscription {plan, points, zoomeye_points}`` (Settings check
    only; live: the points did not move).
- Cost, live 2026-11-28: **one point per record returned** (`billing.charged`); a query with no
  hit is charged 0; there is no free count: `pagesize: 0` returns (and charges) 10. The key's
  plan reads ``Community`` with 20,000 points plus 1,000,000 ZoomEye points.
- So every pivot probes with ``pagesize: 1`` (at most 1 point; the answer carries `total`), and
  searches only when ``1 < total <= fan-out`` (``total`` points). A total of 1 needs nothing
  more: the probe already holds the record. Analyst 2026-11-28: "Auto, daily cap", and higher
  caps than Shodan's (`zoomeye_daily_request_budget`, ANALYST TUNING).
- Rate limit, live: two requests within a second answered 429 (``code: 50000``, "rate limited");
  requests 4 s apart all passed, so the client spaces them `MIN_INTERVAL_S` apart and retries a
  429 as transient.

Queries: ZoomEye's own syntax (``field="value"``, ``==`` exact, ``&&``, ``!=``). TIA never sends
text someone wrote: clauses are typed (field from `FIELDS`, op, value), every value goes through
its field's validator and the string is rendered here. Live 2026-11-28 (counts with
``pagesize: 1``): an **unknown field silently counts 0** (``nosuchfield="x"``), so only fields
counted above 0 are allowlisted: ``ip``, ``domain``, ``hostname``, ``port``, ``asn``,
``ssl.jarm``, ``ssl.cert.fingerprint`` (**SHA-1**, case-insensitive; the SHA-256 of the same
certificate counted 0), ``ssl.cert.subject.cn``, ``ssl.cert.issuer.cn``, ``iconhash`` (Shodan's
mmh3 and an MD5 both counted), ``http.header.server``.
Sets (T2.23.b, live 2026-11-28): ``ssl.jarm="27d27d…" && port=443`` counted 95,628 and
``… && port=8443`` 5,539; ``… && (port=443 || port=8443)`` counted 101,167, their sum: the
grouped ``||`` is a real OR, so an `in` clause renders that way.
"""

from __future__ import annotations

import base64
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
from tia.gateway.sources.zoomeye.normalise import (
    MAX_RECORDS,
    normalise_search,
    normalise_search_page,
)
from tia.trust.facts import FactValidationError, validate_domain

ZOOMEYE_BASE = "https://api.zoomeye.ai"
SEARCH_PATH = "/v2/search"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_QUERY_CHARS = 1000
PAGE_SIZE = MAX_RECORDS  # TIA's largest search page (100 records = 100 points at most)
MIN_INTERVAL_S = 3.0  # live: 1 s apart -> 429, 4 s apart -> fine
SUCCESS = 60000
# Fields asked for: what the normaliser reads. No Professional-plan hash is asked: on the
# analyst's key they are not returned, and asking for them costs nothing but is dead weight.
RETURN_FIELDS = (
    "ip,port,domain,url,ssl.jarm,ssl.ja3s,service,title,product,asn,organization.name,"
    "isp.name,country.name,ssl,update_time,rdns,banner,header,protocol,honeypot"
)

_TEXT_RE = re.compile(r'^[^"\\\x00-\x1f\x7f]{1,256}$')
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (32, 40, 62)}


class ZoomEyeError(RuntimeError):
    """Non-retryable ZoomEye failure. Messages never contain the key, a body or the query."""


class ZoomEyeQuotaError(ZoomEyeError, SourceQuotaError):
    """Points spent (or too few left for this page): the engine skips (retryable)."""


class ZoomEyeTransientError(httpx.TransportError):
    """Non-JSON body from ZoomEye: retry."""


# --- query rendering ------------------------------------------------------------------------


def _quoted(value: Any) -> str:
    """Text literal: always double-quoted; quotes, backslashes and control characters are
    refused, not escaped (ZoomEye escapes with `\\`, but refusing is safer)."""
    text = str(value).strip()
    if not _TEXT_RE.match(text):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{text}"'


def _hex(*lengths: int) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        text = str(value).strip().lower()
        if not any(_HEX[n].match(text) for n in lengths):
            raise ValueError(f"expected {' or '.join(map(str, lengths))} hexadecimal characters")
        return f'"{text}"'

    return check


def _ip(value: Any) -> str:
    try:
        return f'"{ipaddress.ip_address(str(value).strip()).compressed}"'
    except ValueError as exc:
        raise ValueError("expected an IP address") from exc


def _cidr(value: Any) -> str:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as exc:
        raise ValueError("expected a CIDR block") from exc
    if net.prefixlen < (16 if net.version == 4 else 32):
        raise ValueError("CIDR block too broad")
    return f'"{net.compressed}"'


def _number(low: int, high: int, label: str) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if isinstance(value, bool):
            raise ValueError(f"expected {label}")
        match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", str(value).strip())
        if not match or not low <= int(match.group(1)) <= high:
            raise ValueError(f"expected {label}")
        return str(int(match.group(1)))

    return check


def _favicon(value: Any) -> str:
    """Shodan's mmh3 (a signed 32-bit integer) or an MD5; both counted live."""
    text = str(value).strip().lower()
    if re.fullmatch(r"-?[0-9]{1,10}", text) and -(2**31) <= int(text) < 2**31:
        return f'"{int(text)}"'
    if _HEX[32].match(text):
        return f'"{text}"'
    raise ValueError("expected an mmh3 integer or an MD5")


def _country(value: Any) -> str:
    text = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", text):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return f'"{text}"'


def _domain(value: Any) -> str:
    try:
        return f'"{validate_domain(str(value).strip().lower())}"'
    except FactValidationError as exc:
        raise ValueError(str(exc)) from None


# field -> value validator/renderer (see the module docstring for the live checks).
FIELDS: dict[str, Callable[[Any], str]] = {
    "ip": _ip,
    "cidr": _cidr,  # documented ("Search for C-class IP range"); TODO(verify) live count
    "domain": _domain,  # matches the name and its subdomains (help centre)
    "hostname": _domain,
    "port": _number(1, 65535, "a port in 1..65535"),
    "asn": _number(1, 2**32 - 1, "an AS number"),
    "country": _country,  # documented; TODO(verify) live count
    "ssl.jarm": _hex(62),
    "ssl.cert.fingerprint": _hex(40),  # SHA-1 only (live: the SHA-256 counted 0)
    "ssl.cert.subject.cn": _quoted,
    "ssl.cert.issuer.cn": _quoted,
    "iconhash": _favicon,
    "http.header.server": _quoted,
    "title": _quoted,  # live 2026-11-29: `title="Mythic" && port=7443` counted 406
    # T2.25 (ADR-0016 §2), live 2026-11-29 (unknown fields count 0, so each is counted with a
    # common value): `http.body="nginx"` 106,559,208; `http.header="nginx"` 307,494,239 (the
    # whole header block); `ssl="Mythic" && port=7443` 721 (certificate text: the stand-in for
    # its O, OU and DN). `ssl.cert.subject.o` answers 403 "Not allowed filter contained" on the
    # analyst's plan, and `ssl.cert.subject.organization` counts 0: no certificate-O field.
    "http.body": _quoted,
    "http.header": _quoted,
    "ssl": _quoted,
}
# `==` is exact and case-sensitive (help centre); `=` "contains" for text, plain equality for
# hashes and numbers (live).
OPS = {"eq": "=", "exact": "==", "neq": "!="}
MAX_CLAUSES = 8
# T2.23.b: a set renders as `(port=443 || port=8443)` (help centre: `||` and `( )` grouping;
# live sum check 2026-11-28 in the module docstring). Only fields whose values are plain facts.
LIST_FIELDS = frozenset({"ip", "port", "asn", "country", "domain", "hostname"})
MAX_LIST_VALUES = 10


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, op) -> one ZoomEye clause."""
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
        terms = list(dict.fromkeys(f"{name}={render(v)}" for v in value))
        return terms[0] if len(terms) == 1 else f"({' || '.join(terms)})"
    if op not in OPS:
        raise ValueError(f"op must be one of {sorted(OPS)} or in")
    if isinstance(value, list | tuple | dict):
        raise ValueError("a clause takes a single value")
    return f"{name}{OPS[op]}{render(value)}"


def render_query(clauses: list[Any]) -> str:
    """Clauses -> `a="x" && b=="y" && c!="z"`; junk raises ValueError. At least one positive
    clause is required (negations alone match the world)."""
    if not isinstance(clauses, list) or not 0 < len(clauses) <= MAX_CLAUSES:
        raise ValueError(f"a ZoomEye query needs 1 to {MAX_CLAUSES} clauses")
    parts = [render_clause(item) for item in clauses]
    if all(not p.startswith("(") and "!=" in p.split('"', 1)[0] for p in parts):
        raise ValueError("a query needs at least one positive clause")
    query = " && ".join(parts)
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
class ZoomEyeRequest:
    op: str  # probe | search
    query: str
    pagesize: int
    subject: dict[str, Any] | None  # None: a composite-query run (stats beside the graph)


class ZoomEyeSourceClient(BaseSourceClient):
    name = "zoomeye"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = MIN_INTERVAL_S,
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 4.0,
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
        self._points_left: int | None = None  # from the last answer's `billing.remaining`

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings)."""
        self._key = api_key or None
        self.enabled = self._key is not None
        self._points_left = None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> ZoomEyeRequest:
        """Validated params -> one search request. Nothing here is ever concatenated."""
        p = query.params
        op = p.get("op")
        if op not in ("probe", "search"):
            raise ValueError("op must be one of: probe, search")
        q = render_query(p.get("filters") or [])
        subject = _subject(p)
        if op == "probe":
            return ZoomEyeRequest("probe", q, 1, subject)
        total = p.get("total")
        if isinstance(total, bool) or not isinstance(total, int) or not 1 < total <= PAGE_SIZE:
            raise ValueError(f"a search follows a probe total of 2..{PAGE_SIZE} (probe first)")
        return ZoomEyeRequest("search", q, total, subject)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        result, _ = await self._run(self.build_request(query))
        return result

    async def probe(
        self, filters: list[Any], *, size: int = PAGE_SIZE, search: bool = True
    ) -> tuple[SourceResult, dict[str, Any]]:
        """Composite-query runs (T2.23.b): a one-record probe (at most 1 point; the answer
        carries the total), then one search of `total` records only when 1 < total <= `size`
        (`total` points). A total of 1 is the probe's own record. Never cached. Stats:
        {total, returned, hosts, searched, requests, points}. `search=False` stops after the
        probe (a hunt counting a signature, T2.23.c)."""
        if not self.enabled:
            raise ZoomEyeError("ZoomEye is not configured (no API key)")
        if isinstance(size, bool) or not 0 < size <= PAGE_SIZE:
            raise ValueError(f"size must be 1..{PAGE_SIZE}")
        q = render_query(filters)
        first, stats = await self._run(ZoomEyeRequest("probe", q, 1, None))
        total = int(stats["total"])
        if total <= 1 or total > size or not search:
            kept = first if total == 1 else SourceResult(entities=[], relationships=[])
            return kept, {**stats, "searched": False, "requests": 1}
        result, page = await self._run(ZoomEyeRequest("search", q, total, None))
        points = int(stats.get("points") or 0) + int(page.get("points") or 0)
        return result, {**page, "searched": True, "requests": 2, "points": points}

    async def _run(self, request: ZoomEyeRequest) -> tuple[SourceResult, dict[str, Any]]:
        if (
            request.op == "search"
            and self._points_left is not None
            and self._points_left < request.pagesize
        ):
            raise ZoomEyeQuotaError("ZoomEye points left are fewer than this page would cost")
        stats: dict[str, Any] = {}

        async def attempt() -> SourceResult:
            nonlocal stats
            raw = await self._send(request)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise ZoomEyeTransientError("ZoomEye returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise ZoomEyeError("unexpected ZoomEye response shape")
            code = data.get("code")
            if code != SUCCESS:
                raise ZoomEyeError(f"ZoomEye refused the request (code {_code(code)})")
            total = data.get("total")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                raise ZoomEyeError("unexpected ZoomEye total")
            billing = data.get("billing")
            remaining = billing.get("remaining") if isinstance(billing, dict) else None
            if isinstance(remaining, int) and not isinstance(remaining, bool):
                self._points_left = remaining
            charged = billing.get("charged") if isinstance(billing, dict) else None
            points = charged if isinstance(charged, int) and not isinstance(charged, bool) else 0
            if request.subject is not None:
                entities, relationships = normalise_search(data, request.subject, total=total)
                stats = {"total": total, "points": points}
            else:
                entities, relationships, page = normalise_search_page(data, total=total)
                stats = {**page, "points": points}
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=self.persist_raw(raw)
            )

        result = await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )
        return result, stats

    async def _send(self, request: ZoomEyeRequest) -> bytes:
        if self._key is None:
            raise ZoomEyeError("ZoomEye is not configured")
        body = {
            "qbase64": base64.b64encode(request.query.encode()).decode(),
            "page": 1,
            "pagesize": request.pagesize,
            "fields": RETURN_FIELDS,
            "sub_type": "all",
        }
        headers = {"API-KEY": self._key, "Accept": "application/json"}
        url = f"{ZOOMEYE_BASE}{SEARCH_PATH}"
        try:
            async with self._http.stream("POST", url, json=body, headers=headers) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise ZoomEyeError(f"ZoomEye response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 429 or status >= 500:
                    response.raise_for_status()  # retried; the message is never surfaced
                if status >= 400:
                    raise _http_error(status)
                return bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (API-KEY holds the key) and without the body.
            raise httpx.HTTPStatusError(
                f"ZoomEye HTTP {exc.response.status_code}",
                request=httpx.Request("POST", url),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"ZoomEye transport error: {type(exc).__name__}") from None


def _code(value: Any) -> str:
    return str(value) if isinstance(value, int) and not isinstance(value, bool) else "?"


def _http_error(status: int) -> ZoomEyeError:
    """A 4xx as a typed error with a fixed message (ZoomEye's text may echo the key)."""
    if status == 401:
        return ZoomEyeError("ZoomEye rejected the API key (401)")
    if status in (402, 403):
        return ZoomEyeQuotaError(
            f"ZoomEye refused the search for the key's plan or points ({status})"
        )
    if status == 400:
        return ZoomEyeError("ZoomEye refused the query (400)")
    return ZoomEyeError(f"ZoomEye HTTP {status}")
