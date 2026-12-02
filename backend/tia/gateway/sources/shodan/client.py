"""Shodan REST client (T1.10): host lookup, count with facets, search; credit-aware.

Docs: https://developer.shodan.io/api (verified 2026-10-30), filters
https://www.shodan.io/search/filters. Costs measured live with the analyst's key on 2026-10-30
(`/api-info` before and after): `host/{ip}` and `host/count` (even with filters and facets) spent
no query credit; `host/search` costs 1 credit when the query has a filter (always, here) and
1 more per page past the first. `ssl.cert.fingerprint` matches the SHA-1, not the SHA-256.

The dedicated DNS endpoints (https://developer.shodan.io/api, "DNS" section; credit rules on
https://help.shodan.io/the-basics/credit-types-explained — query credits are only spent on search
filters / page 2+) are **free and passive** (Shodan's own DNS database; no query reaches the
domain's nameservers). Verified live 2026-11-01 with `/api-info` before and after
(`query_credits` 98 → 98):
- ``GET /dns/resolve?hostnames={comma-list}`` → ``{"hostname": "ip" | null}``;
- ``GET /dns/domain/{domain}`` → ``{"domain", "subdomains", "tags", "more", "data": [{subdomain,
  type, value, options, last_seen}]}`` (A/AAAA/NS/MX/TXT/SOA/CNAME…).

The key travels as the `key` URL parameter (Shodan's only scheme): it must never reach logs or
error text. httpx exceptions (whose message contains the URL) are never surfaced, and the
logging redactor strips `?key=` (`tia.logging`).

The planner and the analyst may write Shodan's own syntax (ADR-0006 decision 2), but it never
reaches the API as written: `tia.engine.query_native` parses it, checks every filter against the
allowlist below and every value through its own validator, and this module re-renders the query
canonically. What is sent is always `render_query`'s output, never the text someone wrote.

Shared hostnames (HR-17 feedback, 2026-11-11): a host lookup also counts, for free, how many hosts
carry each of its `hostnames` (`host/count?query=hostname:<name>`, no credit, same rule as above;
checked live 2026-11-11: `hostname:dedicated.vsys.host` 23,789 hosts, a hoster's reverse DNS,
against 0 for the C2 domain `grenight.com`). The total is stored as the domain's
`shodan_hostname_hosts`; the noise filter tags it `shared_hostname` above the prevalence
threshold (config/noise/policy.yaml). A failed count only leaves the attribute out.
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
from tia.gateway.sources.quota import CreditStore, QuotaTracker
from tia.gateway.sources.shodan.normalise import (
    canonical_ip,
    normalise_count,
    normalise_dns_domain,
    normalise_dns_resolve,
    normalise_host,
    normalise_search,
)
from tia.gateway.sources.shodan.normalise import (
    facets as facets_of,
)
from tia.graph.vocabulary import ENTITY_TYPES, EntityType
from tia.logging import install_library_redaction
from tia.trust.facts import FactValidationError, validate_domain

# The key rides in the URL: redact httpx's request log even if logging is not configured yet.
install_library_redaction()

SHODAN_BASE = "https://api.shodan.io"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_QUERY_CHARS = 1000
# Free hostname counts per host lookup (1 request/second each): a host rarely has more names.
MAX_HOSTNAME_COUNTS = 4
_TEXT_RE = re.compile(r"^[^\"\\\x00-\x1f\x7f]{1,128}$")


class ShodanError(RuntimeError):
    """Non-retryable Shodan failure. Messages never contain the key or the request URL."""


class ShodanCreditError(ShodanError):
    """The call would spend credits the policy does not allow (budget, paging)."""


class ShodanQuotaError(ShodanCreditError, SourceQuotaError):
    """The monthly credit budget is reached, or Shodan answered 402 (no query credits left; the
    meaning of 402 is not in Shodan's docs, TODO(verify): https://developer.shodan.io/api). A
    `SourceQuotaError`, so the engine skips the pivot instead of failing the run (F-041)."""


class ShodanTransientError(httpx.TransportError):
    """Non-JSON body from Shodan: retry."""


# --- query rendering ----------------------------------------------------------------------


def _hex(length: int) -> Callable[[str], str]:
    pattern = re.compile(rf"^[0-9a-f]{{{length}}}$")

    def check(value: str) -> str:
        value = value.strip().lower()
        if not pattern.match(value):
            raise ValueError(f"expected {length} hex characters")
        return value

    return check


def _int32(value: str) -> str:
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("expected a signed 32-bit integer") from None
    if not -(2**31) <= number < 2**31:
        raise ValueError("expected a signed 32-bit integer")
    return str(number)


def _comparable_int(lo: int, hi: int, label: str) -> Callable[[str], str]:
    """Numeric filter accepting an optional `>` / `<` prefix (Shodan numeric comparisons and
    ranges, verified live 2026-11-05: `port:>1024`, `port:>1024,<6000`, `-port:>1024`).
    Error messages are static: they never echo the value (the native parser surfaces them)."""

    def check(value: str) -> str:
        raw = str(value).strip()
        prefix = ""
        if raw[:1] in (">", "<"):
            prefix, raw = raw[:1], raw[1:]
        try:
            number = int(raw)
        except ValueError:
            raise ValueError(f"expected {label}") from None
        if not lo <= number <= hi:
            raise ValueError(f"expected {label} between {lo} and {hi}")
        return f"{prefix}{number}"

    return check


_port = _comparable_int(1, 65535, "a port number")
_status = _comparable_int(100, 599, "an HTTP status code")
_pubkey_bits = _comparable_int(1, 16384, "a key size in bits")
_cipher_bits = _comparable_int(1, 16384, "a cipher size in bits")
_chain_count = _comparable_int(1, 64, "a chain length")


def _asn(value: str) -> str:
    match = re.fullmatch(r"(?i)(?:AS)?([0-9]{1,10})", str(value).strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        raise ValueError("expected an AS number")
    return f"AS{int(match.group(1))}"


def _net(value: str) -> str:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False).compressed
    except ValueError:
        raise ValueError("expected a CIDR, e.g. 203.0.113.0/24") from None


def _domain(value: str) -> str:
    try:
        return validate_domain(str(value).strip().lower())
    except FactValidationError as exc:
        raise ValueError(str(exc)) from None


def _country(value: str) -> str:
    value = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", value):
        raise ValueError("expected an ISO 3166 alpha-2 code")
    return value


def _serial(value: str) -> str:
    """Shodan stores the certificate serial as a decimal integer (banner `ssl.cert.serial`)."""
    value = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,80}", value):
        raise ValueError("expected the serial as a decimal integer")
    return value


def _bool(value: str) -> str:
    value = str(value).strip().lower()
    if value not in ("true", "false"):
        raise ValueError("expected true or false")
    return value


# ssl.version values are case-insensitive (live probe 2026-11-05: "TLSv1.3" matches); the
# canonical render is the lower-case form the facets show.
_SSL_VERSIONS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"})


def _ssl_version(value: str) -> str:
    version = str(value).strip().lower()
    if version not in _SSL_VERSIONS:
        raise ValueError("expected one of sslv2, sslv3, tlsv1, tlsv1.1, tlsv1.2, tlsv1.3")
    return version


def _quoted_text(value: str) -> str:
    """Free text is always quoted; quotes, backslashes and control chars are refused, not escaped
    (Shodan documents no escape sequence)."""
    value = str(value).strip()
    if not _TEXT_RE.match(value):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{value}"'


# Filter -> value validator/renderer. Names checked against the official filter page 2026-10-30;
# the T2.18.d additions below are on the official page (skills/source-shodan/references/syntax.md)
# and each was verified live with a free /shodan/host/count probe on 2026-11-05 (a non-zero total
# proves the filter exists: an unknown filter silently answers total: 0).
TEXT_FIELD = "text"  # T2.18.d pseudo-field: full-text search, rendered as a bare quoted phrase
FILTERS: dict[str, Callable[[str], str]] = {
    "ssl.cert.fingerprint": _hex(40),  # SHA-1 (verified live)
    "ssl.cert.serial": _serial,
    "ssl.jarm": _hex(62),
    "ssl.ja3s": _hex(32),
    "ssl.cert.subject.cn": _quoted_text,
    "ssl.cert.issuer.cn": _quoted_text,
    # T2.18.b: `ssl` searches the whole certificate text (subject/issuer O, OU, CN…); there is
    # no `ssl.cert.subject.o` filter (an unknown filter silently returns 0). `hash` is the banner
    # hash. Both on the official filter page and checked with a live count, 2026-11-05.
    "ssl": _quoted_text,
    "hash": _int32,
    "http.favicon.hash": _int32,
    "http.html_hash": _int32,
    "http.headers_hash": _int32,
    "http.server_hash": _int32,
    "http.title_hash": _int32,
    "http.title": _quoted_text,
    "ssh.hassh": _hex(32),
    "product": _quoted_text,
    "org": _quoted_text,
    "asn": _asn,
    "net": _net,
    "port": _port,
    "country": _country,
    "hostname": _domain,
    # T2.18.d (ADR-0006 decision 2): full text and the wider infrastructure-pivot filters, all
    # verified live 2026-11-05 with a free count (see the module docstring of query_native).
    TEXT_FIELD: _quoted_text,
    "http.html": _quoted_text,
    "http.status": _status,
    "http.component": _quoted_text,
    "http.component_category": _quoted_text,
    "http.waf": _quoted_text,
    "http.securitytxt": _quoted_text,
    "http.dom_hash": _int32,
    "http.robots_hash": _int32,
    "ssl.version": _ssl_version,
    "ssl.alpn": _quoted_text,
    "ssl.cert.pubkey.bits": _pubkey_bits,
    "ssl.cert.pubkey.type": _quoted_text,
    "ssl.cert.alg": _quoted_text,
    "ssl.cert.expired": _bool,
    "ssl.cert.extension": _quoted_text,
    "ssl.chain_count": _chain_count,
    "ssl.cipher.name": _quoted_text,
    "ssl.cipher.bits": _cipher_bits,
    "ssl.cipher.version": _quoted_text,
    "cloud.provider": _quoted_text,
    "cloud.region": _quoted_text,
    "cloud.service": _quoted_text,
    "has_ssl": _bool,
    "has_ipv6": _bool,
    "has_screenshot": _bool,
    "has_vuln": _bool,
}
# Facets checked with a live (free) count 2026-11-05; the hash facets turn a text hit into a typed
# rule (ADR-0006 reflex 8), `ssl.cert.subject.cn` shows how common a CN token is.
FACETS = frozenset(
    {
        "org",
        "asn",
        "country",
        "port",
        "product",
        "ssl.cert.issuer.cn",
        "ssl.cert.subject.cn",
        "ssl.jarm",
        "http.headers_hash",
        "http.html_hash",
        "hash",
    }
)


# Filters accepting a comma list (OR) in Shodan's documented syntax, e.g. `port:80,443`.
# Numeric filters also take comparison elements (`port:>1024,<6000` is a range); all verified
# live 2026-11-05 (plain lists and ranges probed with a free count). `asn` refuses comparisons
# (live probe: `asn:>1000` answers total 0, an unknown construct).
LIST_FILTERS = frozenset(
    {
        "port",
        "hostname",
        "ssl.version",
        "http.status",
        "ssl.cert.pubkey.bits",
        "ssl.cipher.bits",
        "ssl.chain_count",
    }
)
MAX_LIST_VALUES = 10


def render_clause(item: Any) -> str:
    """(name, value) | (name, value, "eq"|"neq") | (name, [values], "in") -> one query token.

    Values go through the filter's own validator; a negated clause is `-name:value`. The
    full-text pseudo-field `text` renders as the bare quoted phrase, never with a `text:` prefix.
    """
    if not isinstance(item, list | tuple) or len(item) not in (2, 3):
        raise ValueError("each filter must be (name, value) or (name, value, op)")
    name, value = str(item[0]), item[1]
    op = str(item[2]) if len(item) == 3 else "eq"
    render = FILTERS.get(name)
    if render is None:
        raise ValueError(f"filter {name!r} is not allowed; expected one of {sorted(FILTERS)}")
    if name == TEXT_FIELD:
        if op != "eq" or isinstance(value, list | tuple | dict):
            raise ValueError("a full-text term is a single phrase: not negated, not a list")
        return render(str(value))
    if op == "in":
        if name not in LIST_FILTERS:
            raise ValueError(f"filter {name!r} does not take a list (only {sorted(LIST_FILTERS)})")
        if not isinstance(value, list | tuple) or not 0 < len(value) <= MAX_LIST_VALUES:
            raise ValueError(f"`in` needs 1 to {MAX_LIST_VALUES} values")
        rendered = ",".join(dict.fromkeys(render(str(v)) for v in value))
        return f"{name}:{rendered}"
    if op not in ("eq", "neq"):
        raise ValueError("op must be eq, neq or in")
    if isinstance(value, list | tuple | dict):
        raise ValueError("eq/neq take a single value")
    token = f"{name}:{render(str(value))}"
    return f"-{token}" if op == "neq" else token


def render_query(filters: list[Any]) -> str:
    """Clauses -> `name:value -name:value name:"text" "full text phrase"`; anything unexpected
    raises ValueError.

    At least one positive clause is required (a query of exclusions only matches the world).
    """
    if not isinstance(filters, list) or not 0 < len(filters) <= 8:
        raise ValueError("a Shodan query needs 1 to 8 (filter, value) pairs")
    parts = [render_clause(item) for item in filters]
    if all(p.startswith("-") for p in parts):
        raise ValueError("a query needs at least one positive clause")
    query = " ".join(parts)
    if len(query) > MAX_QUERY_CHARS:
        raise ValueError("query too long")
    return query


def render_facets(facets: Any) -> str | None:
    if not facets:
        return None
    if not isinstance(facets, list) or len(facets) > 5:
        raise ValueError("facets: a list of at most 5 names")
    out = []
    for facet in facets:
        name, _, size = str(facet).partition(":")
        if name not in FACETS:
            raise ValueError(f"facet {name!r} is not allowed; expected one of {sorted(FACETS)}")
        n = int(size) if size else 10
        if not 0 < n <= 100:
            raise ValueError("facet size must be 1-100")
        out.append(f"{name}:{n}")
    return ",".join(out)


def _subject(params: dict[str, Any]) -> dict[str, Any]:
    subject = params.get("subject")
    if (
        not isinstance(subject, dict)
        or subject.get("type") not in ENTITY_TYPES
        or not isinstance(subject.get("value"), str)
        or not 0 < len(subject["value"]) <= 512
    ):
        raise ValueError("count/search need subject={type, value}: the entity being pivoted on")
    return {"type": subject["type"], "value": subject["value"]}


# --- client -------------------------------------------------------------------------------


@dataclass(frozen=True)
class ShodanRequest:
    op: str
    path: str
    params: dict[str, str]
    credits: int
    subject: dict[str, Any] | None


class ShodanSourceClient(BaseSourceClient):
    name = "shodan"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        credits: CreditStore | None = None,
        monthly_credit_budget: int | None = None,
        min_interval_seconds: float = 1.0,  # Shodan allows ~1 request/second
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 1.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds, cache_ttl_seconds=cache_ttl_seconds, **kwargs
        )
        self._key = api_key
        self.enabled = bool(api_key)  # no key: the source is disabled, fetch returns nothing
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
        self._key = api_key or None
        self.enabled = self._key is not None

    @property
    def credits_used(self) -> int:
        """Credits this client spent since it was built (the month's total is in the store)."""
        return self._spent_here

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> ShodanRequest:
        p = query.params
        op = p.get("op")
        if op == "host":
            _, ip = canonical_ip(p.get("ip") or query.normalised_key.split(":", 1)[-1])
            return ShodanRequest("host", f"/shodan/host/{ip}", {}, 0, None)
        if op in ("dns_resolve", "dns_domain"):
            # Free DNS endpoints (no query credit, verified live 2026-11-01); the domain is
            # validated before it is placed in the query string / path.
            domain = _domain(p.get("domain") or "")
            subject: dict[str, Any] | None = {"type": "domain", "value": domain}
            if op == "dns_resolve":
                return ShodanRequest(
                    "dns_resolve", "/dns/resolve", {"hostnames": domain}, 0, subject
                )
            return ShodanRequest(
                "dns_domain", f"/dns/domain/{quote(domain, safe='')}", {}, 0, subject
            )
        if op in ("count", "search"):
            params = {"query": render_query(p.get("filters") or [])}
            facets = render_facets(p.get("facets"))
            if facets:
                params["facets"] = facets
            credits = 0
            if op == "search":
                page = int(p.get("page", 1))
                if page < 1:
                    raise ValueError("page starts at 1")
                if page > 1 and p.get("allow_paging") is not True:
                    # Credit policy (source-shodan pack): no page 2+ without analyst approval.
                    raise ShodanCreditError("page 2+ needs analyst approval (allow_paging)")
                params["page"] = str(page)
                params["minify"] = "false"
                credits = 1
            # A free-form analyst query (search) may have no anchor entity; counts used by
            # transforms always describe one.
            subject = _subject(p) if op == "count" or p.get("subject") is not None else None
            return ShodanRequest(op, f"/shodan/host/{op}", params, credits, subject)
        raise ValueError("op must be one of: host, count, search, dns_resolve, dns_domain")

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        request = self.build_request(query)
        hold = None
        if request.credits:
            hold = await self._credits.reserve(
                self.name, request.credits, self._monthly_credit_budget
            )
            if hold is None:
                raise ShodanQuotaError("monthly Shodan credit budget reached")

        async def attempt() -> SourceResult:
            status, raw = await self._get_capped(request)
            if status == 404 and request.op in ("host", "dns_domain"):
                return SourceResult(entities=[], relationships=[])  # no data for this subject
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise ShodanTransientError("Shodan returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise ShodanError("unexpected Shodan response shape")
            blob_ref = self.persist_raw(raw)
            if request.op == "host":
                entities, relationships = normalise_host(data)
            elif request.op == "count":
                assert request.subject is not None
                entities, relationships = normalise_count(data, request.subject)
            elif request.op == "dns_resolve":
                assert request.subject is not None
                entities, relationships = normalise_dns_resolve(data, request.subject["value"])
            elif request.op == "dns_domain":
                assert request.subject is not None
                entities, relationships = normalise_dns_domain(data, request.subject["value"])
            else:
                entities, relationships = normalise_search(data, request.subject)
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=blob_ref
            )

        spent = 0
        try:
            result = await with_retry(
                attempt,
                attempts=self._attempts,
                base_delay=self._retry_base_delay,
                retry_on=is_transient_http_error,
                limiter=self._limiter,
            )
            spent = request.credits  # a failed search is not charged (only answers are counted)
        finally:
            if hold is not None:
                await self._credits.settle(hold, spent)
        self._spent_here += spent
        if request.op == "host":
            await self._count_hostnames(result)
        return result

    async def _count_hostnames(self, result: SourceResult) -> None:
        """Free count of the hosts sharing each hostname of this host (see the module notes)."""
        names = {
            str(r["src"])
            for r in result.relationships
            if (r.get("attributes") or {}).get("source_field") == "hostnames"
        }
        counted = 0
        for entity in result.entities:
            if entity.get("type") != EntityType.DOMAIN.value or entity.get("value") not in names:
                continue
            if counted >= MAX_HOSTNAME_COUNTS:
                break
            counted += 1
            try:
                stats = await self.count_stats([["hostname", entity["value"], "eq"]])
            except Exception:  # noqa: BLE001 - the host lookup stands without the count
                continue
            if isinstance(stats.get("total"), int):
                entity.setdefault("attributes", {})["shodan_hostname_hosts"] = stats["total"]

    async def count_stats(
        self, filters: list[Any], facets: list[str] | None = None
    ) -> dict[str, Any]:
        """Free `host/count` returning {query, total, facets} directly (query preview)."""
        if not self.enabled:
            raise ShodanError("Shodan is not configured (no API key)")
        params = {"query": render_query(filters)}
        rendered_facets = render_facets(facets)
        if rendered_facets:
            params["facets"] = rendered_facets
        request = ShodanRequest("count", "/shodan/host/count", params, 0, None)

        async def attempt() -> dict[str, Any]:
            _, raw = await self._get_capped(request)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise ShodanTransientError("Shodan returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise ShodanError("unexpected Shodan response shape")
            return data

        data = await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )
        total = data.get("total")
        return {
            "query": params["query"],
            "total": total if isinstance(total, int) else None,
            "facets": facets_of(data),
        }

    async def _get_capped(self, request: ShodanRequest) -> tuple[int, bytes]:
        params = {**request.params, "key": self._key or ""}
        try:
            async with self._http.stream(
                "GET",
                f"{SHODAN_BASE}{request.path}",
                params=params,
                headers={"Accept": "application/json"},
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise ShodanError(f"Shodan response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 404 and request.op in ("host", "dns_domain"):
                    return status, bytes(raw)
                if status == 429 or status >= 500:
                    response.raise_for_status()  # retried; message never surfaced
                if status == 402:
                    raise ShodanQuotaError(_error_message(status, bytes(raw)))
                if status >= 400:
                    raise ShodanError(_error_message(status, bytes(raw)))
                return status, bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without the URL (it holds the key) but keep it retryable for with_retry.
            raise httpx.HTTPStatusError(
                f"Shodan HTTP {exc.response.status_code}",
                request=httpx.Request("GET", f"{SHODAN_BASE}{request.path}"),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"Shodan transport error: {type(exc).__name__}") from None


def _error_message(status: int, raw: bytes) -> str:
    """Shodan explains errors as {"error": "..."}; clip it (it may echo our query)."""
    detail = ""
    try:
        body = json.loads(raw)
        if isinstance(body, dict):
            detail = str(body.get("error", ""))[:160]
    except ValueError:
        pass
    if status == 401:
        return "Shodan rejected the API key (401)"
    if status == 402:
        return "Shodan: no query credits left (402)"
    return f"Shodan HTTP {status}: {detail}" if detail else f"Shodan HTTP {status}"
