"""ip-db.com IP Reputation API v1 client (T2.15): ``GET /api/v1/check/{ip}`` lookups only.

Verified against the official docs and OpenAPI spec on 2026-11-03, plus one live call with the
analyst's key on 2026-11-03 (``GET /check/185.220.101.45`` → 200; the verbatim response is
``tests/fixtures/ipdb/check_185_220_101_45_live.json`` — it confirmed the fields the docs
example omits, e.g. ``networkType``, ``asnName``/``asnDomain``/``asnDrop``, and a
``lastReportedAt`` without timezone offset, which the normaliser reads as UTC):

- Server ``https://ip-db.com/api/v1``; auth is the ``Key`` header
  (https://ip-db.com/en/api-docs and /openapi.json ``securitySchemes.ApiKey``, checked 2026-11-03).
  The key travels in a header, NEVER in the URL — the ``?key=`` query scheme exists only for
  firewall feed URLs, which TIA does not use — and never in error text (httpx exceptions are
  re-raised with a header-stripped request).
- Op allowlist: ``check`` only — ``GET /check/{ip}`` with an IPv4/IPv6 path parameter (OpenAPI
  ``/check/{ip}``, response schema ``CheckResult``, checked 2026-11-03). The v1 REST API is
  **IP-only**: the DNS record lookup at https://ip-db.com/en/dns-lookup is a website tool that
  queries the domain's authoritative nameservers LIVE (active, and not in the OpenAPI spec), so
  there is no key-based endpoint for it — domain→IP in TIA stays with the passive sources
  (``shodan.domain_resolve`` / ``shodan.domain_dns_records``, VirusTotal resolutions) or the
  opt-in active DoH transforms. There is also NO code path to ``POST /report`` (reporting an IP
  writes to a third party), ``GET /blacklist`` (paginated pool, 60/hour) or ``GET /feed.txt``
  (plain-text firewall feed, authenticated via ``?key=`` in the URL only).
- Quotas (api-docs "Rate limits", checked 2026-11-03): ``/check`` is limited per ACCOUNT (all
  keys of an account share one pool) to 1,000 requests/day on a free key, 10,000 with a verified
  e-mail, resetting at 00:00 Turkey time (UTC+3). 429 = limit reached; the body carries
  ``error``/``limit``/``resetsAt``. TIA enforces a local daily cap (``ipdb_daily_request_budget``,
  default 1,000) from the ``api_calls`` table per UTC day as a backstop — the provider's reset
  (UTC+3) stays authoritative — and maps 429 to `IpdbQuotaError` so the pivot skips as retryable
  instead of failing the run. Unlike VirusTotal (1 request/day), the T2.15 transforms carry no
  ``quota_requests``, so the agent planner may use them (analyst decision 2026-11-03).
- Errors (api-docs "Error codes" + OpenAPI, checked 2026-11-03): 400 invalid IP, 401 missing or
  invalid key, 429 limit reached; the body is ``{"error": "..."}``.

The IP is validated with ``ipaddress`` before any network call and passed to httpx as a quoted
path segment — never concatenated into a query string.
"""

from __future__ import annotations

import json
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
from tia.gateway.sources.ipdb.normalise import canonical_ip, normalise_check

IPDB_BASE = "https://ip-db.com/api/v1"
DEFAULT_MAX_BYTES = 1024 * 1024  # a /check report is ~2 KB; the cap guards a hostile response


class IpdbError(RuntimeError):
    """Non-retryable ip-db failure. Messages never contain the API key or the request URL."""


class IpdbQuotaError(IpdbError, SourceQuotaError):
    """429: the account's daily check limit is reached. A `SourceQuotaError`, so the engine skips
    the pivot (retryable after the reset) instead of failing the run."""


class IpdbTransientError(httpx.TransportError):
    """Non-JSON body from ip-db: retry."""


@dataclass(frozen=True)
class IpdbRequest:
    op: str  # check — the only op; there is no code path to /report, /blacklist or /feed.txt
    path: str
    ip: str


class IpdbSourceClient(BaseSourceClient):
    name = "ipdb"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        # no per-minute limit is documented for /check; 1 s spacing is conservative
        min_interval_seconds: float = 1.0,
        cache_ttl_seconds: float = 3600.0,  # the blocklist pool refreshes every 30 min (docs)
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

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings).

        Called by `tia.secrets.reload` before a job; no key disables the source.
        """
        self._api_key = api_key or None
        self.enabled = self._api_key is not None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> IpdbRequest:
        """Validated params -> one allowlisted request. Nothing is ever concatenated by hand:
        the IP is validated with `ipaddress` and quoted into the path."""
        p = query.params
        extra = set(p) - {"op", "ip"}
        if extra:
            raise ValueError(f"unexpected params for ipdb: {sorted(extra)}")
        if p.get("op") != "check":  # allowlist: check only, /report and /blacklist are impossible
            raise ValueError("op must be 'check' (ipdb reporting and pool feeds are never used)")
        _etype, ip = canonical_ip(p.get("ip") or "")
        return IpdbRequest("check", f"/check/{quote(ip, safe='')}", ip)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        request = self.build_request(query)
        etype, ip = canonical_ip(request.ip)
        subject = {"type": etype.value, "value": ip}

        async def attempt() -> SourceResult:
            status, raw = await self._send(request)
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise IpdbTransientError("ip-db returned a non-JSON body") from exc
            if not isinstance(data, dict):
                raise IpdbError("unexpected ip-db response shape")
            blob_ref = self.persist_raw(raw)
            entities, relationships = normalise_check(data, subject)
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=blob_ref
            )

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )

    async def _send(self, request: IpdbRequest) -> tuple[int, bytes]:
        if self._api_key is None:  # fetch() already returns early when disabled
            raise IpdbError("ipdb is not configured")
        headers = {"Key": self._api_key, "Accept": "application/json"}
        try:
            async with self._http.stream(
                "GET", f"{IPDB_BASE}{request.path}", headers=headers
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > self._max_bytes:
                        raise IpdbError(f"ip-db response exceeds {self._max_bytes} bytes")
                status = response.status_code
                if status == 429:
                    raise _http_error(status, bytes(raw))  # daily limit: not transient, no retry
                if status >= 500:
                    response.raise_for_status()  # retried; message never surfaced
                if status >= 400:
                    raise _http_error(status, bytes(raw))
                return status, bytes(raw)
        except httpx.HTTPStatusError as exc:
            # Re-raise without headers (the Key header holds the key) but keep it retryable.
            raise httpx.HTTPStatusError(
                f"ipdb HTTP {exc.response.status_code}",
                request=httpx.Request("GET", f"{IPDB_BASE}{request.path}"),
                response=exc.response,
            ) from None
        except httpx.TransportError as exc:
            raise type(exc)(f"ipdb transport error: {type(exc).__name__}") from None


def _http_error(status: int, raw: bytes) -> IpdbError:
    """Map a 4xx to a typed error. The body is `{"error": "..."}`; the text is clipped and never
    carries the key."""
    detail = ""
    try:
        body = json.loads(raw)
        if isinstance(body, dict):
            detail = str(body.get("error") or "")[:160]
    except ValueError:
        pass
    if status == 400:
        return IpdbError(f"ip-db rejected the IP address (400): {detail}")
    if status == 401:
        return IpdbError("ip-db rejected the API key (401)")
    if status == 429:
        return IpdbQuotaError(
            f"ip-db daily check limit reached (429): {detail or 'try again after the reset'}"
        )
    return IpdbError(f"ipdb HTTP {status}: {detail}" if detail else f"ipdb HTTP {status}")
