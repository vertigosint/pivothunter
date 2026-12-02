"""VirusTotal API v3 client: read-only lookups (spec §6.2).

Docs: https://docs.virustotal.com/reference/overview (checked 2026-10-31)
- Base ``https://www.virustotal.com/api/v3``, key in the ``x-apikey`` header.
- Public API: 4 requests/minute, 500/day, 15.5k/month; 429 ``QuotaExceededError`` beyond.
- Used here: ``GET /domains/{d}``, ``/ip_addresses/{ip}``, ``/files/{hash}`` and the
  ``resolutions`` relationship of domains and IPs (passive DNS).
- ADR-0015 (2026-11-28): the same three reports with ``?relationships=`` (the report plus each
  relationship's first descriptors, in one request): files -> ``contacted_domains/ips/urls``,
  ``execution_parents``, ``dropped_files``, ``bundled_files``; domains and IPs ->
  ``communicating_files``, ``referrer_files``. All are "Everyone" in the official tables
  (https://docs.virustotal.com/reference/files, ``domains-object``, ``ip-object``).
- The analyst's key, read live 2026-11-28 (``overall_quotas``): 1 request a day, 31 a month,
  60 an hour, no Intelligence. One pivot is one request.

OPSEC: GET only. This client never uploads files, submits URLs or asks for a rescan (those
are visible to VirusTotal users, including the adversary). The endpoint path comes from an
allowlist and the subject is re-validated before it is placed in the path.
"""

from __future__ import annotations

import json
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
from tia.gateway.sources.quota import QuotaStatus  # re-exported: tests import it here
from tia.gateway.sources.virustotal.normalise import (
    ADDRESS_RELATIONSHIPS,
    FILE_RELATIONSHIPS,
    Normalised,
    canonical_hash,
    canonical_ip,
    normalise_address_files,
    normalise_domain_report,
    normalise_file_relationships,
    normalise_file_report,
    normalise_ip_report,
    normalise_resolutions,
)
from tia.trust.facts import validate_domain

VT_BASE = "https://www.virustotal.com/api/v3"
MAX_BYTES = 5 * 1024 * 1024
RESOLUTIONS_LIMIT = 40  # one request; the API caps a page at 40


class VirusTotalError(RuntimeError):
    """Non-retryable VirusTotal failure."""


class VirusTotalQuotaError(SourceQuotaError):
    """429: the hourly, daily or monthly quota of the key is spent."""


@dataclass(frozen=True)
class _Call:
    path: str  # `{}` = the canonical subject
    canonicalise: Callable[[Any], str]
    normalise: Callable[[dict[str, Any], str], Normalised]
    params: tuple[tuple[str, str], ...] = ()


def _domain(value: Any) -> str:
    return validate_domain(str(value))


def _ip(value: Any) -> str:
    return canonical_ip(value)[1]


CALLS: dict[str, _Call] = {
    "domain_report": _Call("/domains/{}", _domain, normalise_domain_report),
    "ip_report": _Call("/ip_addresses/{}", _ip, normalise_ip_report),
    "file_report": _Call("/files/{}", canonical_hash, normalise_file_report),
    "domain_resolutions": _Call(
        "/domains/{}/resolutions",
        _domain,
        lambda p, s: normalise_resolutions(p, "domain", s),
        (("limit", str(RESOLUTIONS_LIMIT)),),
    ),
    "ip_resolutions": _Call(
        "/ip_addresses/{}/resolutions",
        _ip,
        lambda p, s: normalise_resolutions(p, "ip", s),
        (("limit", str(RESOLUTIONS_LIMIT)),),
    ),
    # ADR-0015: the report plus several public relationships in one request
    # (`?relationships=a,b`, https://docs.virustotal.com/reference/relationships, 2026-11-28).
    "file_relationships": _Call(
        "/files/{}",
        canonical_hash,
        normalise_file_relationships,
        (("relationships", ",".join(FILE_RELATIONSHIPS)),),
    ),
    "domain_files": _Call(
        "/domains/{}",
        _domain,
        lambda p, s: normalise_address_files(p, "domain", s),
        (("relationships", ",".join(ADDRESS_RELATIONSHIPS)),),
    ),
    "ip_files": _Call(
        "/ip_addresses/{}",
        _ip,
        lambda p, s: normalise_address_files(p, "ip", s),
        (("relationships", ",".join(ADDRESS_RELATIONSHIPS)),),
    ),
}


class VirusTotalSourceClient(BaseSourceClient):
    name = "virustotal"

    def __init__(
        self,
        api_key: str | None,
        *,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = 15.0,  # public API: 4 requests per minute
        cache_ttl_seconds: float = 6 * 3600.0,
        attempts: int = 2,
        retry_base_delay: float = 2.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            **kwargs,
        )
        self._key = api_key or None
        self.enabled = self._key is not None
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._quota_cache: tuple[float, QuotaStatus | None] | None = None

    def rekey(self, api_key: str | None) -> None:
        """Swap the key in place (T1.36: set, replaced or removed from Settings).

        Called by `tia.secrets.reload` before a job; no key disables the source.
        """
        self._key = api_key or None
        self.enabled = self._key is not None
        self._quota_cache = None  # the cached quota belonged to the previous key

    async def quota_status(self) -> QuotaStatus | None:
        """Live quota of this key (`GET /users/{key}/overall_quotas`; does not count as a
        request). Keys differ a lot: the analyst's free key allows 1/day and 31/month
        (2026-10-31), not the documented 500/day. None when unknown: callers fall back to the
        local counter. Cached for a minute; logs mask the key (path segment redaction)."""
        if self._key is None:
            return None
        now = time.monotonic()
        if self._quota_cache and now - self._quota_cache[0] < 60:
            return self._quota_cache[1]
        status: QuotaStatus | None = None
        try:
            response = await self._http.get(
                f"{VT_BASE}/users/{quote(self._key, safe='')}/overall_quotas",
                headers={"x-apikey": self._key, "Accept": "application/json"},
            )
            if response.status_code == 200:
                status = _tightest(response.json())
        except (httpx.HTTPError, ValueError):
            status = None
        self._quota_cache = (now, status)
        return status

    def spend(self, n: int = 1) -> None:
        """Count requests just sent against the cached status until the next refresh."""
        if self._quota_cache is None:
            return
        at, status = self._quota_cache
        if status is not None:
            self._quota_cache = (at, QuotaStatus(status.window, status.used + n, status.allowed))

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> tuple[_Call, str, str, dict[str, str]]:
        call = CALLS.get(str(query.params.get("call")))
        if call is None:
            raise ValueError(f"unknown VirusTotal call; expected one of {sorted(CALLS)}")
        subject = call.canonicalise(query.params.get("subject"))
        url = VT_BASE + call.path.format(quote(subject, safe=""))
        return call, subject, url, dict(call.params)

    async def _get(self, url: str, params: dict[str, str]) -> bytes:
        if self._key is None:  # fetch() already returns early when disabled
            raise VirusTotalError("VirusTotal is not configured")
        async with self._http.stream(
            "GET",
            url,
            params=params,
            headers={"x-apikey": self._key, "Accept": "application/json"},
        ) as response:
            if response.status_code == 429:
                raise VirusTotalQuotaError("VirusTotal quota spent (429): try again later")
            if response.status_code == 404:
                return b'{"not_found": true}'
            if response.status_code in (401, 403):
                raise VirusTotalError("VirusTotal rejected the API key")
            response.raise_for_status()
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw += chunk
                if len(raw) > MAX_BYTES:
                    raise VirusTotalError("VirusTotal response exceeds the size cap")
            return bytes(raw)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        call, subject, url, params = self.build_request(query)

        async def attempt() -> SourceResult:
            raw = await self._get(url, params)
            try:
                payload = json.loads(raw)
            except ValueError:
                raise VirusTotalError("VirusTotal returned a non-JSON body") from None
            if not isinstance(payload, dict):
                raise VirusTotalError("VirusTotal payload must be a JSON object")
            if payload.get("not_found") is True:
                # Unknown to VirusTotal: say so on the entity instead of failing the pivot.
                etype = _subject_type(call, subject)
                entity = {"type": etype, "value": subject, "attributes": {"vt": {"known": False}}}
                return SourceResult(entities=[entity], relationships=[])
            entities, relationships = call.normalise(payload, subject)
            return SourceResult(
                entities=entities, relationships=relationships, raw_blob_ref=self.persist_raw(raw)
            )

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )


def _subject_type(call: _Call, subject: str) -> str:
    if call.canonicalise is _domain:
        return "domain"
    if call.canonicalise is _ip:
        return canonical_ip(subject)[0]
    return "file_hash"


def _tightest(payload: Any) -> QuotaStatus | None:
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return None
    found: list[QuotaStatus] = []
    for window in ("hourly", "daily", "monthly"):
        entry = data.get(f"api_requests_{window}")
        user = entry.get("user") if isinstance(entry, dict) else None
        if not isinstance(user, dict):
            continue
        used, allowed = user.get("used"), user.get("allowed")
        if isinstance(used, int) and isinstance(allowed, int) and allowed >= 0:
            found.append(QuotaStatus(window, used, allowed))
    return min(found, key=lambda q: q.remaining) if found else None
