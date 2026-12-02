"""Live DNS resolution over DNS-over-HTTPS (analyst request 2026-10-31: basic domain ↔ IP).

OPSEC: queries go to a public DoH resolver (Cloudflare by default), never from the analyst's IP
to the domain's nameservers. The resolver still asks the authoritative nameserver when the
answer is not cached, and that server may belong to the adversary: transforms using this source
are tagged `opsec: active` and stay disabled unless the analyst opts in (TIA_ACTIVE_TRANSFORMS).

Endpoint: ``GET <doh_url>?name=<name>&type=<A|AAAA|NS|PTR>`` with
``Accept: application/dns-json`` (Cloudflare and Google both serve this JSON format).
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import BaseSourceClient, is_transient_http_error, with_retry
from tia.gateway.sources.dns.normalise import (
    canonical_ip,
    normalise_ns,
    normalise_ptr,
    normalise_resolve,
    reverse_name,
)
from tia.trust.facts import validate_domain

DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
MAX_BYTES = 256 * 1024
CALLS = frozenset({"resolve", "ns", "ptr"})


class DnsError(RuntimeError):
    """Non-retryable DoH failure (bad payload, oversized answer)."""


class DnsSourceClient(BaseSourceClient):
    name = "dns"

    def __init__(
        self,
        *,
        doh_url: str = DEFAULT_DOH_URL,
        http: httpx.AsyncClient | None = None,
        min_interval_seconds: float = 0.1,
        cache_ttl_seconds: float = 300.0,
        attempts: int = 3,
        retry_base_delay: float = 0.5,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            **kwargs,
        )
        if not doh_url.startswith("https://"):
            raise ValueError("the DoH resolver URL must use https")
        self._doh_url = doh_url
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def _query(self, name: str, rtype: str) -> tuple[dict[str, Any], bytes]:
        async def once() -> tuple[dict[str, Any], bytes]:
            async with self._http.stream(
                "GET",
                self._doh_url,
                params={"name": name, "type": rtype},
                headers={"Accept": "application/dns-json"},
            ) as response:
                response.raise_for_status()
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > MAX_BYTES:
                        raise DnsError("DoH answer exceeds the size cap")
            try:
                payload = json.loads(raw)
            except ValueError:
                raise DnsError("DoH resolver returned a non-JSON body") from None
            if not isinstance(payload, dict):
                raise DnsError("DoH answer must be a JSON object")
            return payload, bytes(raw)

        return await with_retry(
            once,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        call = str(query.params.get("call"))
        if call not in CALLS:
            raise ValueError(f"unknown DNS call; expected one of {sorted(CALLS)}")
        if call == "ptr":
            _, ip = canonical_ip(query.params.get("ip"))
            payload, raw = await self._query(reverse_name(ip), "PTR")
            entities, relationships = normalise_ptr(payload, ip)
            blobs = [raw]
        else:
            domain = validate_domain(str(query.params.get("domain") or ""))
            if call == "ns":
                payload, raw = await self._query(domain, "NS")
                entities, relationships = normalise_ns(payload, domain)
                blobs = [raw]
            else:
                answers = [await self._query(domain, rtype) for rtype in ("A", "AAAA")]
                entities, relationships = normalise_resolve([p for p, _ in answers], domain)
                blobs = [r for _, r in answers]
        blob_ref = self.persist_raw(b"\n".join(blobs))
        return SourceResult(entities=entities, relationships=relationships, raw_blob_ref=blob_ref)
