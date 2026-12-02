"""RIPEstat Data API client (spec §6.2: ASN, prefix, routing history).

Docs: https://stat.ripe.net/docs/02.data-api/ (verified 2026-10-30)
- URL: ``https://stat.ripe.net/data/<endpoint>/data.json?resource=…``
- Envelope: ``status`` ok|error|maintenance, ``status_code``, ``messages``, ``data``.
- Fair use: no request cap, register a ``sourceapp`` above ~1,000 requests/day,
  max 8 concurrent requests per IP (this client issues them one at a time).
Endpoint pages: network-info, as-overview, prefix-overview, routing-history under
https://stat.ripe.net/docs/data-api/api-endpoints/<endpoint>/
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import BaseSourceClient, is_transient_http_error, with_retry
from tia.gateway.sources.ripestat.normalise import (
    Normalised,
    RIPEstatValueError,
    canonical_asn,
    canonical_ip,
    canonical_prefix,
    normalise_as_overview,
    normalise_network_info,
    normalise_prefix_overview,
    normalise_routing_history,
)

RIPESTAT_BASE = "https://stat.ripe.net/data"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
_SOURCEAPP_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class RIPEstatError(RuntimeError):
    """Non-retryable RIPEstat failure (error status, malformed or oversized payload)."""


class RIPEstatTransientError(httpx.TransportError):
    """RIPEstat reported ``maintenance`` or sent a non-JSON body: retry."""


def _ip_or_prefix(value: Any) -> str:
    try:
        return canonical_ip(value)[1]
    except RIPEstatValueError:
        return canonical_prefix(value)


@dataclass(frozen=True)
class _Call:
    endpoint: str
    canonicalise: Callable[[Any], str]
    normalise: Callable[[dict[str, Any], str], Normalised]


# Allowlist: the endpoint path is never built from caller input.
CALLS: dict[str, _Call] = {
    "network_info": _Call("network-info", lambda v: canonical_ip(v)[1], normalise_network_info),
    "as_overview": _Call("as-overview", canonical_asn, normalise_as_overview),
    "prefix_overview": _Call("prefix-overview", canonical_prefix, normalise_prefix_overview),
    "routing_history": _Call("routing-history", _ip_or_prefix, normalise_routing_history),
}


class RIPEstatSourceClient(BaseSourceClient):
    name = "ripestat"

    def __init__(
        self,
        *,
        http: httpx.AsyncClient | None = None,
        sourceapp: str | None = None,
        min_interval_seconds: float = 0.25,
        cache_ttl_seconds: float = 6 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 1.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            **kwargs,
        )
        if sourceapp is not None and not _SOURCEAPP_RE.match(sourceapp):
            raise ValueError("sourceapp may only contain letters, digits, '-' and '_'")
        self._sourceapp = sourceapp
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    def build_request(self, query: SourceQuery) -> tuple[_Call, str, str, dict[str, str]]:
        """Validate call + resource; return (call, resource, url, params)."""
        call = CALLS.get(str(query.params.get("call")))
        if call is None:
            raise ValueError(f"unknown RIPEstat call; expected one of {sorted(CALLS)}")
        raw = query.params.get("resource") or query.normalised_key.split(":", 1)[-1]
        resource = call.canonicalise(raw)
        params = {"resource": resource}
        if self._sourceapp:
            params["sourceapp"] = self._sourceapp
        return call, resource, f"{RIPESTAT_BASE}/{call.endpoint}/data.json", params

    async def _get_capped(self, url: str, params: dict[str, str]) -> bytes:
        async with self._http.stream(
            "GET", url, params=params, headers={"Accept": "application/json"}
        ) as response:
            if response.status_code >= 400 and not is_transient_http_error(
                httpx.HTTPStatusError("", request=response.request, response=response)
            ):
                # RIPEstat explains 4xx in the JSON envelope: surface it, don't retry.
                body = await response.aread()
                raise RIPEstatError(_envelope_message(body) or f"HTTP {response.status_code}")
            response.raise_for_status()
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > self._max_bytes:
                    raise RIPEstatError(f"RIPEstat response exceeds {self._max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        call, resource, url, params = self.build_request(query)

        async def attempt() -> SourceResult:
            raw = await self._get_capped(url, params)
            try:
                envelope = json.loads(raw)
            except ValueError as exc:
                raise RIPEstatTransientError("RIPEstat returned a non-JSON body") from exc
            if not isinstance(envelope, dict):
                raise RIPEstatError("RIPEstat envelope must be a JSON object")
            status = envelope.get("status")
            if status == "maintenance":
                raise RIPEstatTransientError("RIPEstat is in maintenance")
            if status != "ok" or not isinstance(envelope.get("data"), dict):
                raise RIPEstatError(_envelope_message(raw) or f"RIPEstat status {status!r}")
            blob_ref = self.persist_raw(raw)
            entities, relationships = call.normalise(envelope["data"], resource)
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


def _envelope_message(raw: bytes) -> str | None:
    """First error message from a RIPEstat envelope, clipped (it may echo our input)."""
    try:
        envelope = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(envelope, dict):
        return None
    for item in envelope.get("messages") or []:
        if isinstance(item, list) and len(item) == 2 and item[0] == "error":
            return str(item[1])[:200]
    return None
