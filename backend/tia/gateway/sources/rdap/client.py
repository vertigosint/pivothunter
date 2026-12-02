"""RDAP source client (IANA bootstrap + domain lookup).

RFC 9083 / RFC 7484 (bootstrap). The domain is validated before it is placed in the URL path
(the path is built by string formatting, so an unvalidated value could traverse paths), the
response is streamed under a byte cap, and only transport errors, 429 and 5xx are retried.

Redirects (code review F-013): httpx never follows them. The client follows at most
`MAX_REDIRECTS` by hand, each only to an `https` URL whose host is one of the bootstrap's own
RDAP hosts (`bootstrap.allowed_hosts`); anything else is refused with an error that names no
URL. Referrals to a registrar's RDAP server (RFC 9083 `links`) are not followed. The bootstrap
is fetched once and kept for `BOOTSTRAP_TTL_S`.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import BaseSourceClient, is_transient_http_error, with_retry
from tia.gateway.sources.rdap.bootstrap import (
    IANA_DNS_BOOTSTRAP_URL,
    allowed_hosts,
    load_dns_bootstrap,
    rdap_domain_url_from,
)
from tia.gateway.sources.rdap.normalise import normalise_rdap_domain
from tia.trust.facts import validate_domain

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 3
BOOTSTRAP_TTL_S = 24 * 3600.0
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


class RDAPError(RuntimeError):
    """Non-retryable RDAP failure (4xx, malformed or oversized payload)."""


class RDAPSourceClient(BaseSourceClient):
    name = "rdap"

    def __init__(
        self,
        *,
        http: httpx.AsyncClient | None = None,
        bootstrap: dict[str, Any] | None = None,
        min_interval_seconds: float = 0.5,
        cache_ttl_seconds: float = 3600.0,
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
        self._http = http or httpx.AsyncClient(timeout=30.0, follow_redirects=False)
        # A bootstrap given to the constructor (tests, eval worlds) never expires.
        self._bootstrap = bootstrap
        self._bootstrap_at = float("inf") if bootstrap is not None else 0.0
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def _load_bootstrap(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._bootstrap is not None and now - self._bootstrap_at < BOOTSTRAP_TTL_S:
            return self._bootstrap
        self._bootstrap = await with_retry(
            lambda: load_dns_bootstrap(self._http, url=IANA_DNS_BOOTSTRAP_URL),
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
        )
        self._bootstrap_at = now
        return self._bootstrap

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        raw_domain = query.params.get("domain") or query.normalised_key.split(":", 1)[-1]
        domain = validate_domain(str(raw_domain).strip().lower())
        bootstrap = await self._load_bootstrap()
        first_url = rdap_domain_url_from(bootstrap, domain)
        hosts = allowed_hosts(bootstrap)

        async def attempt() -> SourceResult:
            url = first_url
            for hop in range(MAX_REDIRECTS + 1):
                result = await self._get(url, domain)
                if isinstance(result, SourceResult):
                    return result
                if hop == MAX_REDIRECTS:
                    break
                url = _redirect_target(result, hosts)
            raise RDAPError(f"RDAP: more than {MAX_REDIRECTS} redirects")

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )

    async def _get(self, url: str, domain: str) -> SourceResult | httpx.URL:
        """One request: the result, or the absolute URL a redirect points to (unchecked)."""
        async with self._http.stream(
            "GET",
            url,
            headers={"Accept": "application/rdap+json, application/json"},
            follow_redirects=False,
        ) as response:
            if response.status_code in _REDIRECTS:
                location = response.headers.get("location", "")
                if not location:
                    raise RDAPError(f"RDAP HTTP {response.status_code} without a location")
                return response.url.join(location)
            if response.status_code == 404:
                return SourceResult(entities=[], relationships=[])  # not registered
            if response.status_code >= 400 and not is_transient_http_error(
                httpx.HTTPStatusError("", request=response.request, response=response)
            ):
                raise RDAPError(f"RDAP HTTP {response.status_code}")
            response.raise_for_status()
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw += chunk
                if len(raw) > self._max_bytes:
                    raise RDAPError(f"RDAP response exceeds {self._max_bytes} bytes")
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise RDAPError("RDAP returned a non-JSON body") from exc
        if not isinstance(payload, dict):
            raise RDAPError("RDAP response must be a JSON object")
        entities, relationships = normalise_rdap_domain(payload, domain)
        return SourceResult(
            entities=entities,
            relationships=relationships,
            raw_blob_ref=self.persist_raw(bytes(raw)),
        )


def _redirect_target(target: httpx.URL, hosts: frozenset[str]) -> str:
    """Accept a redirect only to https on one of the bootstrap's RDAP hosts (code review F-013).
    The error never names the URL: a hostile server chose it."""
    if target.scheme != "https" or (target.host or "").lower() not in hosts:
        raise RDAPError("RDAP redirect to a host outside the IANA bootstrap refused")
    return str(target)
