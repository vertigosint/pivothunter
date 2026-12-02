"""crt.sh Certificate Transparency client (spec §6.2: flaky, so aggressive cache + retries).

crt.sh has no formal API reference; the JSON interface is the web search with ``output=json``
(https://crt.sh/). Parameters below were verified against live responses on 2026-10-29:
``q`` (identity; ``%.`` prefix = subdomains), ``output=json``, ``exclude=expired``,
``deduplicate=Y`` (collapses precertificate/leaf pairs).

Certificate download (op ``cert``, verified live 2026-10-30): ``?d=<id>`` returns the certificate
as PEM (``application/pkix-cert``); ``?sha256=<hex>`` returns an HTML page linking ``?id=<id>``
(``?q=<sha256>&output=json`` is unsupported). The SHA-256 of the downloaded DER is recomputed and
must match the one asked for.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Any

import httpx

from tia.contracts.sources import SourceQuery, SourceResult
from tia.gateway.sources.base import BaseSourceClient, is_transient_http_error, with_retry
from tia.gateway.sources.crtsh.normalise import normalise_crtsh
from tia.graph.vocabulary import EntityType
from tia.trust.facts import validate_domain

CRTSH_URL = "https://crt.sh/"
USER_AGENT = "TIA-threat-intel-agent (+passive CT lookups)"
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_CERT_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_LINK_RE = re.compile(r"\?id=([0-9]{1,15})\b")
_PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----"
)


class CrtShError(RuntimeError):
    """Non-retryable crt.sh failure (bad payload, response too large)."""


class CrtShTransientError(httpx.TransportError):
    """crt.sh answered 200 with a non-JSON body (it does this under load): retry."""


class CrtShSourceClient(BaseSourceClient):
    name = "crtsh"

    def __init__(
        self,
        *,
        http: httpx.AsyncClient | None = None,
        # No published rate limit: one request every 2 s is a courtesy value.
        min_interval_seconds: float = 2.0,
        cache_ttl_seconds: float = 24 * 3600.0,
        attempts: int = 3,
        retry_base_delay: float = 2.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_certs: int = 500,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            min_interval_seconds=min_interval_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            **kwargs,
        )
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
        self._owns_client = http is None
        self._attempts = attempts
        self._retry_base_delay = retry_base_delay
        self._max_bytes = max_bytes
        self._max_certs = max_certs

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    @staticmethod
    def build_params(query: SourceQuery) -> tuple[str, dict[str, str]]:
        """Validate the domain and build query params (httpx encodes them; never concatenated)."""
        raw = str(query.params.get("domain") or query.normalised_key.split(":", 1)[-1])
        domain = validate_domain(raw)
        identity = f"%.{domain}" if query.params.get("include_subdomains") else domain
        params = {"q": identity, "output": "json"}
        if query.params.get("exclude_expired", False):
            params["exclude"] = "expired"
        if query.params.get("deduplicate", True):
            params["deduplicate"] = "Y"
        return domain, params

    async def _get_capped(self, params: dict[str, str]) -> bytes:
        async with self._http.stream(
            "GET",
            CRTSH_URL,
            params=params,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        ) as response:
            response.raise_for_status()
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > self._max_bytes:
                    raise CrtShError(f"crt.sh response exceeds {self._max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks)

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        if query.params.get("op") == "cert":
            return await self._fetch_cert(query)
        domain, params = self.build_params(query)

        async def attempt() -> SourceResult:
            raw = await self._get_capped(params)
            try:
                payload = json.loads(raw) if raw.strip() else []
            except ValueError as exc:
                raise CrtShTransientError("crt.sh returned a non-JSON body") from exc
            if not isinstance(payload, list):
                raise CrtShError("crt.sh response must be a JSON array")
            blob_ref = self.persist_raw(raw)
            entities, relationships = normalise_crtsh(payload, domain, max_certs=self._max_certs)
            return SourceResult(
                entities=entities,
                relationships=relationships,
                raw_blob_ref=blob_ref,
            )

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )

    async def _fetch_cert(self, query: SourceQuery) -> SourceResult:
        """Fingerprints of one certificate, by crt.sh id or SHA-256. Returns the input entity
        (same type and value) enriched with ``sha256``, ``sha1`` and ``crtsh_id``."""
        entity_value = str(query.params.get("entity_value") or "")
        if not 0 < len(entity_value) <= 128:
            raise ValueError("cert lookup needs entity_value (the certificate entity's value)")
        cert_id = query.params.get("crtsh_id")
        wanted = str(query.params.get("sha256") or "").lower() or None
        if cert_id is not None and (isinstance(cert_id, bool) or not isinstance(cert_id, int)):
            raise ValueError("crtsh_id must be an integer")
        if wanted is not None and not _SHA256_RE.match(wanted):
            raise ValueError("sha256 must be 64 hex characters")
        if cert_id is None and wanted is None:
            raise ValueError("cert lookup needs crtsh_id or sha256")

        async def attempt() -> SourceResult:
            nonlocal cert_id
            if cert_id is None:
                page = await self._get_capped({"sha256": str(wanted)})
                match = _ID_LINK_RE.search(page.decode("utf-8", "replace"))
                if match is None:
                    return SourceResult(entities=[], relationships=[])  # not logged in CT
                cert_id = int(match.group(1))
            pem = await self._get_capped({"d": str(cert_id)})
            der = _pem_to_der(pem)
            sha256 = hashlib.sha256(der).hexdigest()
            if wanted is not None and sha256 != wanted:
                raise CrtShError("downloaded certificate does not match the requested SHA-256")
            entity = {
                "type": EntityType.X509_CERTIFICATE.value,
                "value": entity_value,
                "attributes": {
                    "sha256": sha256,
                    # An identifier, not a security check: Shodan's ssl.cert.fingerprint is SHA-1.
                    # nosemgrep  (semgrep insecure-hash-algorithm-sha1: see the line above)
                    "sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(),
                    "crtsh_id": cert_id,
                },
            }
            return SourceResult(
                entities=[entity], relationships=[], raw_blob_ref=self.persist_raw(der)
            )

        return await with_retry(
            attempt,
            attempts=self._attempts,
            base_delay=self._retry_base_delay,
            retry_on=is_transient_http_error,
            limiter=self._limiter,
        )


def _pem_to_der(pem: bytes) -> bytes:
    if len(pem) > MAX_CERT_BYTES:
        raise CrtShError("certificate download exceeds the size cap")
    match = _PEM_RE.search(pem)
    if match is None:
        raise CrtShTransientError("crt.sh did not return a PEM certificate")
    try:
        der = base64.b64decode(b"".join(match.group(1).split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CrtShError("malformed PEM certificate") from exc
    if der[:1] != bytes([0x30]):  # DER SEQUENCE tag
        raise CrtShError("certificate is not DER")
    return der
