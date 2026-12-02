"""IANA RDAP bootstrap resolution (DNS), RFC 9224.

Hardened in T1.43 (code review F-013):

- only an `https` base is used. RFC 9224 §3: "the secure versions of the transport protocol
  SHOULD be preferred and tried first" (https://www.rfc-editor.org/rfc/rfc9224.txt, checked
  2026-11-22); this client goes further and never uses `http`: a TLD whose services are all
  `http` gets no lookup. The IANA file of 2026-11-20 (592 services) lists `http` only, for .kg
  and .mg (https://data.iana.org/rdap/dns.json, checked 2026-11-22);
- the file is streamed under a byte cap (71 KB in 2026-11; the cap is 1 MiB), fetched without
  following redirects, and kept in memory for 24 h by the client (`RDAPSourceClient`);
- `allowed_hosts` lists the host of every https base: an RDAP redirect may only go there.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import httpx

IANA_DNS_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_MAX_BYTES = 1024 * 1024


class BootstrapError(RuntimeError):
    """The bootstrap file could not be read (oversized, not JSON, wrong shape)."""


def _https_bases(entry: Any) -> list[str]:
    if not (isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[1], list)):
        return []
    return [b for b in entry[1] if isinstance(b, str) and urlsplit(b).scheme == "https"]


def rdap_base_for_tld(bootstrap: dict[str, Any], tld: str) -> str:
    """The first https base of the service listing `tld`."""
    needle = tld.lower()
    for entry in bootstrap.get("services", []):
        if not (isinstance(entry, list) and entry and isinstance(entry[0], list)):
            continue
        if any(isinstance(t, str) and t.lower() == needle for t in entry[0]):
            bases = _https_bases(entry)
            if not bases:
                raise LookupError(f"No https RDAP service for .{tld} (http only)")
            return bases[0]
    raise LookupError(f"No RDAP bootstrap entry for .{tld}")


def allowed_hosts(bootstrap: dict[str, Any]) -> frozenset[str]:
    """Every host an https base of the bootstrap names: the only redirect targets accepted."""
    hosts = {
        (urlsplit(base).hostname or "").lower()
        for entry in bootstrap.get("services", [])
        for base in _https_bases(entry)
    }
    hosts.discard("")
    return frozenset(hosts)


async def load_dns_bootstrap(
    client: httpx.AsyncClient,
    *,
    url: str = IANA_DNS_BOOTSTRAP_URL,
    cached: dict[str, Any] | None = None,
    max_bytes: int = BOOTSTRAP_MAX_BYTES,
) -> dict[str, Any]:
    if cached is not None:
        return cached
    async with client.stream("GET", url, follow_redirects=False) as response:
        response.raise_for_status()  # a 3xx is an error here: IANA serves the file directly
        if response.status_code != 200:
            raise BootstrapError(f"RDAP bootstrap HTTP {response.status_code}")
        raw = bytearray()
        async for chunk in response.aiter_bytes():
            raw += chunk
            if len(raw) > max_bytes:
                raise BootstrapError(f"RDAP bootstrap exceeds {max_bytes} bytes")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise BootstrapError("RDAP bootstrap is not JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise BootstrapError("Invalid RDAP bootstrap payload")
    return data


def rdap_domain_url_from(bootstrap: dict[str, Any], domain: str) -> str:
    labels = domain.strip().lower().split(".")
    if len(labels) < 2:
        raise ValueError("domain must include a public suffix")
    base = rdap_base_for_tld(bootstrap, labels[-1])
    return f"{base.rstrip('/')}/domain/{domain.lower()}"


async def rdap_domain_url(
    client: httpx.AsyncClient,
    domain: str,
    *,
    bootstrap: dict[str, Any] | None = None,
    bootstrap_url: str = IANA_DNS_BOOTSTRAP_URL,
) -> str:
    boot = await load_dns_bootstrap(client, url=bootstrap_url, cached=bootstrap)
    return rdap_domain_url_from(boot, domain)
