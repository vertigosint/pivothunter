"""Internal-network values never leave TIA (code review F-012, spec §9 OPSEC).

An analyst who pastes an incident note can bring in an address or a name of their own network
(`10.1.2.3`, `dc01.corp.internal`). Seed intake keeps it, flagged, because the analyst may need it
in the graph (`tia.cases.iocs`). But every transform sends its input to a third party (Shodan,
Censys, VirusTotal…) or, when active transforms are on, to live DNS. Sending an internal value
there tells the provider about the analyst's network. So no pivot takes one as input:
`tia.engine.pivot.execute_pivot` (every caller) and `tia.engine.steps.transform_step` (with a
`pivot_skipped` event) both refuse it.

What counts as internal, from a citable registry only:
- Addresses: RFC 1918 private IPv4, RFC 6598 shared space (CGNAT), loopback, link-local,
  "this network" (0.0.0.0/8), unspecified, multicast, broadcast, IPv6 unique local (RFC 4193)
  and IPv4-mapped forms of all of these
  (https://www.iana.org/assignments/iana-ipv4-special-registry, checked 2026-11-17).
- Names under a special-use suffix meant for private networks: `localhost` (RFC 6761), `local`
  (RFC 6762, mDNS), `home.arpa` (RFC 8375), `internal` (ICANN reserved it for private use,
  2024-07-29: https://www.icann.org/en/board-activities-and-meetings/materials/approved-resolutions-special-meeting-of-the-icann-board-29-07-2024-en).

Documentation ranges (TEST-NET-1/2/3, 2001:db8::/32) and the `test` / `example` / `invalid`
names are *not* internal: they cannot reveal a real network, and the frozen eval worlds use them
as stand-ins for real infrastructure.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)
_INTERNAL_SUFFIXES = ("localhost", "local", "home.arpa", "internal")
_IP_TYPES = frozenset({"ipv4", "ipv6"})
_NAME_TYPES = frozenset({"domain", "mx", "nameserver"})

REASON = "internal network value: never sent to a third-party source"


def is_internal_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in _INTERNAL_NETWORKS)


def is_internal_name(value: str) -> bool:
    name = value.strip().rstrip(".").lower()
    return any(name == s or name.endswith("." + s) for s in _INTERNAL_SUFFIXES)


def _host_is_internal(host: str) -> bool:
    host = host.strip("[]")
    return is_internal_ip(host) or is_internal_name(host)


def internal_reason(entity_type: str, value: str) -> str | None:
    """`REASON` when the value names the analyst's own network, else None."""
    if entity_type in _IP_TYPES:
        return REASON if is_internal_ip(value) else None
    if entity_type in _NAME_TYPES:
        return REASON if is_internal_name(value) else None
    if entity_type == "email":
        return REASON if _host_is_internal(value.rpartition("@")[2]) else None
    if entity_type == "url":
        try:
            host = urlsplit(value).hostname or ""
        except ValueError:
            return None
        return REASON if host and _host_is_internal(host) else None
    return None
