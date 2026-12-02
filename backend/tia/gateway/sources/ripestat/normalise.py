"""Map RIPEstat data-call payloads to typed entity dicts (spec §6.1).

Field shapes verified against live responses on 2026-10-29/30 (the docs omit types):
- network-info:    ``{"asns": ["3333"], "prefix": "193.0.0.0/21"}``; unrouted → ``[]`` / ``""``
- as-overview:     ``resource`` "3333", ``holder`` str|null, ``announced`` bool, ``block`` {…}
- prefix-overview: ``asns`` [{"asn": 3333 (int), "holder": str}], ``announced`` bool
- routing-history: ``by_origin`` [{"origin": "3333", "prefixes": [{"prefix", "timelines":
  [{"starttime", "endtime", "full_peers_seeing"}]}]}]

Holder names are chosen by resource holders, so they are attacker-controllable: they are kept
clipped under ``attributes["untrusted"]`` and injection-screened, never used as entity values.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.injection import is_injection_suspect

UNTRUSTED_MAX_LEN = 256
MAX_ASN = 4_294_967_295
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

Normalised = tuple[list[dict[str, Any]], list[dict[str, Any]]]


class RIPEstatValueError(ValueError):
    """A resource or payload value failed validation."""


def canonical_asn(value: Any) -> str:
    match = _ASN_RE.match(str(value).strip())
    if not match or int(match.group(1)) > MAX_ASN:
        raise RIPEstatValueError("invalid ASN")
    return f"AS{int(match.group(1))}"


def canonical_ip(value: Any) -> tuple[str, str]:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise RIPEstatValueError("invalid IP address") from exc
    etype = EntityType.IPV4 if addr.version == 4 else EntityType.IPV6
    return etype.value, str(addr)


def canonical_prefix(value: Any) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise RIPEstatValueError("invalid prefix") from exc


def _untrusted(text: Any) -> dict[str, Any]:
    clipped = str(text)[:UNTRUSTED_MAX_LEN] if text else ""
    attrs: dict[str, Any] = {"untrusted": {"holder": clipped}}
    if clipped and is_injection_suspect(clipped):
        attrs["injection_flags"] = ["holder"]
    return attrs


def _asn_entity(asn: str, holder: Any = None) -> dict[str, Any]:
    attributes = _untrusted(holder) if holder else {}
    return {"type": EntityType.ASN.value, "value": asn, "attributes": attributes}


def _rel(rtype: RelationshipType, src: str, dst: str, **attrs: Any) -> dict[str, Any]:
    return {"type": rtype.value, "src": src, "dst": dst, "attributes": {"via": "ripestat", **attrs}}


def normalise_network_info(data: dict[str, Any], ip: str) -> Normalised:
    """IP → routed prefix → origin ASN(s)."""
    ip_type, ip_value = canonical_ip(ip)
    ip_attrs: dict[str, Any] = {}
    entities: list[dict[str, Any]] = [{"type": ip_type, "value": ip_value, "attributes": ip_attrs}]
    relationships: list[dict[str, Any]] = []
    raw_prefix = data.get("prefix")
    if not raw_prefix:
        ip_attrs["ripestat"] = {"routed": False}
        return entities, relationships
    prefix = canonical_prefix(raw_prefix)
    ip_attrs["ripestat"] = {"routed": True}
    entities.append({"type": EntityType.NETBLOCK.value, "value": prefix, "attributes": {}})
    relationships.append(_rel(RelationshipType.IN_NETBLOCK, ip_value, prefix))
    for raw_asn in data.get("asns") or []:
        try:
            asn = canonical_asn(raw_asn)
        except RIPEstatValueError:
            continue
        entities.append(_asn_entity(asn))
        relationships.append(_rel(RelationshipType.HOSTED_IN_ASN, prefix, asn))
    return entities, relationships


def normalise_as_overview(data: dict[str, Any], asn: str) -> Normalised:
    value = canonical_asn(data.get("resource") or asn)
    entity = _asn_entity(value, data.get("holder"))
    raw_block = data.get("block")
    block: dict[str, Any] = raw_block if isinstance(raw_block, dict) else {}
    entity["attributes"]["ripestat"] = {
        "announced": data.get("announced") is True,
        "iana_block": str(block.get("resource") or "")[:64] or None,
    }
    return [entity], []


def normalise_prefix_overview(data: dict[str, Any], prefix: str) -> Normalised:
    value = canonical_prefix(data.get("resource") or prefix)
    entities: list[dict[str, Any]] = [
        {
            "type": EntityType.NETBLOCK.value,
            "value": value,
            "attributes": {
                "ripestat": {
                    "announced": data.get("announced") is True,
                    "is_less_specific": data.get("is_less_specific") is True,
                }
            },
        }
    ]
    relationships: list[dict[str, Any]] = []
    for item in data.get("asns") or []:
        if not isinstance(item, dict):
            continue
        try:
            asn = canonical_asn(item.get("asn"))
        except RIPEstatValueError:
            continue
        entities.append(_asn_entity(asn, item.get("holder")))
        relationships.append(_rel(RelationshipType.HOSTED_IN_ASN, value, asn))
    return entities, relationships


def normalise_routing_history(
    data: dict[str, Any],
    resource: str,
    *,
    max_edges: int = 200,
) -> Normalised:
    """Prefix/IP → historical origin ASNs, one edge per (prefix, origin) with first/last seen."""
    try:
        seed_type, seed_value = canonical_ip(resource)
    except RIPEstatValueError:
        seed_type, seed_value = EntityType.NETBLOCK.value, canonical_prefix(resource)
    entities: dict[tuple[str, str], dict[str, Any]] = {
        (seed_type, seed_value): {"type": seed_type, "value": seed_value, "attributes": {}}
    }
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    total = 0
    for origin_block in data.get("by_origin") or []:
        if not isinstance(origin_block, dict):
            continue
        try:
            asn = canonical_asn(origin_block.get("origin"))
        except RIPEstatValueError:
            continue
        for pfx in origin_block.get("prefixes") or []:
            if not isinstance(pfx, dict):
                continue
            try:
                prefix = canonical_prefix(pfx.get("prefix"))
            except RIPEstatValueError:
                continue
            times = [
                (str(t.get("starttime")), str(t.get("endtime")))
                for t in pfx.get("timelines") or []
                if isinstance(t, dict) and t.get("starttime") and t.get("endtime")
            ]
            if not times:
                continue
            total += 1
            if len(edges) >= max_edges:
                continue
            entities.setdefault(
                (EntityType.NETBLOCK.value, prefix),
                {"type": EntityType.NETBLOCK.value, "value": prefix, "attributes": {}},
            )
            entities.setdefault((EntityType.ASN.value, asn), _asn_entity(asn))
            edges[(prefix, asn)] = _rel(
                RelationshipType.HOSTED_IN_ASN,
                prefix,
                asn,
                first_seen=min(s for s, _ in times),
                last_seen=max(e for _, e in times),
                segments=len(times),
            )
    relationships = list(edges.values())
    if seed_type != EntityType.NETBLOCK.value:
        for prefix in {r["src"] for r in relationships}:
            relationships.append(_rel(RelationshipType.IN_NETBLOCK, seed_value, prefix))
    entities[(seed_type, seed_value)]["attributes"]["ripestat"] = {
        "origin_prefix_pairs": total,
        "truncated": total > len(edges),
    }
    return list(entities.values()), relationships
