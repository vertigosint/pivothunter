"""Map DNS-over-HTTPS JSON answers to typed entities (spec §6.1).

Format (RFC 8484 JSON flavour, same on Cloudflare and Google, checked 2026-10-31):
``{"Status": 0, "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "…"}]}``.
``Status`` is the DNS RCODE (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN). A CNAME chain comes back as
CNAME records followed by the A/AAAA records of the final name, so every answer is linked from
its own owner name. Record data is attacker-controlled (the zone belongs to whoever registered
the domain): names and addresses are re-validated and anything else is dropped.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain

Normalised = tuple[list[dict[str, Any]], list[dict[str, Any]]]

MAX_ANSWERS = 100
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_PTR, TYPE_AAAA = 1, 2, 5, 12, 28


class DnsValueError(ValueError):
    pass


def canonical_ip(value: Any) -> tuple[str, str]:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise DnsValueError("invalid IP address") from exc
    return (EntityType.IPV4 if addr.version == 4 else EntityType.IPV6).value, str(addr)


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


def _name(value: Any) -> str | None:
    try:
        return validate_domain(str(value))
    except FactValidationError:
        return None


def _answers(payload: dict[str, Any], rtype: int) -> list[dict[str, Any]]:
    raw = payload.get("Answer")
    if not isinstance(raw, list):
        return []
    return [a for a in raw[:MAX_ANSWERS] if isinstance(a, dict) and a.get("type") == rtype]


def status_attrs(payload: dict[str, Any]) -> dict[str, Any]:
    code = payload.get("Status")
    return {
        "rcode": RCODES.get(code, str(code)) if isinstance(code, int) else "unknown",
        "resolved_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def _rel(rtype: RelationshipType, src: str, dst: str, record: str, ttl: Any) -> dict[str, Any]:
    attrs: dict[str, Any] = {"via": "dns", "record": record}
    if isinstance(ttl, int) and 0 <= ttl <= 2**31:
        attrs["ttl"] = ttl
    return {"type": rtype.value, "src": src, "dst": dst, "attributes": attrs}


def normalise_resolve(payloads: list[dict[str, Any]], domain: str) -> Normalised:
    """A + AAAA (+ the CNAME chain) of a domain."""
    seed = validate_domain(domain)
    entities: dict[tuple[str, str], dict[str, Any]] = {
        ("domain", seed): {
            "type": EntityType.DOMAIN.value,
            "value": seed,
            "attributes": {"dns": status_attrs(payloads[0]) if payloads else {}},
        }
    }
    relationships: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def link(src: str, dst: str, record: str, ttl: Any) -> None:
        if (src, dst, record) not in seen:
            seen.add((src, dst, record))
            relationships.append(_rel(RelationshipType.RESOLVES_TO, src, dst, record, ttl))

    for payload in payloads:
        for answer in _answers(payload, TYPE_CNAME):
            owner, target = _name(answer.get("name")), _name(answer.get("data"))
            if owner and target:
                for name in (owner, target):
                    entities.setdefault(
                        ("domain", name),
                        {"type": EntityType.DOMAIN.value, "value": name, "attributes": {}},
                    )
                link(owner, target, "CNAME", answer.get("TTL"))
        for rtype, record in ((TYPE_A, "A"), (TYPE_AAAA, "AAAA")):
            for answer in _answers(payload, rtype):
                owner = _name(answer.get("name"))
                try:
                    ip_type, ip = canonical_ip(answer.get("data"))
                except DnsValueError:
                    continue
                if owner is None or (ip_type == "ipv4") != (record == "A"):
                    continue
                entities.setdefault(
                    ("domain", owner),
                    {"type": EntityType.DOMAIN.value, "value": owner, "attributes": {}},
                )
                entities.setdefault((ip_type, ip), {"type": ip_type, "value": ip, "attributes": {}})
                link(owner, ip, record, answer.get("TTL"))
    return list(entities.values()), relationships


def normalise_ns(payload: dict[str, Any], domain: str) -> Normalised:
    seed = validate_domain(domain)
    entities: list[dict[str, Any]] = [
        {
            "type": EntityType.DOMAIN.value,
            "value": seed,
            "attributes": {"dns": status_attrs(payload)},
        }
    ]
    relationships: list[dict[str, Any]] = []
    for answer in _answers(payload, TYPE_NS):
        host = _name(answer.get("data"))
        if host is None or _name(answer.get("name")) != seed:
            continue
        entities.append({"type": EntityType.NAMESERVER.value, "value": host, "attributes": {}})
        relationships.append(
            _rel(RelationshipType.USES_NAMESERVER, seed, host, "NS", answer.get("TTL"))
        )
    return entities, relationships


def normalise_ptr(payload: dict[str, Any], ip: str) -> Normalised:
    """Reverse DNS. The PTR name is chosen by whoever controls the IP's reverse zone, and it
    does not prove that the name resolves back to this IP: the edge says `record: PTR`."""
    ip_type, value = canonical_ip(ip)
    entities: list[dict[str, Any]] = [
        {"type": ip_type, "value": value, "attributes": {"dns": status_attrs(payload)}}
    ]
    relationships: list[dict[str, Any]] = []
    for answer in _answers(payload, TYPE_PTR):
        name = _name(answer.get("data"))
        if name is None:
            continue
        entities.append({"type": EntityType.DOMAIN.value, "value": name, "attributes": {}})
        relationships.append(
            _rel(RelationshipType.RESOLVES_TO, name, value, "PTR", answer.get("TTL"))
        )
    return entities, relationships
