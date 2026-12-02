"""Map Modat Magnify hosts (lookup and host-level search hits) to typed entities (spec §6.1,
§9.1).

Shapes verified against live responses on 2026-11-21 (fixtures under ``tests/fixtures/modat/``,
OpenAPI ``https://api.magnify.modat.io/openapi.json`` v1.90.0 schemas ``HostDetailsLookup`` and
``HostSearchResponse``): a lookup answers ``{"data": <host>}``, a host search ``{"page_nr",
"total_pages", "total_records", "page": [<host>…], "facets"}``, and both hosts share one shape:
``ip, geo {country_iso_code…}, asn {number, org, netblock}, fqdns[], rdns[], is_anycast, tags[],
services[]``. Each service has ``transport, ports[], protocol, scanned_at, banner_*, tls {…},
http {title, body_sha256, files[{category, mmh3, sha256}]…}``.

What becomes an entity, and why (checked live against Shodan on 8.8.8.8:443, 2026-11-21):
- ``tls.jarm`` -> ``jarm`` and ``http.files[category=favicon].mmh3`` -> ``favicon_mmh3``: same
  algorithms as Shodan (the favicon hash was identical, 56641965), so they join Shodan's.
- ``tls.fingerprint_sha256`` -> ``x509_certificate``; subject/issuer CN and O -> ``cert_cn`` /
  ``cert_org`` tokens through `pivot_tokens` (ADR-0006).
- ``http.body_sha256`` -> ``http_body_hash`` ``sha256:<hex>`` (Censys's format).
- Not kept: ``banner_mmh3`` and ``body_mmh3``. They differed from Shodan's ``hash`` /
  ``html_hash`` on the same service, so a shared value would be a false link. JA3S/JA4 values
  read ``"redacted"`` on a free key and are ignored.
- ``fqdns`` lists names that resolve to the host: 200 on 8.8.8.8. Above `MAX_FQDNS` none is kept,
  only the count (a shared hoster's names would flood the graph and the planner digest).

Everything in a host record is attacker-controlled (the scanned server chose its banner, its
certificate, its title). Only values that pass a type validator become entity values; free text
(AS org, page title, issuer/subject text) goes under ``attributes["untrusted"]``, clipped and
injection-screened.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from tia.gateway.sources.pivot_tokens import cert_name_token, pivot_token, role_edges
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

UNTRUSTED_MAX_LEN = 256
MAX_SERVICES = 64
MAX_FQDNS = 10  # above this, names are a hoster's: count only (see module docstring)
MAX_RDNS = 5
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (40, 62, 64)}
_ZERO_JARM = "0" * 62
_INT32 = (-(2**31), 2**31 - 1)
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")

Entity = dict[str, Any]
Relationship = dict[str, Any]


class Graph:
    """Deduplicating entity/relationship accumulator (same shape as the Censys normaliser)."""

    def __init__(self) -> None:
        self.entities: dict[tuple[str, str], Entity] = {}
        self.relationships: dict[tuple[str, str, str], Relationship] = {}

    def entity(
        self, etype: EntityType, value: str, attributes: dict[str, Any] | None = None
    ) -> Entity:
        key = (etype.value, value)
        existing = self.entities.get(key)
        if existing is None:
            existing = {"type": etype.value, "value": value, "attributes": dict(attributes or {})}
            self.entities[key] = existing
        elif attributes:
            for k, v in attributes.items():
                existing["attributes"].setdefault(k, v)
        return existing

    def link(self, rtype: RelationshipType, src: str, dst: str, attributes: dict[str, Any]) -> None:
        key = (rtype.value, src, dst)
        current = self.relationships.get(key)
        if current is None:
            self.relationships[key] = {
                "type": rtype.value,
                "src": src,
                "dst": dst,
                "attributes": {"via": "modat", **attributes},
            }
            return
        ports = set(current["attributes"].get("ports", [])) | set(attributes.get("ports", []))
        if ports:
            current["attributes"]["ports"] = sorted(ports)
        seen = attributes.get("last_seen")
        if seen and (current["attributes"].get("last_seen") or "") < seen:
            current["attributes"]["last_seen"] = seen

    def result(self) -> tuple[list[Entity], list[Relationship]]:
        return list(self.entities.values()), list(self.relationships.values())


def _obj(container: dict[str, Any], key: str) -> dict[str, Any]:
    value = container.get(key)
    return value if isinstance(value, dict) else {}


def _list(container: dict[str, Any], key: str) -> list[Any]:
    value = container.get(key)
    return value if isinstance(value, list) else []


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else None


def _clip(value: Any) -> str:
    return "" if value is None else str(value)[:UNTRUSTED_MAX_LEN]


def untrusted(fields: dict[str, Any]) -> dict[str, Any]:
    clipped = {k: _clip(v) for k, v in fields.items() if v not in (None, "", [])}
    out: dict[str, Any] = {}
    if clipped:
        out["untrusted"] = clipped
        flagged = sorted(k for k, v in clipped.items() if is_injection_suspect(v) or is_suspect(v))
        if flagged:
            out["injection_flags"] = flagged
    return out


def canonical_ip(value: Any) -> tuple[EntityType, str]:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("not an IP address") from exc
    return (EntityType.IPV4 if ip.version == 4 else EntityType.IPV6), ip.compressed


def _hex(value: Any, length: int) -> str | None:
    text = str(value or "").strip().lower()
    return text if _HEX[length].match(text) else None


def _int32(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return str(value) if _INT32[0] <= value <= _INT32[1] else None


def _port(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
        return None
    return value


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).isoformat()
    except ValueError:
        return None


def _domains(values: list[Any], limit: int) -> list[str]:
    out: list[str] = []
    for raw in values:
        try:
            name = validate_domain(str(raw).strip().lower().rstrip("."))
        except FactValidationError:
            continue
        if name not in out:
            out.append(name)
        if len(out) >= limit:
            break
    return out


def _add_cert(graph: Graph, ip_value: str, tls: dict[str, Any], edge: dict[str, Any]) -> None:
    sha256 = _hex(tls.get("fingerprint_sha256"), 64)
    if not sha256:
        return
    subject, issuer = _obj(tls, "subject"), _obj(tls, "issuer")
    graph.entity(
        EntityType.X509_CERTIFICATE,
        sha256,
        {
            "sha1": _hex(tls.get("fingerprint_sha1"), 40),
            "serial": _clip(tls.get("serial_number")) or None,
            "not_before": _timestamp(tls.get("valid_from")),
            "not_after": _timestamp(tls.get("expires_at")),
            "self_signed": tls.get("is_self_signed")
            if isinstance(tls.get("is_self_signed"), bool)
            else None,
            **untrusted(
                {
                    "subject_cn": _first(subject.get("common_name")),
                    "issuer_cn": _first(issuer.get("common_name")),
                    "subject_org": _first(subject.get("organization")),
                    "issuer_org": _first(issuer.get("organization")),
                }
            ),
        },
    )
    graph.link(RelationshipType.PRESENTS_CERTIFICATE, ip_value, sha256, edge)
    names = {"subject": subject, "issuer": issuer}
    cns = [(r, cert_name_token(_first(n.get("common_name")))) for r, n in names.items()]
    orgs = [(r, pivot_token(_first(n.get("organization")))) for r, n in names.items()]
    for value, attrs, role_edge in role_edges(cns):
        graph.entity(EntityType.CERT_CN, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_CN, sha256, value, role_edge)
    for value, attrs, role_edge in role_edges(orgs):
        graph.entity(EntityType.CERT_ORG, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_ORG, sha256, value, role_edge)


def _add_service(graph: Graph, ip_value: str, service: dict[str, Any]) -> dict[str, Any] | None:
    ports = [p for p in (_port(v) for v in _list(service, "ports")) if p is not None]
    port = _port(service.get("port")) or _port(service.get("last_scanned_port"))
    if port is None and ports:
        port = ports[0]
    if port is None:
        return None
    seen = _timestamp(service.get("scanned_at"))
    edge = {"ports": [port], "last_seen": seen}
    protocol = service.get("protocol")
    summary: dict[str, Any] = {
        "port": port,
        "transport": service.get("transport")
        if service.get("transport") in ("tcp", "udp")
        else None,
        "protocol": protocol if isinstance(protocol, str) and len(protocol) <= 32 else None,
        "last_seen": seen,
        "matched": service.get("is_match") if isinstance(service.get("is_match"), bool) else None,
    }
    tls = _obj(service, "tls")
    if tls:
        _add_cert(graph, ip_value, tls, edge)
        jarm = _hex(tls.get("jarm"), 62)
        if jarm and jarm != _ZERO_JARM:
            graph.entity(EntityType.JARM, jarm)
            graph.link(RelationshipType.SHARES_JARM, ip_value, jarm, edge)
    http = _obj(service, "http")
    if http:
        body = _hex(http.get("body_sha256"), 64)
        if body:
            value = f"sha256:{body}"
            graph.entity(EntityType.HTTP_BODY_HASH, value, {"algorithm": "sha256"})
            graph.link(RelationshipType.SHARES_HTTP_BODY_HASH, ip_value, value, edge)
        for item in _list(http, "files"):
            if not isinstance(item, dict) or item.get("category") != "favicon":
                continue
            favicon = _int32(item.get("mmh3"))
            if favicon is not None:
                graph.entity(EntityType.FAVICON_MMH3, favicon, {"algorithm": "shodan_mmh3"})
                graph.link(RelationshipType.SHARES_FAVICON_MMH3, ip_value, favicon, edge)
        status = http.get("status_code")
        if isinstance(status, int) and not isinstance(status, bool) and 100 <= status < 600:
            summary["http_status"] = status
        summary |= untrusted({"http_title": http.get("title")})
    return summary


def add_host(graph: Graph, host: dict[str, Any]) -> str:
    """One Modat host -> IP, ASN, netblock, services, certificates, fingerprints, names."""
    etype, ip_value = canonical_ip(host.get("ip"))
    services = _list(host, "services")
    summaries = [
        s
        for s in (
            _add_service(graph, ip_value, v) for v in services[:MAX_SERVICES] if isinstance(v, dict)
        )
        if s is not None
    ]
    geo, asys = _obj(host, "geo"), _obj(host, "asn")
    country = str(geo.get("country_iso_code") or "").upper()
    fqdns = _list(host, "fqdns")
    modat: dict[str, Any] = {
        "service_count": len(services),
        "services": summaries,
        "services_truncated": len(services) > MAX_SERVICES,
        "country_code": country if _COUNTRY_RE.match(country) else None,
        "anycast": host.get("is_anycast") if isinstance(host.get("is_anycast"), bool) else None,
        "fqdn_count": len(fqdns),
    }
    graph.entity(etype, ip_value, {"modat": modat, **untrusted({"as_org": asys.get("org")})})

    number = asys.get("number")
    if isinstance(number, int) and not isinstance(number, bool) and 0 < number < 2**32:
        asn = f"AS{number}"
        graph.entity(EntityType.ASN, asn)
        graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {"last_seen": None})
    try:
        netblock = ipaddress.ip_network(str(asys.get("netblock") or "").strip(), strict=False)
    except ValueError:
        netblock = None
    if netblock is not None and netblock.prefixlen > 0:
        graph.entity(EntityType.NETBLOCK, netblock.compressed)
        graph.link(RelationshipType.IN_NETBLOCK, ip_value, netblock.compressed, {})

    if len(fqdns) <= MAX_FQDNS:
        for name in _domains(fqdns, MAX_FQDNS):
            graph.entity(EntityType.DOMAIN, name)
            graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "fqdns"})
    for name in _domains(_list(host, "rdns"), MAX_RDNS):
        graph.entity(EntityType.DOMAIN, name)
        # A PTR name does not prove forward resolution: record the record type.
        graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"record": "PTR"})
    return ip_value


def normalise_host(data: dict[str, Any]) -> tuple[list[Entity], list[Relationship]]:
    graph = Graph()
    host = _obj(data, "data")
    if host.get("ip"):
        add_host(graph, host)
    return graph.result()


def _search_graph(data: dict[str, Any], max_hits: int) -> tuple[Graph, dict[str, Any]]:
    graph = Graph()
    page = _list(data, "page")
    kept = skipped = 0
    for hit in page[:max_hits]:
        if not isinstance(hit, dict) or not hit.get("ip"):
            skipped += 1
            continue
        try:
            add_host(graph, hit)
        except ValueError:
            skipped += 1
            continue
        kept += 1
    total = data.get("total_records")
    pages = data.get("total_pages")
    stats = {
        "total": total if isinstance(total, int) and not isinstance(total, bool) else None,
        "returned": kept,
        "skipped_hits": skipped,
        "truncated": len(page) > max_hits,
        "has_next_page": isinstance(pages, int) and pages > 1,
    }
    return graph, stats


def normalise_search(
    data: dict[str, Any], subject: dict[str, Any], *, max_hits: int
) -> tuple[list[Entity], list[Relationship]]:
    """Host-search hits; the total and paging stats ride on the subject entity."""
    graph, stats = _search_graph(data, max_hits)
    graph.entity(EntityType(subject["type"]), subject["value"], {"modat_search": stats})
    return graph.result()


def normalise_search_page(
    data: dict[str, Any], *, max_hits: int
) -> tuple[list[Entity], list[Relationship], dict[str, Any]]:
    """Hits without a subject entity (composite-query runs): stats returned beside the graph."""
    graph, stats = _search_graph(data, max_hits)
    entities, relationships = graph.result()
    return entities, relationships, stats
