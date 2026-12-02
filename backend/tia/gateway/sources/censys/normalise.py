"""Map Censys Platform v3 assets (host, certificate, search hits) to typed entities
(spec §6.1, §9.1).

Response shapes verified against live responses on 2026-11-01 (fixtures under
``tests/fixtures/censys/``): host = ``result.resource`` with ``ip, location, autonomous_system
{asn, description, bgp_prefix, name}, whois, dns {names[], reverse_dns {names[]}}, services[]``;
each service has ``port, protocol, transport_protocol, scan_time`` plus ``cert`` (leaf summary:
``fingerprint_sha256/sha1/md5, parsed…``), ``tls.presented_chain[]`` and ``endpoints[]`` whose
``http`` carries ``html_title, body_hash_sha256, headers``. Certificate = ``result.resource``
with ``fingerprint_sha256/sha1/md5`` and ``parsed`` (``serial_number, subject_dn, issuer_dn,
validity_period, extensions.subject_alt_name {dns_names[], ip_addresses[]}``).

The search-hit envelope (``result.hits[]`` / ``result.total_hits``) could not be captured live:
the analyst's free PAT gets 403 on search (verified 2026-11-01), so the hit shape is
TODO(verify) against https://docs.censys.com/reference/v3-globaldata-search-query once an
organization key exists; hits are read as ``{"host": …}`` / ``{"cert": …}`` resources.

Everything in a Censys record is attacker-controlled (the scanned server chose its banner, its
certificate, its PTR). Only values that pass a type validator become entity values; free text
(AS description, WHOIS org, subject/issuer DN, page titles) goes under
``attributes["untrusted"]``, clipped and injection-screened. Certificate subject/issuer CN and O
(``parsed.{subject,issuer}.{common_name,organization}[0]``) are also pivots (ADR-0006): when the
token screener accepts them they become ``cert_cn`` / ``cert_org`` entities linked to the
certificate. Bodies are not kept here: the raw response is in the blob store.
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
MAX_ENDPOINTS = 32
MAX_NAMES = 100
MAX_CHAIN = 8
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (32, 40, 64)}
_ASN_RE = re.compile(r"^AS([0-9]{1,10})$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@(?P<domain>[^@\s]{1,253})$")

Entity = dict[str, Any]
Relationship = dict[str, Any]


class Graph:
    """Deduplicating entity/relationship accumulator (same shape as the Shodan normaliser)."""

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
                "attributes": {"via": "censys", **attributes},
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
    etype = EntityType.IPV4 if ip.version == 4 else EntityType.IPV6
    return etype, ip.compressed


def _hex(value: Any, length: int) -> str | None:
    text = str(value or "").strip().lower()
    return text if _HEX[length].match(text) else None


def _asn(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2**32:
        return None
    return f"AS{value}"


def _netblock(value: Any) -> str | None:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False).compressed
    except ValueError:
        return None


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).isoformat()
    except ValueError:
        return None


def _domains(values: Any) -> list[str]:
    out: list[str] = []
    for raw in values if isinstance(values, list) else []:
        try:
            name = validate_domain(str(raw).strip().lower())
        except FactValidationError:
            continue
        if name not in out:
            out.append(name)
        if len(out) >= MAX_NAMES:
            break
    return out


def _classify_san(raw: Any) -> tuple[EntityType, str, bool] | None:
    """(entity type, value, wildcard) for one SAN entry, or None if it is not a valid name."""
    name = str(raw or "").strip().lower()
    if not name:
        return None
    if "@" in name:
        match = _EMAIL_RE.match(name)
        if not match:
            return None
        try:
            validate_domain(match.group("domain"))
        except FactValidationError:
            return None
        return EntityType.EMAIL, name, False
    wildcard = name.startswith("*.")
    try:
        domain = validate_domain(name[2:] if wildcard else name)
    except FactValidationError:
        return None
    return EntityType.DOMAIN, domain, wildcard


def _add_leaf_cert(graph: Graph, ip_value: str, cert: dict[str, Any], edge: dict[str, Any]) -> None:
    """One service-level leaf cert summary -> x509_certificate entity + presents_certificate."""
    sha256 = _hex(cert.get("fingerprint_sha256"), 64)
    if not sha256:
        return
    parsed = _obj(cert, "parsed")
    subject_cn = _first(_obj(parsed, "subject").get("common_name"))
    issuer_cn = _first(_obj(parsed, "issuer").get("common_name"))
    validity = _obj(parsed, "validity_period")
    graph.entity(
        EntityType.X509_CERTIFICATE,
        sha256,
        {
            "sha1": _hex(cert.get("fingerprint_sha1"), 40),
            "serial": _clip(parsed.get("serial_number")) or None,
            "not_before": _timestamp(validity.get("not_before")),
            "not_after": _timestamp(validity.get("not_after")),
            **untrusted({"subject_cn": subject_cn, "issuer_cn": issuer_cn}),
        },
    )
    graph.link(RelationshipType.PRESENTS_CERTIFICATE, ip_value, sha256, edge)
    _add_cert_tokens(graph, sha256, parsed)


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else None


def _add_cert_tokens(graph: Graph, sha256: str, parsed: dict[str, Any]) -> None:
    """Subject/issuer CN and O -> cert_cn / cert_org tokens (ADR-0006), role on the edge."""
    names = {role: _obj(parsed, role) for role in ("subject", "issuer")}
    cns = [(r, cert_name_token(_first(n.get("common_name")))) for r, n in names.items()]
    orgs = [(r, pivot_token(_first(n.get("organization")))) for r, n in names.items()]
    for value, attrs, edge in role_edges(cns):
        graph.entity(EntityType.CERT_CN, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_CN, sha256, value, edge)
    for value, attrs, edge in role_edges(orgs):
        graph.entity(EntityType.CERT_ORG, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_ORG, sha256, value, edge)


def add_host(graph: Graph, resource: dict[str, Any]) -> str:
    """One v3 host resource -> IP, ASN, netblock, passive-DNS names, services, certs, bodies."""
    etype, ip_value = canonical_ip(resource.get("ip"))
    services = _list(resource, "services")
    summaries: list[dict[str, Any]] = []
    for service in services[:MAX_SERVICES]:
        if not isinstance(service, dict):
            continue
        port = service.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            continue
        seen = _timestamp(service.get("scan_time"))
        edge = {"ports": [port], "last_seen": seen}
        protocol = service.get("protocol")
        summary: dict[str, Any] = {
            "port": port,
            "protocol": protocol if isinstance(protocol, str) else None,
            "transport": service.get("transport_protocol")
            if service.get("transport_protocol") in ("tcp", "udp")
            else None,
            "last_seen": seen,
        }
        cert = _obj(service, "cert")
        if cert:
            _add_leaf_cert(graph, ip_value, cert, edge)
        for endpoint in _list(service, "endpoints")[:MAX_ENDPOINTS]:
            if not isinstance(endpoint, dict):
                continue
            http = _obj(endpoint, "http")
            body_hash = _hex(http.get("body_hash_sha256"), 64)
            if body_hash:
                value = f"sha256:{body_hash}"
                graph.entity(EntityType.HTTP_BODY_HASH, value, {"algorithm": "sha256"})
                graph.link(RelationshipType.SHARES_HTTP_BODY_HASH, ip_value, value, edge)
            summary |= untrusted({"http_title": http.get("html_title")})
            hostname = endpoint.get("hostname")
            if isinstance(hostname, str):
                for name in _domains([hostname])[:1]:
                    graph.entity(EntityType.DOMAIN, name)
                    graph.link(
                        RelationshipType.RESOLVES_TO,
                        name,
                        ip_value,
                        {"source_field": "endpoint.hostname"},
                    )
        summaries.append(summary)

    attrs: dict[str, Any] = {
        "censys": {
            "service_count": resource.get("service_count")
            if isinstance(resource.get("service_count"), int)
            else len(services),
            "services": summaries,
            "services_truncated": len(services) > MAX_SERVICES,
            "country_code": resource.get("location", {}).get("country_code")
            if isinstance(resource.get("location"), dict)
            else None,
        }
    }
    asys = _obj(resource, "autonomous_system")
    attrs |= untrusted(
        {
            "as_description": asys.get("description") or asys.get("name"),
            "whois_org": _obj(_obj(resource, "whois"), "organization").get("name"),
        }
    )
    graph.entity(etype, ip_value, attrs)

    asn = _asn(asys.get("asn"))
    if asn:
        graph.entity(EntityType.ASN, asn)
        graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {"last_seen": None})
    netblock = _netblock(asys.get("bgp_prefix"))
    if netblock:
        graph.entity(EntityType.NETBLOCK, netblock)
        graph.link(RelationshipType.IN_NETBLOCK, ip_value, netblock, {})

    dns = _obj(resource, "dns")
    for name in _domains(_list(dns, "names")):
        graph.entity(EntityType.DOMAIN, name)
        graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "dns.names"})
    for name in _domains(_list(_obj(dns, "reverse_dns"), "names")):
        graph.entity(EntityType.DOMAIN, name)
        # A PTR name does not prove forward resolution: record the record type.
        graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"record": "PTR"})
    return ip_value


def normalise_host(data: dict[str, Any]) -> tuple[list[Entity], list[Relationship]]:
    graph = Graph()
    resource = _obj(_obj(data, "result"), "resource")
    if resource.get("ip"):
        add_host(graph, resource)
    return graph.result()


def _add_cert_resource(graph: Graph, resource: dict[str, Any]) -> None:
    """One v3 certificate resource: fingerprints, SANs -> domains/e-mails/IPs, issuer text."""
    sha256 = _hex(resource.get("fingerprint_sha256"), 64)
    if not sha256:
        return
    parsed = _obj(resource, "parsed")
    validity = _obj(parsed, "validity_period")
    san = _obj(_obj(parsed, "extensions"), "subject_alt_name")
    graph.entity(
        EntityType.X509_CERTIFICATE,
        sha256,
        {
            "sha1": _hex(resource.get("fingerprint_sha1"), 40),
            "md5": _hex(resource.get("fingerprint_md5"), 32),
            "serial": _clip(parsed.get("serial_number")) or None,
            "not_before": _timestamp(validity.get("not_before")),
            "not_after": _timestamp(validity.get("not_after")),
            "added_at": _timestamp(resource.get("added_at")),
            **untrusted(
                {
                    "subject_dn": parsed.get("subject_dn"),
                    "issuer_dn": parsed.get("issuer_dn"),
                    "subject_org": _first(_obj(parsed, "subject").get("organization")),
                    "issuer_org": _first(_obj(parsed, "issuer").get("organization")),
                }
            ),
        },
    )
    _add_cert_tokens(graph, sha256, parsed)
    edge_base = {
        "not_before": _timestamp(validity.get("not_before")),
        "not_after": _timestamp(validity.get("not_after")),
    }
    names = (
        list(_list(resource, "names"))
        + list(_list(san, "dns_names"))
        + list(_list(san, "rfc822_names"))
    )
    for raw in names[:MAX_NAMES]:
        classified = _classify_san(raw)
        if classified is None:
            continue
        etype, value, wildcard = classified
        graph.entity(etype, value, {"wildcard": True} if wildcard else {})
        graph.link(RelationshipType.CERT_SAN_CONTAINS, sha256, value, dict(edge_base))
    for raw in _list(san, "ip_addresses")[:MAX_NAMES]:
        try:
            etype, value = canonical_ip(raw)
        except ValueError:
            continue
        graph.entity(etype, value)
        graph.link(RelationshipType.CERT_SAN_CONTAINS, sha256, value, dict(edge_base))


def normalise_cert(data: dict[str, Any]) -> tuple[list[Entity], list[Relationship]]:
    graph = Graph()
    _add_cert_resource(graph, _obj(_obj(data, "result"), "resource"))
    return graph.result()


def normalise_search(
    data: dict[str, Any], subject: dict[str, Any], *, max_hits: int = 100
) -> tuple[list[Entity], list[Relationship]]:
    """Search hits -> host/cert resources; total + paging stats ride on the subject entity.

    Hit envelope shape TODO(verify) live (free PAT gets 403 on search, 2026-11-01): each hit is
    read as ``{"host": <resource>}`` or ``{"cert": <resource>}``.
    """
    graph, stats = _search_graph(data, max_hits)
    graph.entity(EntityType(subject["type"]), subject["value"], {"censys_search": stats})
    return graph.result()


def normalise_search_page(
    data: dict[str, Any], *, max_hits: int = 100
) -> tuple[list[Entity], list[Relationship], dict[str, Any]]:
    """Search hits without a subject entity (composite-query runs, T2.07.b): the stats are
    returned beside the graph instead of riding on an entity."""
    graph, stats = _search_graph(data, max_hits)
    entities, relationships = graph.result()
    return entities, relationships, stats


def _search_graph(data: dict[str, Any], max_hits: int) -> tuple[Graph, dict[str, Any]]:
    graph = Graph()
    result = _obj(data, "result")
    hits = _list(result, "hits")
    skipped = 0
    kept = 0
    for hit in hits[:max_hits]:
        if not isinstance(hit, dict):
            skipped += 1
            continue
        host = hit.get("host")
        cert = hit.get("cert")
        if isinstance(host, dict) and host.get("ip"):
            add_host(graph, host)
            kept += 1
        elif isinstance(cert, dict) and cert.get("fingerprint_sha256"):
            _add_cert_resource(graph, cert)
            kept += 1
        else:
            skipped += 1
    total = result.get("total_hits")
    stats = {
        "total": total if isinstance(total, int) else None,
        "returned": kept,
        "skipped_hits": skipped,
        "truncated": len(hits) > max_hits,
        "has_next_page": bool(result.get("next_page_token")),
    }
    return graph, stats
