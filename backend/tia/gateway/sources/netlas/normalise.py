"""Map Netlas `responses` documents to typed entities (spec §6.1, §9.1).

Shape verified against live responses on 2026-11-21 (fixtures under ``tests/fixtures/netlas/``,
OpenAPI ``https://cdn.netlas.io/netlas-openapi-3.0.json``, field reference
https://docs.netlas.io/knowledge-base/field-reference/responses/): a search answers
``{"items": [{"data": <response>}…]}`` with **no total** (the total comes from
``/responses_count/``). One document is one scanned response (an IP or a domain on a port and
URI), not a host: ``ip, port, protocol, prot4, prot7, host, host_type ("ip" | "domain"), uri,
geo {country…}, whois {asn {number[], name}, net {cidr[]…}}, jarm, certificate {…},
http {title, headers {server[]…}, body_sha256, favicon {hash_sha256…}}``. Several documents of
one IP fold into one host entity here.

What becomes an entity, and why:
- ``certificate.fingerprint_sha256`` -> ``x509_certificate`` (with its SHA-1); subject/issuer CN
  and O -> ``cert_cn`` / ``cert_org`` tokens through `pivot_tokens` (ADR-0006).
- ``jarm`` -> ``jarm``; ``http.body_sha256`` -> ``http_body_hash`` ``sha256:<hex>`` (Censys's and
  Modat's format); ``http.headers.server[0]`` -> an ``http_header`` token ``Server: …``.
- ``host`` of a ``host_type: domain`` document -> a ``domain`` that ``resolves_to`` the IP
  (Netlas scanned that name on that IP), at most `MAX_DOMAINS` per IP.
- Not an entity: the favicon hash is a SHA-256 (Shodan's is an mmh3): it stays an attribute, and
  framework rules use it (`http.favicon.hash_sha256`).

Everything in a response is attacker-controlled (banner, title, headers, certificate). Only
values that pass a type validator become entity values; free text goes under
``attributes["untrusted"]``, clipped and injection-screened.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from tia.gateway.sources.pivot_tokens import (
    cert_name_token,
    header_token,
    pivot_token,
    role_edges,
)
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

UNTRUSTED_MAX_LEN = 256
MAX_DOCUMENTS = 20  # one search page
MAX_DOMAINS = 10  # per IP: above this, a shared hoster's names
MAX_SERVICES = 32
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (40, 62, 64)}
_ZERO_JARM = "0" * 62
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")

Entity = dict[str, Any]
Relationship = dict[str, Any]


class Graph:
    """Deduplicating entity/relationship accumulator (same shape as the other normalisers)."""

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
                "attributes": {"via": "netlas", **attributes},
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
    if isinstance(value, list):
        return value[0] if value else None
    return value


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


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).isoformat()
    except ValueError:
        return None


def _domain(value: Any) -> str | None:
    try:
        return validate_domain(str(value or "").strip().lower().rstrip("."))
    except FactValidationError:
        return None


def _add_cert(graph: Graph, ip_value: str, cert: dict[str, Any], edge: dict[str, Any]) -> None:
    sha256 = _hex(cert.get("fingerprint_sha256"), 64)
    if not sha256:
        return
    subject, issuer = _obj(cert, "subject"), _obj(cert, "issuer")
    validity = _obj(cert, "validity")
    graph.entity(
        EntityType.X509_CERTIFICATE,
        sha256,
        {
            "sha1": _hex(cert.get("fingerprint_sha1"), 40),
            "serial": _clip(cert.get("serial_number")) or None,
            "not_before": _timestamp(validity.get("start")),
            "not_after": _timestamp(validity.get("end")),
            **untrusted({"subject_dn": cert.get("subject_dn"), "issuer_dn": cert.get("issuer_dn")}),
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


class _Hosts:
    """Folds response documents into one host entity per IP."""

    def __init__(self, graph: Graph) -> None:
        self.graph = graph
        self.services: dict[str, list[dict[str, Any]]] = {}
        self.domains: dict[str, list[str]] = {}
        self.seen: dict[str, dict[str, Any]] = {}

    def add(self, doc: dict[str, Any]) -> None:
        etype, ip_value = canonical_ip(doc.get("ip"))
        port = doc.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            raise ValueError("no valid port")
        seen = _timestamp(doc.get("@timestamp"))
        edge = {"ports": [port], "last_seen": seen}
        http = _obj(doc, "http")
        protocol = doc.get("protocol")
        summary: dict[str, Any] = {
            "port": port,
            "protocol": protocol if isinstance(protocol, str) and len(protocol) <= 32 else None,
            "transport": doc.get("prot4") if doc.get("prot4") in ("tcp", "udp") else None,
            "last_seen": seen,
        }
        status = http.get("status_code")
        if isinstance(status, int) and not isinstance(status, bool) and 100 <= status < 600:
            summary["http_status"] = status
        favicon = _hex(_obj(http, "favicon").get("hash_sha256"), 64)
        if favicon:
            summary["favicon_sha256"] = favicon
        summary |= untrusted({"http_title": http.get("title")})
        services = self.services.setdefault(ip_value, [])
        if len(services) < MAX_SERVICES:
            services.append(summary)
        geo = _obj(doc, "geo")
        country = str(geo.get("country") or "").upper()
        whois = _obj(doc, "whois")
        asys = _obj(whois, "asn")
        self.seen.setdefault(
            ip_value,
            {
                "type": etype,
                "country_code": country if _COUNTRY_RE.match(country) else None,
                **untrusted({"as_name": asys.get("name")}),
            },
        )

        number = str(_first(asys.get("number")) or "")
        if number.isdigit() and 0 < int(number) < 2**32:
            asn = f"AS{int(number)}"
            self.graph.entity(EntityType.ASN, asn)
            self.graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {"last_seen": None})
        cidr = _first(_obj(whois, "net").get("cidr"))
        try:
            net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
        except ValueError:
            net = None
        if net is not None and net.prefixlen > 0:
            self.graph.entity(EntityType.NETBLOCK, net.compressed)
            self.graph.link(RelationshipType.IN_NETBLOCK, ip_value, net.compressed, {})

        cert = _obj(doc, "certificate")
        if cert:
            _add_cert(self.graph, ip_value, cert, edge)
        jarm = _hex(doc.get("jarm"), 62)
        if jarm and jarm != _ZERO_JARM:
            self.graph.entity(EntityType.JARM, jarm)
            self.graph.link(RelationshipType.SHARES_JARM, ip_value, jarm, edge)
        body = _hex(http.get("body_sha256"), 64)
        if body:
            value = f"sha256:{body}"
            self.graph.entity(EntityType.HTTP_BODY_HASH, value, {"algorithm": "sha256"})
            self.graph.link(RelationshipType.SHARES_HTTP_BODY_HASH, ip_value, value, edge)
        server = header_token("Server", _first(_obj(http, "headers").get("server")))
        if server:
            self.graph.entity(EntityType.HTTP_HEADER, server[0], server[1])
            self.graph.link(RelationshipType.SHARES_HTTP_HEADER, ip_value, server[0], edge)
        if doc.get("host_type") == "domain":
            name = _domain(doc.get("host"))
            names = self.domains.setdefault(ip_value, [])
            if name and name not in names:
                names.append(name)

    def finish(self) -> None:
        for ip_value, meta in self.seen.items():
            names = self.domains.get(ip_value, [])
            attrs = {
                "netlas": {
                    "services": self.services.get(ip_value, []),
                    "country_code": meta.get("country_code"),
                    "domain_count": len(names),
                }
            }
            if meta.get("untrusted"):
                attrs["untrusted"] = meta["untrusted"]
            if meta.get("injection_flags"):
                attrs["injection_flags"] = meta["injection_flags"]
            self.graph.entity(meta["type"], ip_value, attrs)
            if len(names) <= MAX_DOMAINS:
                for name in names:
                    self.graph.entity(EntityType.DOMAIN, name)
                    self.graph.link(
                        RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "host"}
                    )


def _search_graph(data: dict[str, Any]) -> tuple[Graph, dict[str, Any]]:
    graph = Graph()
    hosts = _Hosts(graph)
    items = _list(data, "items")
    kept = skipped = 0
    for item in items[:MAX_DOCUMENTS]:
        doc = item.get("data") if isinstance(item, dict) else None
        if not isinstance(doc, dict):
            skipped += 1
            continue
        try:
            hosts.add(doc)
        except ValueError:
            skipped += 1
            continue
        kept += 1
    hosts.finish()
    stats = {
        "returned": kept,
        "hosts": len(hosts.seen),
        "skipped_documents": skipped,
        "truncated": len(items) > MAX_DOCUMENTS,
    }
    return graph, stats


def normalise_search(
    data: dict[str, Any], subject: dict[str, Any], *, total: int
) -> tuple[list[Entity], list[Relationship]]:
    """Response documents; the count and the page stats ride on the subject entity."""
    graph, stats = _search_graph(data)
    graph.entity(
        EntityType(subject["type"]), subject["value"], {"netlas_search": {"total": total, **stats}}
    )
    return graph.result()


def normalise_search_page(
    data: dict[str, Any], *, total: int
) -> tuple[list[Entity], list[Relationship], dict[str, Any]]:
    """Documents without a subject entity (composite-query runs): stats beside the graph."""
    graph, stats = _search_graph(data)
    entities, relationships = graph.result()
    return entities, relationships, {"total": total, **stats}
