"""Map ZoomEye `/v2/search` records to typed entities (spec §6.1, §9.1).

Shape verified against live responses on 2026-11-28 (fixtures under ``tests/fixtures/zoomeye/``;
https://www.zoomeye.ai/help, "API Usage", read the same day). A search answers
``{"code": 60000, "total", "data": [record…], "pagination", "billing": {charged, remaining}}``.
One record is one scanned service (an IP or a web asset on a port): ``ip, port, domain, url,
ssl.jarm, ssl.ja3s, service, title [list], product, header.server.name, asn (a string),
organization.name, isp.name, country.name, ssl (the certificate as OpenSSL text), update_time,
rdns, banner, header (raw HTTP header block), honeypot (0|1), idc (0|1)``. Several records of
one IP fold into one host entity here.

What becomes an entity, and why:
- ``ip`` -> ``ipv4`` / ``ipv6``; ``asn`` -> ``asn`` (``hosted_in_asn``).
- ``domain`` of a web asset -> a ``domain`` that ``resolves_to`` the IP (ZoomEye served that
  name on that IP), at most `MAX_DOMAINS` per IP. ``rdns`` is the hoster's reverse DNS and never
  becomes a domain (ADR-0009): it stays untrusted text.
- ``ssl.jarm`` -> ``jarm``; the ``Server`` line of the raw ``header`` -> an ``http_header`` token
  (``header.server.name`` came back empty on live records that carried a Server line).
- Not entities: the certificate (ZoomEye gives OpenSSL text, no fingerprint, so there is no
  SHA-256 to key an ``x509_certificate`` on; subject and issuer stay untrusted text), JA3S (no
  vocabulary type), and the Professional-plan hashes (``iconhash_md5``, ``body_hash``,
  ``header_hash``: md5, not the mmh3/SHA-256 the graph uses), kept as attributes when present.

Everything in a record is chosen by the scanned server (banner, title, headers, certificate):
only values that pass a type validator become entity values; free text goes under
``attributes["untrusted"]``, clipped and injection-screened.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from tia.gateway.sources.pivot_tokens import header_token
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

UNTRUSTED_MAX_LEN = 256
MAX_RECORDS = 100  # one search page (TIA's cap; the API allows more)
MAX_DOMAINS = 10  # per IP: above this, a shared hoster's names
MAX_SERVICES = 32
MAX_HEADER_LINES = 64
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (32, 62)}
_ZERO_JARM = "0" * 62
_SERVER_RE = re.compile(r"^server[ \t]*:[ \t]*(.*?)[ \t]*$", re.IGNORECASE)
_DN_RE = re.compile(r"^\s*(Subject|Issuer):\s?(.*)$")
_SERIAL_RE = re.compile(r"\(0x([0-9a-fA-F]{1,64})\)")
_SHORT_RE = re.compile(r"^[A-Za-z0-9 ._/+:-]{1,64}$")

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
                "attributes": {"via": "zoomeye", **attributes},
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


def _clip(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        value = " | ".join(str(v) for v in value[:5] if v not in (None, ""))
    return str(value)[:UNTRUSTED_MAX_LEN]


def untrusted(fields: dict[str, Any]) -> dict[str, Any]:
    clipped = {k: _clip(v) for k, v in fields.items() if v not in (None, "", [])}
    clipped = {k: v for k, v in clipped.items() if v}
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
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:  # ZoomEye sends naive UTC times
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


def _domain(value: Any) -> str | None:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return None
    try:
        ipaddress.ip_address(text)
        return None  # a web asset addressed by IP has no name
    except ValueError:
        pass
    try:
        return validate_domain(text)
    except FactValidationError:
        return None


def _short(value: Any) -> str | None:
    """ZoomEye's own labels (service, product): kept when short and plain, else dropped."""
    text = str(value or "").strip()
    return text if _SHORT_RE.match(text) and not is_injection_suspect(text) else None


def server_line(header: Any) -> str | None:
    """The first `Server:` line of a raw HTTP header block (attacker text: screened later)."""
    if not isinstance(header, str):
        return None
    for line in header.splitlines()[:MAX_HEADER_LINES]:
        match = _SERVER_RE.match(line)
        if match:
            return match.group(1) or None
    return None


def certificate_text(ssl: Any) -> dict[str, Any]:
    """Subject and issuer DN (attacker text, `cert_subject_dn` / `cert_issuer_dn`) and the serial
    (hex, `serial`) from ZoomEye's OpenSSL text. The caller screens the DNs."""
    out: dict[str, Any] = {}
    if not isinstance(ssl, str):
        return out
    for line in ssl.splitlines()[:200]:
        match = _DN_RE.match(line)
        if match:
            key = f"cert_{match.group(1).lower()}_dn"
            if key not in out and match.group(2).strip():
                out[key] = match.group(2).strip()
        if "serial" not in out and "Serial Number" in line:
            serial = _SERIAL_RE.search(line)
            if serial:
                out["serial"] = serial.group(1).lower()
    return out


class _Hosts:
    """Folds service records into one host entity per IP."""

    def __init__(self, graph: Graph) -> None:
        self.graph = graph
        self.services: dict[str, list[dict[str, Any]]] = {}
        self.domains: dict[str, list[str]] = {}
        self.seen: dict[str, dict[str, Any]] = {}

    def add(self, record: dict[str, Any]) -> None:
        etype, ip_value = canonical_ip(record.get("ip"))
        port = record.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            raise ValueError("no valid port")
        seen = _timestamp(record.get("update_time"))
        edge = {"ports": [port], "last_seen": seen}
        summary: dict[str, Any] = {
            "port": port,
            "service": _short(record.get("service")),
            "product": _short(record.get("product")),
            "transport": record.get("protocol")
            if record.get("protocol") in ("tcp", "udp")
            else None,
            "last_seen": seen,
        }
        ja3s = _hex(record.get("ssl.ja3s"), 32)
        if ja3s:
            summary["ja3s"] = ja3s
        for field in ("iconhash_md5", "body_hash", "header_hash"):  # Professional plan only
            digest = _hex(record.get(field), 32)
            if digest:
                summary[field] = digest
        cert = certificate_text(record.get("ssl"))
        if cert.get("serial"):
            summary["cert_serial"] = cert["serial"]
        summary |= untrusted(
            {
                "http_title": record.get("title"),
                "banner": record.get("banner"),
                "cert_subject_dn": cert.get("cert_subject_dn"),
                "cert_issuer_dn": cert.get("cert_issuer_dn"),
            }
        )
        services = self.services.setdefault(ip_value, [])
        if len(services) < MAX_SERVICES:
            services.append(summary)
        meta = self.seen.setdefault(
            ip_value,
            {
                "type": etype,
                "honeypot": False,
                **untrusted(
                    {
                        "isp": record.get("isp.name"),
                        "organization": record.get("organization.name"),
                        "country": record.get("country.name"),
                        "rdns": record.get("rdns"),
                    }
                ),
            },
        )
        if record.get("honeypot") == 1:
            meta["honeypot"] = True

        number = str(record.get("asn") or "").strip()
        if number.isdigit() and 0 < int(number) < 2**32:
            asn = f"AS{int(number)}"
            self.graph.entity(EntityType.ASN, asn)
            self.graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {"last_seen": None})
        jarm = _hex(record.get("ssl.jarm"), 62)
        if jarm and jarm != _ZERO_JARM:
            self.graph.entity(EntityType.JARM, jarm)
            self.graph.link(RelationshipType.SHARES_JARM, ip_value, jarm, edge)
        server = header_token("Server", server_line(record.get("header")))
        if server:
            self.graph.entity(EntityType.HTTP_HEADER, server[0], server[1])
            self.graph.link(RelationshipType.SHARES_HTTP_HEADER, ip_value, server[0], edge)
        name = _domain(record.get("domain"))
        names = self.domains.setdefault(ip_value, [])
        if name and name not in names:
            names.append(name)

    def finish(self) -> None:
        for ip_value, meta in self.seen.items():
            names = self.domains.get(ip_value, [])
            attrs: dict[str, Any] = {
                "zoomeye": {
                    "services": self.services.get(ip_value, []),
                    "honeypot": meta["honeypot"],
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
                        RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "domain"}
                    )


def _search_graph(data: dict[str, Any]) -> tuple[Graph, dict[str, Any]]:
    graph = Graph()
    hosts = _Hosts(graph)
    records = data.get("data")
    records = records if isinstance(records, list) else []
    kept = skipped = 0
    for record in records[:MAX_RECORDS]:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            hosts.add(record)
        except ValueError:
            skipped += 1
            continue
        kept += 1
    hosts.finish()
    stats = {
        "returned": kept,
        "hosts": len(hosts.seen),
        "skipped_records": skipped,
        "truncated": len(records) > MAX_RECORDS,
    }
    return graph, stats


def normalise_search(
    data: dict[str, Any], subject: dict[str, Any], *, total: int
) -> tuple[list[Entity], list[Relationship]]:
    """Service records; the total and the page stats ride on the subject entity."""
    graph, stats = _search_graph(data)
    graph.entity(
        EntityType(subject["type"]), subject["value"], {"zoomeye_search": {"total": total, **stats}}
    )
    return graph.result()


def normalise_search_page(
    data: dict[str, Any], *, total: int
) -> tuple[list[Entity], list[Relationship], dict[str, Any]]:
    """Records without a subject entity (composite-query runs, T2.23.b): stats beside the graph."""
    graph, stats = _search_graph(data)
    entities, relationships = graph.result()
    return entities, relationships, {"total": total, **stats}
