"""Map Shodan host / search banners to typed entities (spec §6.1, §9.1).

Banner fields used, checked on live responses on 2026-10-30 (https://datapedia.shodan.io/ is the
field reference): host ``ip_str, asn, org, isp, ports, hostnames, domains, tags, last_update,
data[]``; per service ``port, transport, timestamp, product, ssl.cert.{fingerprint.{sha1,sha256},
serial, expires, issued, subject.CN, issuer.CN}, ssl.jarm, http.{favicon.hash, html_hash,
headers_hash, title, server}, ssh.fingerprint, hash`` (banner hash) and ``ssl.cert.{subject,
issuer}.{CN,O}`` (both checked on the verbatim fixture ``tests/fixtures/shodan/host_8.8.8.8.json``).
``ssl.cert.extensions[]`` (``subjectAltName``, ``authorityKeyIdentifier``: DER as escaped text,
checked live 2026-11-12, fixture ``host_85.137.56.245_mkcert.json``) give the certificate's SAN
domains and its CA's key id (`x509_ext`). ``ssl.cert.{subject,issuer}.OU`` (a string, checked on
the same fixture: mkcert writes ``user@machine`` there) becomes a ``cert_ou`` token (ADR-0008).

Everything in a banner is attacker-controlled (the scanned server chose it). Only values that
pass a type validator become entity values; free text (org, ISP, product, titles) goes under
``attributes["untrusted"]``, clipped and injection-screened. Certificate CN/O/OU and the Server
header are also pivots (ADR-0006): when the token screener accepts them they become
``cert_cn`` / ``cert_org`` / ``cert_ou`` / ``http_header`` entities
(`tia.gateway.sources.pivot_tokens`). The
banner ``hash`` of a non-HTTP service (SSH, FTP…) becomes a ``banner_hash`` entity; HTTP banners
are skipped because their data carries the Date header, so the hash changes on every scan.
Banner bodies are not kept here: the raw response is in the blob store.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from tia.gateway.sources.pivot_tokens import cert_name_token, header_token, pivot_token, role_edges
from tia.gateway.sources.shodan.x509_ext import authority_key_id, extension, san_domains
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

UNTRUSTED_MAX_LEN = 256
MAX_SERVICES = 64
MAX_NAMES = 100
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (40, 62, 64)}
_SSH_FP_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){15}$")
_ASN_RE = re.compile(r"^AS([0-9]{1,10})$", re.IGNORECASE)
_TAG_RE = re.compile(r"^[a-z0-9-]{1,32}$")
_INT32 = (-(2**31), 2**31 - 1)
_ZERO_JARM = "0" * 62

Entity = dict[str, Any]
Relationship = dict[str, Any]


class Graph:
    """Deduplicating entity/relationship accumulator."""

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
                "attributes": {"via": "shodan", **attributes},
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


def _asn(value: Any) -> str | None:
    match = _ASN_RE.match(str(value or "").strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        return None
    return f"AS{int(match.group(1))}"


def _int32(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return str(value) if _INT32[0] <= value <= _INT32[1] else None


def _hex(value: Any, length: int) -> str | None:
    text = str(value or "").strip().lower()
    return text if _HEX[length].match(text) else None


def _timestamp(value: Any) -> str | None:
    """Shodan uses ISO timestamps on banners and `YYYYMMDDhhmmssZ` on certificates."""
    if not isinstance(value, str):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(value[:26], fmt).replace(tzinfo=UTC).isoformat()
        except ValueError:
            continue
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


def add_service(graph: Graph, ip_value: str, service: dict[str, Any]) -> dict[str, Any] | None:
    """Add the fingerprints of one banner; return a short service summary for the host."""
    port = service.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        return None
    seen = _timestamp(service.get("timestamp"))
    edge = {"ports": [port], "last_seen": seen}

    ssl = _obj(service, "ssl")
    cert = _obj(ssl, "cert")
    fingerprint = _obj(cert, "fingerprint")
    sha256 = _hex(fingerprint.get("sha256"), 64)
    if sha256:
        subject = _obj(cert, "subject")
        issuer = _obj(cert, "issuer")
        graph.entity(
            EntityType.X509_CERTIFICATE,
            sha256,
            {
                # Shodan's `ssl.cert.fingerprint` filter matches the SHA-1 (verified live).
                "sha1": _hex(fingerprint.get("sha1"), 40),
                "serial": _clip(cert.get("serial")) or None,
                "not_before": _timestamp(cert.get("issued")),
                "not_after": _timestamp(cert.get("expires")),
                # ADR-0007: the CA's key id ties certificates of one CA (hex, validated).
                "authority_key_id": authority_key_id(extension(cert, "authorityKeyIdentifier")),
                **untrusted({"subject_cn": subject.get("CN"), "issuer_cn": issuer.get("CN")}),
            },
        )
        graph.link(RelationshipType.PRESENTS_CERTIFICATE, ip_value, sha256, edge)
        for domain in san_domains(extension(cert, "subjectAltName")):
            graph.entity(EntityType.DOMAIN, domain)
            graph.link(RelationshipType.CERT_SAN_CONTAINS, sha256, domain, {})
        add_cert_names(graph, sha256, subject.get("CN"), issuer.get("CN"))
        add_cert_orgs(graph, sha256, subject.get("O"), issuer.get("O"))
        add_cert_units(graph, sha256, subject.get("OU"), issuer.get("OU"))

    jarm = _hex(ssl.get("jarm"), 62)
    if jarm and jarm != _ZERO_JARM:
        graph.entity(EntityType.JARM, jarm)
        graph.link(RelationshipType.SHARES_JARM, ip_value, jarm, edge)

    http = _obj(service, "http")
    favicon = _obj(http, "favicon")
    for etype, rtype, raw in (
        (EntityType.FAVICON_MMH3, RelationshipType.SHARES_FAVICON_MMH3, favicon.get("hash")),
        (EntityType.HTTP_BODY_HASH, RelationshipType.SHARES_HTTP_BODY_HASH, http.get("html_hash")),
        (
            EntityType.HTTP_HEADERS_FP,
            RelationshipType.SHARES_HTTP_HEADERS_FP,
            http.get("headers_hash"),
        ),
    ):
        value = _int32(raw)
        if value is not None:
            graph.entity(etype, value, {"algorithm": "shodan_mmh3"})
            graph.link(rtype, ip_value, value, edge)

    server = header_token("Server", http.get("server"))
    if server:
        graph.entity(EntityType.HTTP_HEADER, server[0], server[1])
        graph.link(RelationshipType.SHARES_HTTP_HEADER, ip_value, server[0], edge)

    banner_hash = _int32(service.get("hash")) if not http else None
    if banner_hash is not None:
        graph.entity(EntityType.BANNER_HASH, banner_hash, {"algorithm": "shodan_mmh3"})
        graph.link(RelationshipType.SHARES_BANNER_HASH, ip_value, banner_hash, edge)

    ssh = _obj(service, "ssh")
    ssh_fp = str(ssh.get("fingerprint") or "").lower()
    if _SSH_FP_RE.match(ssh_fp):
        graph.entity(EntityType.SSH_HOST_KEY_FP, ssh_fp, {"algorithm": "md5"})
        graph.link(RelationshipType.SHARES_SSH_HOST_KEY_FP, ip_value, ssh_fp, edge)

    transport = service.get("transport") if service.get("transport") in ("tcp", "udp") else None
    summary: dict[str, Any] = {"port": port, "transport": transport, "last_seen": seen}
    summary |= untrusted({"product": service.get("product"), "http_title": http.get("title")})
    return summary


def add_cert_names(graph: Graph, cert: str, subject_cn: Any, issuer_cn: Any) -> None:
    """Certificate -> cert_cn tokens, the role (subject | issuer) on the edge."""
    pairs = [("subject", cert_name_token(subject_cn)), ("issuer", cert_name_token(issuer_cn))]
    for value, attrs, edge in role_edges(pairs):
        graph.entity(EntityType.CERT_CN, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_CN, cert, value, edge)


def add_cert_orgs(graph: Graph, cert: str, subject_o: Any, issuer_o: Any) -> None:
    """Certificate -> cert_org tokens, the role (subject | issuer) on the edge."""
    for value, attrs, edge in role_edges(
        [("subject", pivot_token(subject_o)), ("issuer", pivot_token(issuer_o))]
    ):
        graph.entity(EntityType.CERT_ORG, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_ORG, cert, value, edge)


def add_cert_units(graph: Graph, cert: str, subject_ou: Any, issuer_ou: Any) -> None:
    """Certificate -> cert_ou tokens, the role on the edge (ADR-0008). mkcert writes the
    `user@machine` that issued a leaf in its subject OU, and the CA's own in the issuer OU."""
    for value, attrs, edge in role_edges(
        [("subject", pivot_token(subject_ou)), ("issuer", pivot_token(issuer_ou))]
    ):
        graph.entity(EntityType.CERT_OU, value, attrs)
        graph.link(RelationshipType.SHARES_CERT_OU, cert, value, edge)


def add_host(graph: Graph, banner: dict[str, Any], services: list[Any]) -> str:
    """Host-level fields (IP, ASN, names) + every service; returns the IP entity value."""
    etype, ip_value = canonical_ip(banner.get("ip_str"))
    summaries = []
    for service in services[:MAX_SERVICES]:
        if isinstance(service, dict):
            summary = add_service(graph, ip_value, service)
            if summary:
                summaries.append(summary)
    ports = sorted({p for p in banner.get("ports") or [] if isinstance(p, int) and 0 < p < 65536})
    tags = sorted({t for t in banner.get("tags") or [] if isinstance(t, str) and _TAG_RE.match(t)})
    attrs: dict[str, Any] = {
        "shodan": {
            "ports": ports or sorted({s["port"] for s in summaries}),
            "tags": tags,
            "last_update": _timestamp(banner.get("last_update")),
            "services": summaries,
            "services_truncated": len(services) > MAX_SERVICES,
        }
    }
    attrs |= untrusted({"org": banner.get("org"), "isp": banner.get("isp")})
    graph.entity(etype, ip_value, attrs)

    asn = _asn(banner.get("asn"))
    if asn:
        graph.entity(EntityType.ASN, asn)
        graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {"last_seen": None})
    for name in _domains(banner.get("hostnames")):
        graph.entity(EntityType.DOMAIN, name)
        graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "hostnames"})
    return ip_value


def normalise_host(data: dict[str, Any]) -> tuple[list[Entity], list[Relationship]]:
    graph = Graph()
    services = _list(data, "data")
    add_host(graph, data, services)
    return graph.result()


def normalise_search(
    data: dict[str, Any], subject: Entity | None, *, max_matches: int = 100
) -> tuple[list[Entity], list[Relationship]]:
    """`matches` are one banner per (ip, port): group them per IP."""
    graph = Graph()
    matches = _list(data, "matches")
    by_ip: dict[str, list[dict[str, Any]]] = {}
    skipped = 0
    for match in matches[:max_matches]:
        try:
            _, ip_value = canonical_ip(match.get("ip_str") if isinstance(match, dict) else None)
        except ValueError:
            skipped += 1
            continue
        by_ip.setdefault(ip_value, []).append(match)
    for banners in by_ip.values():
        add_host(graph, banners[0], banners)
    if subject is not None:
        stats = {
            "total": data.get("total") if isinstance(data.get("total"), int) else None,
            "returned_ips": len(by_ip),
            "skipped_matches": skipped,
            "truncated": len(matches) > max_matches,
            "facets": facets(data),
        }
        graph.entity(EntityType(subject["type"]), subject["value"], {"shodan_search": stats})
    return graph.result()


def facets(data: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Facet buckets: counts are trusted ints, bucket values are untrusted text (clipped)."""
    out: dict[str, list[dict[str, Any]]] = {}
    raw = _obj(data, "facets")
    for name, buckets in list(raw.items())[:10]:
        rows = []
        for bucket in buckets[:100] if isinstance(buckets, list) else []:
            if isinstance(bucket, dict) and isinstance(bucket.get("count"), int):
                rows.append({"value": _clip(bucket.get("value")), "count": bucket["count"]})
        out[_clip(name)] = rows
    return out


def normalise_count(
    data: dict[str, Any], subject: Entity
) -> tuple[list[Entity], list[Relationship]]:
    graph = Graph()
    stats = {
        "total": data.get("total") if isinstance(data.get("total"), int) else None,
        "facets": facets(data),
    }
    graph.entity(EntityType(subject["type"]), subject["value"], {"shodan_count": stats})
    return graph.result()


MAX_DNS_RECORDS = 200
MAX_DNS_SUBDOMAINS = 200


def normalise_dns_resolve(
    data: dict[str, Any], domain: str
) -> tuple[list[Entity], list[Relationship]]:
    """`GET /dns/resolve?hostnames=…` → `{hostname: ip | null}` (verified live 2026-11-01; the
    endpoint spends no query credit — `/api-info` unchanged before/after). Shodan's own DNS
    database: no query reaches the domain's nameservers, so this stays passive."""
    graph = Graph()
    graph.entity(EntityType.DOMAIN, domain)
    resolved = 0
    queried = 0
    for host, ip in data.items():
        if not isinstance(host, str):
            continue
        queried += 1
        try:
            name = validate_domain(host.strip().lower())
        except FactValidationError:
            continue
        if not ip:  # unknown hostname: null
            continue
        try:
            etype, ip_value = canonical_ip(ip)
        except ValueError:
            continue
        graph.entity(EntityType.DOMAIN, name)
        graph.entity(etype, ip_value)
        graph.link(RelationshipType.RESOLVES_TO, name, ip_value, {"source_field": "dns/resolve"})
        resolved += 1
    graph.entity(
        EntityType.DOMAIN,
        domain,
        {"shodan_dns_resolve": {"queried": queried, "resolved": resolved}},
    )
    return graph.result()


def normalise_dns_domain(
    data: dict[str, Any], domain: str
) -> tuple[list[Entity], list[Relationship]]:
    """`GET /dns/domain/{domain}` → `{domain, subdomains, tags, more, data[]}` where each record
    is `{subdomain, type, value, options, last_seen}` (verified live 2026-11-01, 0 query credit).

    A/AAAA → ipv4/ipv6 + `historical_resolves_to` (Shodan's DNS DB is scan data, `last_seen`);
    NS → nameserver + `uses_nameserver`; CNAME → domain + `resolves_to`. MX/TXT/SOA values are
    attacker-controlled text: kept clipped and injection-screened on the domain entity's
    attributes, never as entity values (the vocabulary has no MX relationship to link them).
    """
    graph = Graph()
    tags = [t for t in _list(data, "tags") if isinstance(t, str) and _TAG_RE.match(t)][:32]
    stats: dict[str, Any] = {
        "tags": tags,
        "more_records": bool(data.get("more")),
        "record_counts": {},
    }
    extra_text: dict[str, list[str]] = {}
    graph.entity(EntityType.DOMAIN, domain, {"shodan_dns": stats})

    subdomains = _list(data, "subdomains")[:MAX_DNS_SUBDOMAINS]
    for sub in subdomains:
        if not isinstance(sub, str):
            continue
        try:
            name = validate_domain(f"{sub.strip().lower()}.{domain}")
        except FactValidationError:
            continue
        graph.entity(EntityType.DOMAIN, name, {"source_field": "dns/domain subdomains"})

    records = _list(data, "data")[:MAX_DNS_RECORDS]
    for record in records:
        if not isinstance(record, dict):
            continue
        rtype = record.get("type")
        value = record.get("value")
        sub = record.get("subdomain")
        if isinstance(sub, str) and sub.strip():
            try:
                fqdn = validate_domain(f"{sub.strip().lower()}.{domain}")
            except FactValidationError:
                continue
        else:
            fqdn = domain
        seen = _timestamp(record.get("last_seen"))
        options = record.get("options")
        ttl = options.get("ttl") if isinstance(options, dict) else None
        edge = {"record": rtype, "last_seen": seen, "ttl": ttl if isinstance(ttl, int) else None}
        counts = stats["record_counts"]
        counts[str(rtype)] = counts.get(str(rtype), 0) + 1
        if rtype in ("A", "AAAA") and value:
            try:
                etype, ip_value = canonical_ip(value)
            except ValueError:
                continue
            graph.entity(etype, ip_value)
            graph.link(RelationshipType.HISTORICAL_RESOLVES_TO, fqdn, ip_value, edge)
        elif rtype == "NS" and isinstance(value, str) and value.strip():
            try:
                ns = validate_domain(value.strip().lower())
            except FactValidationError:
                continue
            graph.entity(EntityType.NAMESERVER, ns)
            graph.link(RelationshipType.USES_NAMESERVER, fqdn, ns, edge)
        elif rtype == "CNAME" and isinstance(value, str) and value.strip():
            try:
                target = validate_domain(value.strip().lower().rstrip("."))
            except FactValidationError:
                continue
            graph.entity(EntityType.DOMAIN, target)
            graph.link(RelationshipType.RESOLVES_TO, fqdn, target, edge)
        elif rtype in ("MX", "TXT", "SOA") and isinstance(value, str) and value.strip():
            extra_text.setdefault(str(rtype), []).append(value)
        # other record types (SRV, CAA, …): counted only

    if extra_text:
        flat = {k: "; ".join(vs[:10]) for k, vs in extra_text.items()}
        graph.entity(EntityType.DOMAIN, domain, untrusted(flat))  # clipped + injection-screened
    stats["truncated"] = len(_list(data, "data")) > MAX_DNS_RECORDS
    return graph.result()
