"""Map VirusTotal API v3 objects to typed entities (spec §6.1).

Object shapes (https://docs.virustotal.com/reference/domains-object, ip-object, files-object,
resolution-object; checked 2026-10-31): ``{"data": {"id", "type", "attributes": {…}}}`` for
reports, ``{"data": [ … ], "meta": {"count"}}`` for relationship lists.

Verdict counts are third-party opinions and stay attributes (``attributes.vt``). Free text
(categories, tags, AS owner, file names) is chosen by vendors or by the adversary: it is
clipped, kept under ``attributes.untrusted`` and injection-screened, never used as a value.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.internal import internal_reason

Normalised = tuple[list[dict[str, Any]], list[dict[str, Any]]]

TEXT_MAX = 200
LIST_MAX = 20
_HEX = {n: re.compile(rf"^[0-9a-f]{{{n}}}$") for n in (32, 40, 62, 64)}
_ZERO_JARM = "0" * 62
_STATS = ("malicious", "suspicious", "harmless", "undetected")


class VTValueError(ValueError):
    pass


def canonical_ip(value: Any) -> tuple[str, str]:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise VTValueError("invalid IP address") from exc
    return (EntityType.IPV4 if addr.version == 4 else EntityType.IPV6).value, str(addr)


def canonical_hash(value: Any) -> str:
    v = str(value).strip().lower()
    if not any(_HEX[n].match(v) for n in (32, 40, 64)):
        raise VTValueError("invalid file hash")
    return v


def _hex(value: Any, length: int) -> str | None:
    v = str(value or "").strip().lower()
    return v if _HEX[length].match(v) else None


def _name(value: Any) -> str | None:
    try:
        return validate_domain(str(value))
    except FactValidationError:
        return None


def _iso(epoch: Any) -> str | None:
    if isinstance(epoch, int) and 0 < epoch < 2**33:
        return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")
    return None


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clip(value: Any) -> str:
    return str(value)[:TEXT_MAX] if value is not None else ""


def _untrusted(fields: dict[str, Any]) -> dict[str, Any]:
    """Free text under `untrusted`, with the names of fields that look like injection."""
    kept: dict[str, Any] = {}
    flags: list[str] = []
    for key, value in fields.items():
        if isinstance(value, list):
            items = [_clip(v) for v in value[:LIST_MAX] if v]
            if items:
                kept[key] = items
                if any(is_injection_suspect(i) for i in items):
                    flags.append(key)
        elif value:
            kept[key] = _clip(value)
            if is_injection_suspect(kept[key]):
                flags.append(key)
    out: dict[str, Any] = {"untrusted": kept} if kept else {}
    if flags:
        out["injection_flags"] = flags
    return out


def _verdicts(attrs: dict[str, Any]) -> dict[str, Any]:
    stats = attrs.get("last_analysis_stats")
    stats = stats if isinstance(stats, dict) else {}
    out: dict[str, Any] = {k: stats[k] for k in _STATS if isinstance(stats.get(k), int)}
    if isinstance(attrs.get("reputation"), int):
        out["reputation"] = attrs["reputation"]
    analysed = _iso(attrs.get("last_analysis_date"))
    if analysed:
        out["last_analysis"] = analysed
    return out


def _data(payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data")
    if not isinstance(data, dict):
        raise VTValueError("VirusTotal object has no `data`")
    attrs = data.get("attributes")
    return attrs if isinstance(attrs, dict) else {}


def _rel(rtype: RelationshipType, src: str, dst: str, **attrs: Any) -> dict[str, Any]:
    return {
        "type": rtype.value,
        "src": src,
        "dst": dst,
        "attributes": {"via": "virustotal", **attrs},
    }


class _Graph:
    def __init__(self) -> None:
        self.entities: dict[tuple[str, str], dict[str, Any]] = {}
        self.relationships: list[dict[str, Any]] = []

    def entity(self, etype: str, value: str, attributes: dict[str, Any] | None = None) -> None:
        current = self.entities.setdefault(
            (etype, value), {"type": etype, "value": value, "attributes": {}}
        )
        current["attributes"].update(attributes or {})

    def out(self) -> Normalised:
        return list(self.entities.values()), self.relationships


def _tls(graph: _Graph, owner: str, attrs: dict[str, Any]) -> None:
    """Last HTTPS certificate and JARM VirusTotal saw on a domain or IP."""
    cert = attrs.get("last_https_certificate")
    if isinstance(cert, dict):
        sha256 = _hex(cert.get("thumbprint_sha256"), 64)
        if sha256:
            validity = _obj(cert.get("validity"))
            subject = _obj(cert.get("subject"))
            issuer = _obj(cert.get("issuer"))
            graph.entity(
                EntityType.X509_CERTIFICATE.value,
                sha256,
                {
                    "sha1": _hex(cert.get("thumbprint"), 40),
                    "serial": _clip(cert.get("serial_number")) or None,
                    **_untrusted({"subject_cn": subject.get("CN"), "issuer_cn": issuer.get("CN")}),
                },
            )
            edge: dict[str, Any] = {}
            for key, field in (("not_before", "not_before"), ("not_after", "not_after")):
                if isinstance(validity.get(field), str):
                    edge[key] = _clip(validity[field])
            graph.relationships.append(
                _rel(RelationshipType.PRESENTS_CERTIFICATE, owner, sha256, **edge)
            )
    jarm = _hex(attrs.get("jarm"), 62)
    if jarm and jarm != _ZERO_JARM:
        graph.entity(EntityType.JARM.value, jarm)
        graph.relationships.append(_rel(RelationshipType.SHARES_JARM, owner, jarm))


def normalise_domain_report(payload: dict[str, Any], domain: str) -> Normalised:
    seed = validate_domain(domain)
    attrs = _data(payload)
    graph = _Graph()
    vt = _verdicts(attrs)
    created = _iso(attrs.get("creation_date"))
    if created:
        vt["creation_date"] = created
    categories = attrs.get("categories")
    graph.entity(
        EntityType.DOMAIN.value,
        seed,
        {
            "vt": vt,
            **_untrusted(
                {
                    "vt_categories": sorted(
                        {str(v) for v in categories.values()}
                        if isinstance(categories, dict)
                        else []
                    ),
                    "vt_tags": _list(attrs.get("tags")),
                }
            ),
        },
    )
    dns_seen = _iso(attrs.get("last_dns_records_date"))
    records = attrs.get("last_dns_records")
    for record in records[:100] if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        rtype, value = record.get("type"), record.get("value")
        edge = {"record": rtype, **({"last_seen": dns_seen} if dns_seen else {})}
        if rtype in ("A", "AAAA"):
            try:
                ip_type, ip = canonical_ip(value)
            except VTValueError:
                continue
            graph.entity(ip_type, ip)
            graph.relationships.append(_rel(RelationshipType.RESOLVES_TO, seed, ip, **edge))
        elif rtype == "NS" and (host := _name(value)):
            graph.entity(EntityType.NAMESERVER.value, host)
            graph.relationships.append(_rel(RelationshipType.USES_NAMESERVER, seed, host, **edge))
        elif rtype == "CNAME" and (target := _name(value)):
            graph.entity(EntityType.DOMAIN.value, target)
            graph.relationships.append(_rel(RelationshipType.RESOLVES_TO, seed, target, **edge))
    registrar = _clip(attrs.get("registrar")).strip()
    if registrar:
        flags = {"injection_flags": ["name"]} if is_injection_suspect(registrar) else {}
        graph.entity(EntityType.REGISTRAR.value, registrar, flags)
        graph.relationships.append(_rel(RelationshipType.REGISTERED_WITH, seed, registrar))
    _tls(graph, seed, attrs)
    return graph.out()


def normalise_ip_report(payload: dict[str, Any], ip: str) -> Normalised:
    ip_type, value = canonical_ip(ip)
    attrs = _data(payload)
    graph = _Graph()
    vt = _verdicts(attrs)
    country = attrs.get("country")
    if isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country):
        vt["country"] = country
    graph.entity(
        ip_type,
        value,
        {
            "vt": vt,
            **_untrusted(
                {
                    "as_owner": attrs.get("as_owner"),
                    "vt_tags": _list(attrs.get("tags")),
                }
            ),
        },
    )
    asn = attrs.get("asn")
    network = attrs.get("network")
    prefix = None
    if isinstance(network, str):
        try:
            prefix = str(ipaddress.ip_network(network.strip(), strict=False))
        except ValueError:
            prefix = None
    if prefix:
        graph.entity(EntityType.NETBLOCK.value, prefix)
        graph.relationships.append(_rel(RelationshipType.IN_NETBLOCK, value, prefix))
    if isinstance(asn, int) and 0 < asn <= 4_294_967_295:
        graph.entity(EntityType.ASN.value, f"AS{asn}")
        graph.relationships.append(
            _rel(RelationshipType.HOSTED_IN_ASN, prefix or value, f"AS{asn}")
        )
    _tls(graph, value, attrs)
    return graph.out()


def normalise_resolutions(payload: dict[str, Any], subject_type: str, subject: str) -> Normalised:
    """Passive DNS: domains seen on an IP, or IPs a domain resolved to, with the last date."""
    if subject_type == "domain":
        subject = validate_domain(subject)
    else:
        subject_type, subject = canonical_ip(subject)
    graph = _Graph()
    meta = _obj(payload.get("meta"))
    items = _list(payload.get("data"))
    total = meta.get("count") if isinstance(meta.get("count"), int) else len(items)
    graph.entity(subject_type, subject, {"vt_resolutions": {"total": total, "returned": 0}})
    returned = 0
    for item in items:
        attrs = item.get("attributes") if isinstance(item, dict) else None
        if not isinstance(attrs, dict):
            continue
        host = _name(attrs.get("host_name"))
        try:
            ip_type, ip = canonical_ip(attrs.get("ip_address"))
        except VTValueError:
            continue
        if host is None or (subject_type == "domain" and host != subject):
            continue
        if subject_type != "domain" and ip != subject:
            continue
        graph.entity(EntityType.DOMAIN.value, host)
        graph.entity(ip_type, ip)
        seen = _iso(attrs.get("date"))
        graph.relationships.append(
            _rel(
                RelationshipType.HISTORICAL_RESOLVES_TO,
                host,
                ip,
                **({"last_seen": seen} if seen else {}),
            )
        )
        returned += 1
    graph.entities[(subject_type, subject)]["attributes"]["vt_resolutions"]["returned"] = returned
    return graph.out()


def normalise_file_report(payload: dict[str, Any], file_hash: str) -> Normalised:
    """File verdicts. The entity keeps the hash the analyst gave; the other hashes are
    attributes, so a later lookup by SHA-256 does not create a second node."""
    value = canonical_hash(file_hash)
    attrs = _data(payload)
    vt = _verdicts(attrs)
    for key in ("md5", "sha1", "sha256"):
        h = _hex(attrs.get(key), {"md5": 32, "sha1": 40, "sha256": 64}[key])
        if h:
            vt[key] = h
    if isinstance(attrs.get("size"), int):
        vt["size"] = attrs["size"]
    first = _iso(attrs.get("first_submission_date"))
    if first:
        vt["first_submission"] = first
    threat = attrs.get("popular_threat_classification")
    label = threat.get("suggested_threat_label") if isinstance(threat, dict) else None
    names = _list(attrs.get("names"))
    entity = {
        "type": EntityType.FILE_HASH.value,
        "value": value,
        "attributes": {
            "vt": vt,
            **_untrusted(
                {
                    "meaningful_name": attrs.get("meaningful_name"),
                    "names": names,
                    "type_description": attrs.get("type_description"),
                    "threat_label": label,
                    "vt_tags": _list(attrs.get("tags")),
                }
            ),
        },
    }
    return [entity], []


# --- relationships (ADR-0015) ---------------------------------------------------------------

# Relationships every key may read (https://docs.virustotal.com/reference/files, domains-object,
# ip-object: "Accessibility: Everyone", checked 2026-11-28), asked with the report in one request.
FILE_RELATIONSHIPS = (
    "contacted_domains",
    "contacted_ips",
    "contacted_urls",
    "execution_parents",
    "dropped_files",
    "bundled_files",
)
ADDRESS_RELATIONSHIPS = ("communicating_files", "referrer_files")
DESCRIPTORS_MAX = 40  # per relationship, whatever VirusTotal sends
_URL_MAX = 2048


def _url(text: Any) -> tuple[str, str] | None:
    if not isinstance(text, str) or not 0 < len(text) <= _URL_MAX:
        return None
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in text):
        return None
    try:
        parts = urlsplit(text)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if _name(host) is None:
            return None
    return EntityType.URL.value, text


def _descriptor_value(item: Any) -> tuple[str, str] | None:
    """A relationship descriptor -> (entity type, validated value), or None. Descriptors carry a
    type and an id (no free text); a URL object's id is a hash, so a URL needs its text in
    `context_attributes.url`."""
    if not isinstance(item, dict) or "error" in item:
        return None
    kind, ident = item.get("type"), item.get("id")
    if not isinstance(ident, str):
        return None
    if kind == "file":
        value = _hex(ident, 64)
        return (EntityType.FILE_HASH.value, value) if value else None
    if kind == "domain":
        host = _name(ident)
        return (EntityType.DOMAIN.value, host) if host else None
    if kind == "ip_address":
        try:
            return canonical_ip(ident)
        except VTValueError:
            return None
    if kind == "url":
        return _url(_obj(item.get("context_attributes")).get("url"))
    return None


def _sandbox_artefact(etype: str, value: str) -> bool:
    """A sandbox's own traffic, not the sample's infrastructure (seen live 2026-11-28 on
    WannaCry's `contacted_*`): loopback and private addresses (the sandbox's network), and the
    reverse-DNS names it looks up (`*.in-addr.arpa`, `*.ip6.arpa`). Counted, never kept."""
    if internal_reason(etype, value) is not None:
        return True
    return etype == EntityType.DOMAIN.value and value.endswith((".in-addr.arpa", ".ip6.arpa"))


def _edge(
    relationship: str, seed: str, other: str
) -> tuple[RelationshipType, str, str, str | None]:
    """(type, src, dst, `file_related` kind) for one descriptor of `relationship` on the seed."""
    if relationship.startswith("contacted_"):
        return RelationshipType.COMMUNICATES_WITH, seed, other, None
    if relationship == "communicating_files":
        return RelationshipType.COMMUNICATES_WITH, other, seed, None
    if relationship == "referrer_files":
        return RelationshipType.REFERENCES, other, seed, None
    if relationship == "execution_parents":
        return RelationshipType.FILE_RELATED, other, seed, "executed"
    if relationship == "dropped_files":
        return RelationshipType.FILE_RELATED, seed, other, "dropped"
    return RelationshipType.FILE_RELATED, seed, other, "bundled"


def _with_relationships(
    report: Normalised,
    payload: dict[str, Any],
    seed_type: str,
    seed: str,
    names: tuple[str, ...],
) -> Normalised:
    """Add the descriptors of `names` (under `data.relationships`) to a report's graph."""
    graph = _Graph()
    for e in report[0]:
        graph.entity(e["type"], e["value"], e.get("attributes"))
    graph.relationships.extend(report[1])
    rels = _obj(_obj(payload.get("data")).get("relationships"))
    counts: dict[str, dict[str, Any]] = {}
    for name in names:
        block = _obj(rels.get(name))
        kept = 0
        dropped = 0
        for item in _list(block.get("data"))[:DESCRIPTORS_MAX]:
            found = _descriptor_value(item)
            if found is None or found == (seed_type, seed):
                continue
            if _sandbox_artefact(*found):
                dropped += 1
                continue
            etype, value = found
            graph.entity(etype, value)
            rtype, src, dst, kind = _edge(name, seed, value)
            extra = {"kind": kind} if kind else {}
            graph.relationships.append(_rel(rtype, src, dst, relationship=name, **extra))
            kept += 1
        stats: dict[str, Any] = {"returned": kept}
        if dropped:
            stats["sandbox_artefacts"] = dropped
        count = _obj(block.get("meta")).get("count")
        if isinstance(count, int) and not isinstance(count, bool):
            stats["total"] = count
        if _obj(block.get("links")).get("next") or _obj(block.get("meta")).get("cursor"):
            stats["more"] = True
        counts[name] = stats
    graph.entity(seed_type, seed, {"vt_relationships": counts})
    return graph.out()


def normalise_file_relationships(payload: dict[str, Any], file_hash: str) -> Normalised:
    """File report plus its public relationships. The seed keeps the hash the analyst gave;
    descriptors name files by SHA-256."""
    value = canonical_hash(file_hash)
    report = normalise_file_report(payload, value)
    return _with_relationships(
        report, payload, EntityType.FILE_HASH.value, value, FILE_RELATIONSHIPS
    )


def normalise_address_files(payload: dict[str, Any], subject_type: str, subject: str) -> Normalised:
    """Domain or IP report plus the files that communicate with it or name it."""
    if subject_type == "domain":
        seed = validate_domain(subject)
        report = normalise_domain_report(payload, seed)
        seed_type = EntityType.DOMAIN.value
    else:
        seed_type, seed = canonical_ip(subject)
        report = normalise_ip_report(payload, seed)
    return _with_relationships(report, payload, seed_type, seed, ADDRESS_RELATIONSHIPS)
