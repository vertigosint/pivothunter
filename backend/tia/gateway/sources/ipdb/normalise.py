"""Map an ip-db.com ``GET /api/v1/check/{ip}`` report to typed entities (spec §6.1, §9.1).

Response shape verified against the official OpenAPI 3.1 spec (https://ip-db.com/openapi.json,
schema ``CheckResult``, checked 2026-11-03), the documented example response
(https://ip-db.com/en/api-docs, checked 2026-11-03 — the fixture
``tests/fixtures/ipdb/check_185_220_101_45.json`` is that example, verbatim) and a live call
with the analyst's key on 2026-11-03 (``tests/fixtures/ipdb/check_185_220_101_45_live.json``,
verbatim; confirmed ``networkType``, ``asnName``/``asnDomain``/``asnDrop`` and a
``lastReportedAt`` without offset, read as UTC).

The report mixes typed values (score, ASN, country code, timestamps) with free text a network
owner or an attacker can influence (asnOrg, isp, city, abuse contact, blacklist feed names).
Only values that pass a type check become entity values or typed attributes; free text goes
under ``attributes["untrusted"]``, clipped and injection-screened. The raw response is kept in
the blob store.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.injection import is_injection_suspect

UNTRUSTED_MAX_LEN = 256
MAX_URL_LEN = 2048

_SCORE_LABELS = frozenset({"clean", "low", "suspicious", "critical"})
_NETWORK_TYPES = frozenset({"residential", "datacenter", "vpn", "tor", "unknown"})
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")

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
        if key not in self.relationships:
            self.relationships[key] = {
                "type": rtype.value,
                "src": src,
                "dst": dst,
                "attributes": {"via": "ipdb", **attributes},
            }

    def result(self) -> tuple[list[Entity], list[Relationship]]:
        return list(self.entities.values()), list(self.relationships.values())


def canonical_ip(value: Any) -> tuple[EntityType, str]:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("not an IP address") from exc
    etype = EntityType.IPV4 if ip.version == 4 else EntityType.IPV6
    return etype, ip.compressed


def _clip(value: Any) -> str:
    return "" if value is None else str(value)[:UNTRUSTED_MAX_LEN]


def _walk(value: Any) -> tuple[Any, bool]:
    """Clip a free-text value, preserving dict/list structure; returns (clipped, suspect)."""
    if isinstance(value, str):
        clipped = value[:UNTRUSTED_MAX_LEN]
        return clipped, is_injection_suspect(clipped)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        flag = False
        for k, v in list(value.items())[:50]:
            clipped, suspect = _walk(v)
            if clipped not in (None, "", []):
                out[str(k)[:64]] = clipped
                flag = flag or suspect
        return out, flag
    if isinstance(value, list):
        items: list[Any] = []
        flag = False
        for v in value[:50]:
            clipped, suspect = _walk(v)
            if clipped not in (None, "", []):
                items.append(clipped)
                flag = flag or suspect
        return items, flag
    if value is None:
        return None, False
    if isinstance(value, bool | int | float):
        return value, False
    text = str(value)[:UNTRUSTED_MAX_LEN]
    return text, is_injection_suspect(text)


def untrusted(fields: dict[str, Any]) -> dict[str, Any]:
    """Free text from the source: clipped, then screened; flags name the fields, never the text."""
    clipped: dict[str, Any] = {}
    flagged: list[str] = []
    for key, value in fields.items():
        clean, suspect = _walk(value)
        if clean not in (None, "", []):
            clipped[key] = clean
            if suspect:
                flagged.append(key)
    out: dict[str, Any] = {}
    if clipped:
        out["untrusted"] = clipped
        if flagged:
            out["injection_flags"] = sorted(flagged)
    return out


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _score(value: Any) -> int | None:
    n = _int(value)
    return n if n is not None and 0 <= n <= 100 else None


def _enum(value: Any, allowed: frozenset[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _country(value: Any) -> str | None:
    return value if isinstance(value, str) and _COUNTRY_RE.match(value) else None


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)  # live responses may omit the offset; docs say UTC
    return parsed.astimezone(UTC).isoformat()


def _url(value: Any) -> str | None:
    """http(s) URL only, length-capped, no quotes/control characters."""
    text = str(value or "").strip()
    if not text or len(text) > MAX_URL_LEN:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if re.search(r'["\\\x00-\x1f\x7f]', text):
        return None
    return text


def _asn(value: Any) -> str | None:
    n = _int(value)
    if n is None or not 0 < n < 2**32:
        return None
    return f"AS{n}"


def _breakdown(value: Any) -> dict[str, int] | None:
    obj = _obj(value)
    if not obj:
        return None
    out = {
        k: n
        for k in ("feeds", "reports", "dnsbl", "liftedListing", "neighbourhood")
        if (n := _int(obj.get(k))) is not None
    }
    return out or None


def _neighbourhood(value: Any) -> dict[str, Any] | None:
    obj = _obj(value)
    block = obj.get("block")
    if not isinstance(block, str) or not _CIDR_RE.match(block):
        return None
    try:
        block = ipaddress.ip_network(block, strict=False).compressed
    except ValueError:
        return None
    listed, size = _int(obj.get("listed")), _int(obj.get("blockSize"))
    percent = obj.get("percent")
    out: dict[str, Any] = {"block": block}
    if listed is not None and listed >= 0:
        out["listed"] = listed
    if size is not None and size > 0:
        out["block_size"] = size
    if isinstance(percent, int | float) and not isinstance(percent, bool) and 0 <= percent <= 100:
        out["percent"] = percent
    return out


def _lifted(value: Any) -> dict[str, Any] | None:
    obj = _obj(value)
    if not obj:
        return None
    out: dict[str, Any] = {}
    delisted = _timestamp(obj.get("delistedAt"))
    if delisted:
        out["delisted_at"] = delisted
    prior = _score(obj.get("priorScore"))
    if prior is not None:
        out["prior_score"] = prior
    for key, attr in (("cycles", "cycles"), ("daysSince", "days_since")):
        n = _int(obj.get(key))
        if n is not None and n >= 0:
            out[attr] = n
    return out or None


def _clipped_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_clip(v) for v in value if isinstance(v, str | int | float)][:50]


def _dnsbl_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    out: list[dict[str, Any]] = []
    for item in value[:50]:
        obj = _obj(item)
        zone = _clip(obj.get("zone"))
        if not zone:
            continue
        entry: dict[str, Any] = {"zone": zone, "listed": bool(obj.get("listed"))}
        label = _clip(obj.get("label"))
        if label:
            entry["label"] = label
        codes = _clipped_list(obj.get("codes"))
        if codes:
            entry["codes"] = codes
        out.append(entry)
    return out


def _abuse_contact(value: Any) -> dict[str, str]:
    """The RDAP abuse contact: free text from the registry record, clipped and screened."""
    if isinstance(value, str):
        return {"raw": _clip(value)}
    obj = _obj(value)
    return {k: _clip(obj.get(k)) for k in ("email", "name", "handle") if obj.get(k) is not None}


def normalise_check(
    data: dict[str, Any], subject: dict[str, Any]
) -> tuple[list[Entity], list[Relationship]]:
    """One /check report -> the subject IP entity with typed `ipdb` attributes (plus untrusted
    text) and its ASN with a `hosted_in_asn` link. The subject entity is authoritative: a
    mismatched `ipAddress` in the report does not change it."""
    if not isinstance(data, dict):
        data = {}
    graph = Graph()
    etype, ip_value = canonical_ip(subject["value"])

    attrs: dict[str, Any] = {}
    typed: dict[str, Any] = {}
    version = _int(data.get("ipVersion"))
    if version in (4, 6):
        typed["ip_version"] = version
    if isinstance(data.get("isPrivate"), bool):
        typed["is_private"] = data["isPrivate"]
    score = _score(data.get("abuseConfidenceScore"))
    if score is not None:
        typed["abuse_confidence_score"] = score
    label = _enum(data.get("scoreLabel"), _SCORE_LABELS)
    if label:
        typed["score_label"] = label
    breakdown = _breakdown(data.get("scoreBreakdown"))
    if breakdown:
        typed["score_breakdown"] = breakdown
    network = _enum(data.get("networkType"), _NETWORK_TYPES)
    if network:
        typed["network_type"] = network
    country = _country(data.get("countryCode"))
    if country:
        typed["country_code"] = country
    for key, attr in (
        ("totalReports", "total_reports"),
        ("distinctReporters", "distinct_reporters"),
    ):
        n = _int(data.get(key))
        if n is not None and n >= 0:
            typed[attr] = n
    reported = _timestamp(data.get("lastReportedAt"))
    if reported:
        typed["last_reported_at"] = reported
    report_url = _url(data.get("reportUrl"))
    if report_url:
        typed["report_url"] = report_url
    neighbourhood = _neighbourhood(data.get("prefixNeighbourhood"))
    if neighbourhood:
        typed["prefix_neighbourhood"] = neighbourhood
    lifted = _lifted(data.get("liftedListing"))
    if lifted:
        typed["lifted_listing"] = lifted
    # Typed counts so the blacklist/DNSBL matches are scannable without reading the
    # quarantined feed-name lists (blacklist_sources / dnsbl stay under `untrusted`).
    blacklist = _clipped_list(data.get("blacklistSources"))
    if blacklist:
        typed["blacklist_count"] = len(blacklist)
    dnsbl = _dnsbl_list(data.get("dnsbl"))
    listed_zones = sum(1 for entry in dnsbl if entry.get("listed"))
    if dnsbl:
        typed["dnsbl_count"] = len(dnsbl)
        typed["dnsbl_listed_count"] = listed_zones
    if typed:
        attrs["ipdb"] = typed

    attrs |= untrusted(
        {
            "country_name": data.get("countryName"),
            "city": data.get("city"),
            "asn_org": data.get("asnOrg"),
            "asn_name": data.get("asnName"),
            "asn_domain": data.get("asnDomain"),
            "isp": data.get("isp"),
            "abuse_contact": _abuse_contact(data.get("abuseContact")) or None,
            "blacklist_sources": blacklist or None,
            "dnsbl": dnsbl or None,
        }
    )
    graph.entity(etype, ip_value, attrs)

    asn = _asn(data.get("asn"))
    if asn:
        graph.entity(EntityType.ASN, asn)
        graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, {})

    return graph.result()
