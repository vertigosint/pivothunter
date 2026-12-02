"""Deterministic noise filtering (T1.13, spec §6.4 rule 3), applied before the planner sees data.

Three jobs:
1. `classify` tags an entity with noise categories (CDN/cloud ranges, parking/sinkhole NS,
   default certs/content, shared-parent domains, public-CA certificate names, MISP warning lists
   set to `block`, T1.46). Tags are data, never decisions by the LLM. A category marked `hidden`
   in the policy (public_ca) is also left out of the planner digest and hidden in the graph
   until the analyst asks to see it.
2. `blocked` says whether a transform may run from an entity, per `config/noise/policy.yaml`.
   The analyst may lift the `warninglist` block on one entity (ADR-0014); nothing else.
3. `aggregate` turns an over-threshold fan-out into one `cluster` node instead of N entities.

Comparisons are exact or suffix matches on validated values; untrusted text (cert CN) is only
compared for equality, never interpreted.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.contracts.transforms import TransformOutput
from tia.engine.noise.warninglist_feed import WarningListFeed
from tia.engine.noise.warninglists import (
    SEED_HITS_KEY,
    WARNINGLIST_CATEGORY,
    WarningHit,
    WarningLists,
    WarningListSource,
    lifted,
    load_config,
    strip_override,
)
from tia.graph.vocabulary import EntityType, RelationshipType

CLUSTER_SAMPLE = 10

# ADR-0015 amendment (analyst 2026-11-28, review queue #69 option B): TIA's own warning list of
# zones an analysis sandbox contacts whatever the sample (OS, browser and CA traffic). It blocks
# like a MISP `block` list, so the analyst's lift, the digest and the scoring treat it alike.
SANDBOX_TELEMETRY_LIST = "tia-sandbox-telemetry"
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
# T2.18.d: entity types whose pivot is a free Shodan count, so the count can tag them prevalent.
TOKEN_PIVOT_TYPES = frozenset({"cert_cn", "cert_org", "cert_ou", "banner_hash", "http_header"})


class _Category(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str
    block: list[str] = Field(default_factory=list)
    # Hidden by default: not in the planner digest, hidden in the graph unless the analyst
    # turns the category on (analyst decision 2026-11-05 for public CAs).
    hidden: bool = False


class _Prevalence(BaseModel):
    """(ANALYST TUNING, HR-29) T2.18.d: free-count threshold for the `prevalent` tag."""

    model_config = ConfigDict(extra="forbid")

    count_above: int = Field(default=1000, ge=1)


class NoisePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    categories: dict[str, _Category]
    prevalence: _Prevalence = Field(default_factory=_Prevalence)


class NoiseIndicators(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parking_nameservers: list[str] = Field(default_factory=list)
    sinkhole_nameservers: list[str] = Field(default_factory=list)
    sinkhole_ips: list[str] = Field(default_factory=list)
    default_cert_cns: list[str] = Field(default_factory=list)
    default_favicon_mmh3: list[str | int] = Field(default_factory=list)
    default_http_body_hash: list[str | int] = Field(default_factory=list)
    shared_parent_domains: list[str] = Field(default_factory=list)
    sandbox_telemetry_domains: list[str] = Field(default_factory=list)


# Words that say nothing about who runs a CA (analyst batch #28, T1.31.e). A name made only of
# them (`Root CA`, `Corporate Issuing CA 2`) is not a public CA's identity: an actor's private
# CA can carry it too, so it is never hidden as `public_ca`.
_GENERIC_CA_WORDS = frozenset(
    [
        "root",
        "ca",
        "cas",
        "issuing",
        "issuer",
        "intermediate",
        "server",
        "servers",
        "sub",
        "subca",
        "subordinate",
        "policy",
        "certificate",
        "certificates",
        "certification",
        "authority",
        "enterprise",
        "corporate",
        "internal",
        "private",
        "primary",
        "secondary",
        "trust",
        "trusted",
        "ssl",
        "tls",
        "test",
        "default",
        "local",
        "my",
        "global",
        "main",
        "master",
        "company",
        "commercial",
        "government",
        "domain",
        "web",
        "client",
        "user",
        "users",
        "signing",
        "code",
        "secure",
        "network",
        "office",
        "pki",
        "x509",
        "and",
        "of",
        "the",
        "for",
    ]
)
_GENERIC_CA_SUFFIX = re.compile(r"(?:[grv]?\d+|[ivx]{2,})")
_CA_NAME_SPLIT = re.compile(r"[\s\-_.,/&()]+")


def is_generic_ca_name(name: str) -> bool:
    """Whether a CA subject CN or O is made only of generic words (and version suffixes)."""
    words = [w for w in _CA_NAME_SPLIT.split(name.casefold()) if w]
    # At least one generic word: a bare version name such as Let's Encrypt's `R3` is specific.
    return any(w in _GENERIC_CA_WORDS for w in words) and all(
        w in _GENERIC_CA_WORDS or _GENERIC_CA_SUFFIX.fullmatch(w) for w in words
    )


class PublicCAs(BaseModel):
    """`config/noise/public_ca.yaml`, generated by `tia noise sync` from the CCADB."""

    model_config = ConfigDict(extra="forbid")

    cns: list[str] = Field(default_factory=list)
    orgs: list[str] = Field(default_factory=list)
    # Subject key ids of the CCADB CA certificates (code review F-015).
    key_ids: list[str] = Field(default_factory=list)


# Code review F-015 (analyst 2026-11-22, option A): a cert_cn / cert_org named after a public CA
# is `public_ca` (hidden, its pivots blocked) unless a certificate of the case that it issued
# carries an authority key id the CCADB does not know: then it is `spoofed_public_ca`, visible,
# never blocked, and the digest recommends it. Without any key fact (a source that does not give
# the authority key id) the name alone still decides, as before: a residual risk, written down.
CA_CATEGORIES = frozenset({"public_ca", "spoofed_public_ca"})
ISSUER_KEY_IDS = "issuer_key_ids"
MAX_ISSUER_KEY_IDS = 16
_HEX_KEY_ID = re.compile(r"^[0-9a-f]{8,128}$")
_ISSUER_EDGES = frozenset(
    {
        RelationshipType.SHARES_CERT_CN.value,
        RelationshipType.SHARES_CERT_ORG.value,
    }
)


def issuer_key_ids(attrs: Mapping[str, Any]) -> list[str]:
    raw = attrs.get(ISSUER_KEY_IDS)
    if not isinstance(raw, list):
        return []
    return [k for k in raw if isinstance(k, str) and _HEX_KEY_ID.match(k)][:MAX_ISSUER_KEY_IDS]


@dataclass(frozen=True)
class NoiseTag:
    category: str
    provider: str
    reason: str

    def as_dict(self) -> dict[str, str]:
        return {"category": self.category, "provider": self.provider, "reason": self.reason}


class RangeIndex:
    """Exact CIDR membership: one hash lookup per prefix length present (nesting-safe)."""

    def __init__(self) -> None:
        # (version, prefixlen) -> network int -> [(category, provider)]
        self._by_len: dict[tuple[int, int], dict[int, list[tuple[str, str]]]] = {}
        self._count = 0

    def add(self, network: Network, category: str, provider: str) -> None:
        bucket = self._by_len.setdefault((network.version, network.prefixlen), {})
        hits = bucket.setdefault(int(network.network_address), [])
        if (category, provider) not in hits:
            hits.append((category, provider))
            self._count += 1

    def lookup(self, value: str) -> list[tuple[str, str]]:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return []
        bits = ip.max_prefixlen
        number = int(ip)
        found: list[tuple[str, str]] = []
        for (version, length), bucket in self._by_len.items():
            if version != ip.version:
                continue
            masked = number >> (bits - length) << (bits - length) if length else 0
            for hit in bucket.get(masked, []):
                if hit not in found:
                    found.append(hit)
        return found

    def __len__(self) -> int:
        return self._count


def _suffix_match(name: str, suffixes: set[str]) -> str | None:
    labels = name.lower().rstrip(".").split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in suffixes:
            return candidate
    return None


@dataclass
class NoiseFilter:
    policy: NoisePolicy
    indicators: NoiseIndicators
    ranges: RangeIndex = field(default_factory=RangeIndex)
    public_cas: PublicCAs = field(default_factory=PublicCAs)
    warninglists: WarningListSource = field(default_factory=WarningLists)

    def __post_init__(self) -> None:
        ind = self.indicators
        self._parking = {s.lower() for s in ind.parking_nameservers}
        self._sinkhole_ns = {s.lower() for s in ind.sinkhole_nameservers}
        self._shared = {s.lower() for s in ind.shared_parent_domains}
        self._sandbox = {s.lower().rstrip(".") for s in ind.sandbox_telemetry_domains}
        self._cert_cns = {s.strip().lower() for s in ind.default_cert_cns}
        self._favicons = {str(v) for v in ind.default_favicon_mmh3}
        self._bodies = {str(v) for v in ind.default_http_body_hash}
        self._sinkhole_nets = [ipaddress.ip_network(v, strict=False) for v in ind.sinkhole_ips]
        # Generic names are dropped here too, for a file generated before T1.31.e.
        self._ca_cns = {s.casefold() for s in self.public_cas.cns if not is_generic_ca_name(s)}
        self._ca_orgs = {s.casefold() for s in self.public_cas.orgs if not is_generic_ca_name(s)}
        self._ca_key_ids = {k.lower() for k in self.public_cas.key_ids}
        self._hidden = {n for n, c in self.policy.categories.items() if c.hidden}
        self._prevalent_above = self.policy.prevalence.count_above
        unknown = {
            "cdn",
            "cloud",
            "parking",
            "sinkhole",
            "default_cert",
            "default_content",
            "shared_parent",
            "public_ca",
            "spoofed_public_ca",
            "shared_hostname",
            WARNINGLIST_CATEGORY,
        } - set(self.policy.categories)
        if unknown:
            raise ValueError(f"noise policy misses categories: {sorted(unknown)}")

    # -- 1. classify -----------------------------------------------------------------------

    def classify(self, entity: dict[str, Any]) -> list[NoiseTag]:
        etype, value = entity.get("type"), str(entity.get("value", ""))
        attrs = entity.get("attributes") or {}
        tags: list[NoiseTag] = []
        if etype in (EntityType.IPV4.value, EntityType.IPV6.value):
            for category, provider in self.ranges.lookup(value):
                tags.append(NoiseTag(category, provider, f"{value} is in a {provider} range"))
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return tags
            if any(ip.version == net.version and ip in net for net in self._sinkhole_nets):
                tags.append(NoiseTag("sinkhole", "indicators", f"{value} is a known sinkhole"))
        elif etype == EntityType.NAMESERVER.value:
            if hit := _suffix_match(value, self._parking):
                tags.append(NoiseTag("parking", hit, f"nameserver of parking provider {hit}"))
            if hit := _suffix_match(value, self._sinkhole_ns):
                tags.append(NoiseTag("sinkhole", hit, f"sinkhole nameserver {hit}"))
        elif etype == EntityType.DOMAIN.value:
            if hit := _suffix_match(value, self._shared):
                tags.append(NoiseTag("shared_parent", hit, f"{hit} is a shared-parent provider"))
            if hit := _suffix_match(value, self._parking):
                tags.append(NoiseTag("parking", hit, f"domain of parking provider {hit}"))
            if tag := self._sandbox_tag(value):
                tags.append(tag)
        elif etype == EntityType.URL.value:
            if tag := self._sandbox_tag(urlsplit(value).hostname or ""):
                tags.append(tag)
        elif etype == EntityType.X509_CERTIFICATE.value:
            raw = attrs.get("untrusted")
            untrusted: dict[str, Any] = raw if isinstance(raw, dict) else {}
            cn = str(untrusted.get("subject_cn") or untrusted.get("common_name") or "")
            if cn.strip().lower() in self._cert_cns:
                tags.append(NoiseTag("default_cert", "indicators", "default certificate CN"))
        elif etype == EntityType.CERT_CN.value and value.casefold() in self._ca_cns:
            tags.append(self._ca_tag(attrs, "name of a public certificate authority"))
        elif etype == EntityType.CERT_ORG.value and value.casefold() in self._ca_orgs:
            tags.append(self._ca_tag(attrs, "organisation of a public certificate authority"))
        elif etype == EntityType.FAVICON_MMH3.value and value in self._favicons:
            tags.append(NoiseTag("default_content", "indicators", "stock favicon"))
        elif etype == EntityType.HTTP_BODY_HASH.value and value in self._bodies:
            tags.append(NoiseTag("default_content", "indicators", "stock page"))
        for warning in self.warnings(entity):
            if warning.effect == "block":
                tags.append(
                    NoiseTag(
                        WARNINGLIST_CATEGORY, warning.list, f"{warning.name} (MISP warning list)"
                    )
                )
        return tags

    def _sandbox_tag(self, host: str) -> NoiseTag | None:
        hit = _suffix_match(host, self._sandbox) if host else None
        if hit is None:
            return None
        reason = f"{hit}: contacted by analysis sandboxes whatever the sample (TIA list)"
        return NoiseTag(WARNINGLIST_CATEGORY, SANDBOX_TELEMETRY_LIST, reason)

    def warnings(self, entity: Mapping[str, Any]) -> list[WarningHit]:
        """Every selected MISP warning list the entity is on, `block` and `warn` (T1.46).

        Two guards turn a block into a warning (llm-council arbitration 2026-11-28): an IP in a
        CDN or cloud range (an upstream snapshot of a shared, reassignable address: `crl-ip`
        holds 183 CloudFront/Cloudflare/Fastly/AWS addresses), and a name under a shared-parent
        zone (a DDNS or PaaS provider: the actor registers under it). TIA's own `cdn`, `cloud`
        and `shared_parent` categories already scope those correctly."""
        if not self.warninglists:
            return []
        etype, value = str(entity.get("type", "")), str(entity.get("value", ""))
        hits = self.warninglists.match(etype, value)
        if not any(h.effect == "block" for h in hits):
            return hits
        note = self._shared_infrastructure(etype, value)
        if not note:
            return hits
        return [
            replace(h, effect="warn", note=note) if h.effect == "block" and not h.pinned else h
            for h in hits
        ]

    def _shared_infrastructure(self, etype: str, value: str) -> str:
        if etype in (EntityType.IPV4.value, EntityType.IPV6.value):
            shared = [p for c, p in self.ranges.lookup(value) if c in ("cdn", "cloud")]
            return f"not blocked: {shared[0]} address (shared, reassignable)" if shared else ""
        host = value
        if etype == EntityType.URL.value:
            try:
                host = urlsplit(value).hostname or ""
            except ValueError:
                return ""
        elif etype not in (EntityType.DOMAIN.value, EntityType.NAMESERVER.value):
            return ""
        zone = _suffix_match(host, self._shared) if host else None
        return f"not blocked: under the shared zone {zone}" if zone else ""

    def _ca_tag(self, attrs: Mapping[str, Any], reason: str) -> NoiseTag:
        """`public_ca`, or `spoofed_public_ca` when a certificate it issued carries a key id
        the CCADB does not list (F-015)."""
        keys = issuer_key_ids(attrs)
        if keys and self._ca_key_ids and any(k not in self._ca_key_ids for k in keys):
            return NoiseTag(
                "spoofed_public_ca",
                "ccadb",
                f"{reason}, but a certificate it issued has a key the CCADB does not list",
            )
        return NoiseTag("public_ca", "ccadb", reason)

    def issuer_kind(self, issuer_cn: str, authority_key_id: str | None) -> str:
        """A certificate's issuer: `public_ca` (CCADB name, and its key when known),
        `spoofed_public_ca` (CCADB name, unknown key) or `private`."""
        attrs = {ISSUER_KEY_IDS: [authority_key_id]} if authority_key_id else {}
        tags = self.classify(
            {"type": EntityType.CERT_CN.value, "value": issuer_cn, "attributes": attrs}
        )
        for tag in tags:
            if tag.category in CA_CATEGORIES:
                return tag.category
        return "private"

    def certificate_issuer(self, attrs: Mapping[str, Any]) -> str | None:
        """A certificate entity's issuer as a fact: `self_signed`, `public_ca`,
        `spoofed_public_ca` or `private`; None when the source gave no issuer name.

        A self-signed certificate names itself as its issuer: it says nothing about a CA, and a
        Windows RDP certificate (`DESKTOP-…`, `WIN-…`) is generated by the system, so the same
        one on several hosts can come from one cloned image (analyst 2026-11-28, HR-17 review).
        Self-signed when the source says so (Modat `self_signed`) or when the subject and issuer
        names are the same."""
        untrusted = attrs.get("untrusted")
        names = untrusted if isinstance(untrusted, Mapping) else {}
        issuer = names.get("issuer_cn")
        if not isinstance(issuer, str) or not issuer.strip():
            return None
        subject = names.get("subject_cn")
        if attrs.get("self_signed") is True or (
            isinstance(subject, str) and subject.strip().casefold() == issuer.strip().casefold()
        ):
            return "self_signed"
        aki = attrs.get("authority_key_id")
        return self.issuer_kind(issuer, aki if isinstance(aki, str) and aki else None)

    def categories(self, entity: dict[str, Any]) -> set[str]:
        """The entity's noise categories. Stored tags count, except the CA ones, which are
        computed from the stored attributes: a later observation without a key fact must not
        bring back `public_ca` once a spoofed key was seen (F-015)."""
        stored = (entity.get("attributes") or {}).get("noise") or []
        categories = {
            str(t.get("category")) for t in stored if isinstance(t, dict) and t.get("category")
        }
        # A warning-list block is computed from today's lists and settings too (T1.46): a list
        # moved from `block` to `warn` must unblock the entities tagged before.
        categories -= CA_CATEGORIES | {WARNINGLIST_CATEGORY}
        return categories | {t.category for t in self.classify(entity)}

    @staticmethod
    def attach_issuer_keys(output: TransformOutput) -> None:
        """Copy each certificate's authority key id onto the cert_cn / cert_org tokens it names
        as its issuer (`issuer_key_ids`), so `classify` can check a public CA name (F-015)."""
        akis: dict[str, str] = {}
        for entity in output.entities:
            if entity.get("type") == EntityType.X509_CERTIFICATE.value:
                aki = (entity.get("attributes") or {}).get("authority_key_id")
                if isinstance(aki, str) and _HEX_KEY_ID.match(aki):
                    akis[str(entity.get("value"))] = aki
        if not akis:
            return
        keys: dict[str, set[str]] = {}
        for rel in output.relationships:
            attrs = rel.get("attributes") or {}
            if rel.get("type") not in _ISSUER_EDGES:
                continue
            if attrs.get("role") != "issuer" and not attrs.get("self_issued"):
                continue
            aki = akis.get(str(rel.get("src")))
            if aki:
                keys.setdefault(str(rel.get("dst")), set()).add(aki)
        for entity in output.entities:
            if entity.get("type") not in (EntityType.CERT_CN.value, EntityType.CERT_ORG.value):
                continue
            found = keys.get(str(entity.get("value")))
            if found:
                attrs = entity.setdefault("attributes", {})
                merged = set(issuer_key_ids(attrs)) | found
                attrs[ISSUER_KEY_IDS] = sorted(merged)[:MAX_ISSUER_KEY_IDS]

    def annotate(self, output: TransformOutput) -> TransformOutput:
        """Add `attributes.noise` to every entity that matches a list."""
        strip_override(output.entities)
        self.attach_issuer_keys(output)
        for entity in output.entities:
            tags = self.classify(entity)
            if tags:
                entity.setdefault("attributes", {})["noise"] = [t.as_dict() for t in tags]
            # T1.46: warning-list hits on a discovered entity too (shown in the inspector).
            hits = self.warnings(entity)
            if hits:
                entity.setdefault("attributes", {})[SEED_HITS_KEY] = [h.as_dict() for h in hits]
        return output

    def apply_prevalence(
        self, output: TransformOutput, *, input_entity: dict[str, Any]
    ) -> TransformOutput:
        """T2.18.d: tag a pivot token `noise:prevalent` when the free count of its pivot exceeded
        the configured threshold (the count is citable source data, stored in `pivot_stats.total`
        by the Shodan search transforms). Deterministic: same count, same tag."""
        if input_entity.get("type") not in TOKEN_PIVOT_TYPES:
            return output
        total: Any = None
        for e in output.entities:
            if e["type"] == input_entity["type"] and e["value"] == input_entity["value"]:
                stats = (e.get("attributes") or {}).get("pivot_stats")
                if isinstance(stats, dict):
                    total = stats.get("total")
                break
        if not isinstance(total, int) or isinstance(total, bool) or total <= self._prevalent_above:
            return output
        for e in output.entities:
            if e["type"] == input_entity["type"] and e["value"] == input_entity["value"]:
                attrs = e.setdefault("attributes", {})
                noise = [t for t in (attrs.get("noise") or []) if isinstance(t, dict)]
                if not any(t.get("category") == "prevalent" for t in noise):
                    noise.append(
                        NoiseTag(
                            "prevalent",
                            "shodan-count",
                            f"free Shodan count {total} > {self._prevalent_above}",
                        ).as_dict()
                    )
                attrs["noise"] = noise
                break
        return output

    def apply_shared_hostnames(self, output: TransformOutput) -> TransformOutput:
        """HR-17 feedback 2026-11-11: tag a domain `noise:shared_hostname` when Shodan's free
        count of the hosts carrying it as a hostname (`shodan_hostname_hosts`, set by the Shodan
        client) exceeds the prevalence threshold: a hoster's reverse DNS names its customers,
        not one operator. Citable source data, deterministic: same count, same tag."""
        for e in output.entities:
            if e.get("type") != EntityType.DOMAIN.value:
                continue
            attrs = e.get("attributes") or {}
            total = attrs.get("shodan_hostname_hosts")
            if not isinstance(total, int) or isinstance(total, bool):
                continue
            if total <= self._prevalent_above:
                continue
            noise = [t for t in (attrs.get("noise") or []) if isinstance(t, dict)]
            if not any(t.get("category") == "shared_hostname" for t in noise):
                noise.append(
                    NoiseTag(
                        "shared_hostname",
                        "shodan-count",
                        f"hostname of {total} hosts on Shodan > {self._prevalent_above}",
                    ).as_dict()
                )
            e.setdefault("attributes", {})["noise"] = noise
        return output

    def hidden(self, entity: dict[str, Any]) -> bool:
        """Whether a tag of the entity (stored or computed now) is in a `hidden` category."""
        return bool(self.categories(entity) & self._hidden)

    def domain_has_parked_ns(self, nameservers: list[str]) -> str | None:
        for ns in nameservers:
            if hit := _suffix_match(ns, self._parking):
                return hit
        return None

    # -- 2. block --------------------------------------------------------------------------

    def blocked(self, transform_id: str, entity: dict[str, Any]) -> str | None:
        """Reason the transform must not run from this entity, or None. A `warninglist` block
        the analyst lifted on this entity (ADR-0014) does not count; every other one does."""
        lift = lifted(entity.get("attributes") or {})
        for category in sorted(self.categories(entity)):
            if lift and category == WARNINGLIST_CATEGORY:
                continue
            rule = self.policy.categories.get(category)
            if rule and any(fnmatch.fnmatchcase(transform_id, p) for p in rule.block):
                return f"noise ({category}): {rule.description}"
        return None

    # -- 3. aggregate ----------------------------------------------------------------------

    def aggregate(
        self,
        output: TransformOutput,
        *,
        input_entity: dict[str, Any],
        transform_id: str,
        threshold: int,
    ) -> TransformOutput:
        """Collapse each entity type whose count exceeds `threshold` into one cluster node."""
        key = (input_entity["type"], input_entity["value"])
        by_type: dict[str, list[dict[str, Any]]] = {}
        for entity in output.entities:
            if (entity["type"], entity["value"]) != key:
                by_type.setdefault(entity["type"], []).append(entity)
        collapsed = {t for t, members in by_type.items() if len(members) > threshold}
        if not collapsed:
            return output

        dropped: set[str] = set()
        entities = [
            e
            for e in output.entities
            if e["type"] not in collapsed or (e["type"], e["value"]) == key
        ]
        relationships = []
        for etype in sorted(collapsed):
            members = by_type[etype]
            dropped |= {m["value"] for m in members}
            digest = hashlib.sha256(f"{transform_id}|{key}|{etype}".encode()).hexdigest()[:16]
            cluster_value = f"cluster:{digest}"
            entities.append(
                {
                    "type": EntityType.CLUSTER.value,
                    "value": cluster_value,
                    "attributes": {
                        "kind": "fanout",
                        "member_type": etype,
                        "count": len(members),
                        "sample": sorted(m["value"] for m in members)[:CLUSTER_SAMPLE],
                        "transform_id": transform_id,
                        "threshold": threshold,
                        "expanded": False,
                    },
                }
            )
            relationships.append(
                {
                    "type": RelationshipType.MEMBER_OF_CLUSTER.value,
                    "src": input_entity["value"],
                    "dst": cluster_value,
                    "attributes": {"aggregated": True, "member_type": etype, "count": len(members)},
                }
            )
        relationships += [
            r for r in output.relationships if r["src"] not in dropped and r["dst"] not in dropped
        ]
        return TransformOutput(entities=entities, relationships=relationships)


def load_noise_filter(
    config_dir: Path, warninglists: WarningListSource | None = None
) -> NoiseFilter:
    """config/noise/{policy,indicators}.yaml + ranges/*.txt and public_ca.yaml (from `tia noise
    sync`). The MISP warning lists are read live (`repo_warninglist_feed`), so they are passed in:
    none by default (tests, the eval and offline tools stay deterministic and never call GitHub)."""
    try:
        policy = NoisePolicy.model_validate(
            yaml.safe_load((config_dir / "policy.yaml").read_text(encoding="utf-8"))
        )
        indicators = NoiseIndicators.model_validate(
            yaml.safe_load((config_dir / "indicators.yaml").read_text(encoding="utf-8")) or {}
        )
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ValueError(f"invalid noise configuration in {config_dir}: {exc}") from exc
    ranges = RangeIndex()
    for path in sorted((config_dir / "ranges").glob("*.txt")):
        meta: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("#"):
                name, _, val = line[1:].partition(":")
                meta[name.strip()] = val.strip()
                continue
            if line.strip():
                ranges.add(
                    ipaddress.ip_network(line.strip(), strict=False),
                    meta.get("category", "cloud"),
                    meta.get("provider", path.stem),
                )
    public_cas = PublicCAs()
    ca_file = config_dir / "public_ca.yaml"
    if ca_file.exists():  # absent until the first `tia noise sync`: no public-CA tags then
        try:
            public_cas = PublicCAs.model_validate(
                yaml.safe_load(ca_file.read_text(encoding="utf-8")) or {}
            )
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            raise ValueError(f"invalid {ca_file.name}: {exc}") from exc
    return NoiseFilter(
        policy,
        indicators,
        ranges,
        public_cas,
        warninglists if warninglists is not None else WarningLists(),
    )


@cache
def repo_warninglist_feed() -> WarningListFeed:
    """This process's live MISP warning lists (T1.47): what the cache holds now; the API and the
    worker refresh it from GitHub in the background (`warninglists_refresh_hours`)."""
    from datetime import timedelta

    from tia.config.settings import REPO_ROOT, get_settings

    settings = get_settings()
    feed = WarningListFeed(
        config=load_config(REPO_ROOT / "config" / "noise"),
        cache_dir=Path(settings.warninglist_cache_dir),
        refresh_after=timedelta(hours=settings.warninglists_refresh_hours or 6),
    )
    feed.load_cache()
    return feed


@cache
def repo_noise_filter() -> NoiseFilter:
    """The repository's noise filter, loaded once per process, with the live warning lists."""
    from tia.config.settings import REPO_ROOT

    return load_noise_filter(REPO_ROOT / "config" / "noise", repo_warninglist_feed())
