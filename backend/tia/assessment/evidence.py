"""Evidence pack for one cluster (spec §6.5): the numbered facts an assessment may cite.

Each item is `E:<n>`, either an entity (type, validated value, tags) or a link (type, endpoints,
computed strength, credibility, source ratings, time window). The numbering is local to one
assessment and stored with it, so a citation always resolves to the entity or relationship the
LLM was shown. Values whose text is chosen by a third party (registrar names, page titles) and
pivot tokens that are not cleared are withheld, as in the planner digest (ADR-0006): the LLM can
cite them, never read them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from tia.db.models import Entity, RelationshipRow
from tia.engine.census import counted
from tia.engine.digest import (
    MAX_VALUE_CHARS,
    TEXT_VALUE_TYPES,
    TOKEN_VALUE_TYPES,
    WITHHELD,
    issuer_fact,
    public_value,
    token_cleared,
)
from tia.engine.noise.filter import NoiseFilter
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.scoring.engine import ClusterScore, LinkScore

_HOSTS = (EntityType.IPV4.value, EntityType.IPV6.value)
_CERT = EntityType.X509_CERTIFICATE.value
_ROLE_EDGES = (
    RelationshipType.SHARES_CERT_CN.value,
    RelationshipType.SHARES_CERT_ORG.value,
    RelationshipType.SHARES_CERT_OU.value,
)

MAX_ITEMS = 120
# Values shorter than this are not matched in prose ("AS1" would match too much).
MIN_MENTION_CHARS = 4


@dataclass(frozen=True)
class Evidence:
    eid: int
    kind: Literal["entity", "link"]
    ref: str  # entity or relationship id
    line: str  # what the LLM was shown
    entity_type: str = ""
    value: str = ""  # validated entity value ("" when withheld or for links)
    endpoints: tuple[int, ...] = ()  # links: the evidence ids of both entities

    @property
    def tag(self) -> str:
        return f"E:{self.eid}"

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "ref": self.ref, "type": self.entity_type, "line": self.line}


@dataclass
class EvidencePack:
    cluster: ClusterScore
    items: dict[int, Evidence] = field(default_factory=dict)
    truncated: int = 0

    @property
    def text(self) -> str:
        header = "id | kind | facts"
        lines = [header, *(e.line for e in self.items.values())]
        if self.truncated:
            lines.append(f"({self.truncated} weaker links not shown)")
        return "\n".join(lines)

    def by_ref(self) -> dict[str, int]:
        return {e.ref: e.eid for e in self.items.values()}

    def mentionable(self) -> dict[str, int]:
        """lower-cased entity value -> evidence id, for the uncited-claim check."""
        return {
            e.value.lower(): e.eid
            for e in self.items.values()
            if e.kind == "entity" and len(e.value) >= MIN_MENTION_CHARS
        }

    def as_dict(self) -> dict[str, Any]:
        return {str(eid): e.as_dict() for eid, e in self.items.items()}


def _shown_value(entity: Entity) -> str:
    if entity.type in TEXT_VALUE_TYPES:
        return ""
    if entity.type in TOKEN_VALUE_TYPES and not token_cleared(entity.attributes or {}):
        return ""
    if public_value(entity) == WITHHELD:  # no type shape (code review F-005): never "known"
        return ""
    value = entity.value
    return value if len(value) <= MAX_VALUE_CHARS else ""


def _day(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value[:10]
    if isinstance(value, datetime):
        return value.date().isoformat()
    return None


MAX_PIVOTS_RUN = 12  # transform ids listed per entity (a catalog has a dozen per type at most)


def trait_facts(
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    noise: NoiseFilter | None = None,
    done: set[tuple[str, str]] | None = None,
) -> dict[str, list[str]]:
    """ADR-0007: the facts the assessment reasons with, per entity id: how many Shodan hosts
    share the trait (free count), how many hosts of the case carry it, a certificate name's role,
    a certificate's issuer kind and CA key id, and the pivots already run from it (`done`:
    catalog transform ids, so a next step never recommends one again). Counts, roles, catalog
    ids and hex only: no verdict."""
    run_from: dict[str, list[str]] = {}
    for transform_id, entity_id in sorted(done or ()):
        run_from.setdefault(entity_id, []).append(transform_id)
    # A host tagged as noise (a CDN edge) is not an operator host: same reading as
    # `tia.graph.store.case_host_counts`, so the planner and the assessment see one number.
    types = {
        str(e.id): "noise_host"
        if e.type in _HOSTS and (e.attributes or {}).get("noise")
        else e.type
        for e in entities
    }
    around: dict[str, set[str]] = {}
    roles: dict[str, set[str]] = {}
    for rel in relationships:
        src, dst = str(rel.src_entity_id), str(rel.dst_entity_id)
        around.setdefault(src, set()).add(dst)
        around.setdefault(dst, set()).add(src)
        role = (rel.attributes or {}).get("role")
        if rel.type in _ROLE_EDGES and role in ("issuer", "subject"):
            roles.setdefault(dst, set()).add(str(role))
    out: dict[str, list[str]] = {}
    for entity in entities:
        eid, attrs, facts = str(entity.id), entity.attributes or {}, []
        total = counted(attrs)
        if total is not None:
            facts.append(f"shodan_hosts={total}")
        if entity.type not in _HOSTS and eid in around:
            hosts = {n for n in around[eid] if types.get(n) in _HOSTS}
            for cert in (n for n in around[eid] if types.get(n) == _CERT):
                hosts |= {n for n in around.get(cert, ()) if types.get(n) in _HOSTS}
            facts.append(f"case_hosts={len(hosts)}")
        if eid in roles:
            facts.append("role=" + ",".join(sorted(roles[eid])))
        if entity.type == _CERT:
            aki = attrs.get("authority_key_id")
            # F-015: the CCADB name counts only with a key the CCADB lists, when known; a
            # self-signed certificate is its own issuer, not a CA's (HR-17 review 2026-11-28).
            fact = issuer_fact(noise.certificate_issuer(attrs)) if noise is not None else None
            if fact:
                facts.append(fact)
            if isinstance(aki, str) and aki:
                facts.append(f"ca_key_id={aki[:16]}")
        if eid in run_from:
            facts.append("pivots_run=" + ",".join(run_from[eid][:MAX_PIVOTS_RUN]))
        if facts:
            out[eid] = facts
    return out


def _entity_tags(entity: Entity, cluster: ClusterScore) -> list[str]:
    attrs = entity.attributes or {}
    tags = []
    if attrs.get("seed") is True:
        tags.append("seed")
    tags.append("member" if str(entity.id) in cluster.members else "neighbour")
    for tag in attrs.get("noise") or []:
        if isinstance(tag, dict) and isinstance(tag.get("category"), str):
            tags.append(f"noise:{tag['category']}")
    if attrs.get("injection_flags"):
        tags.append("suspicious-text")
    stats = attrs.get("pivot_stats")
    if isinstance(stats, dict) and isinstance(stats.get("total"), int):
        tags.append(f"pivot-total:{stats['total']}")
    return tags


def build_pack(
    cluster: ClusterScore,
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    links: Mapping[str, LinkScore],
    facts: Mapping[str, list[str]] | None = None,
) -> EvidencePack:
    """Members first, then the links between members (strongest first), then strong or medium
    links to neighbours, then (ADR-0007) every link to a trait two members share and every link
    from a member certificate (its names, its SAN domains), whatever its computed strength: the
    LLM judges which traits tie the cluster, so it must see the weak-but-shared ones too. Capped
    at `MAX_ITEMS`. `facts`: `trait_facts`, shown next to each entity."""
    by_id = {str(e.id): e for e in entities}
    members = set(cluster.members)
    member_links: dict[str, set[str]] = {}
    for rel in relationships:
        src, dst = str(rel.src_entity_id), str(rel.dst_entity_id)
        if src in members and dst not in members:
            member_links.setdefault(dst, set()).add(src)
        elif dst in members and src not in members:
            member_links.setdefault(src, set()).add(dst)
    shared = {n for n, ms in member_links.items() if len(ms) >= 2}
    certs = {m for m in members if m in by_id and by_id[m].type == _CERT}
    internal, external, context = [], [], []
    for rel in relationships:
        rid, src, dst = str(rel.id), str(rel.src_entity_id), str(rel.dst_entity_id)
        score = links.get(rid)
        if score is None or src not in by_id or dst not in by_id:
            continue
        if src in members and dst in members:
            internal.append((rel, score))
        elif (src in members or dst in members) and score.band != "weak":
            external.append((rel, score))
        elif src in shared or dst in shared or src in certs or dst in certs:
            context.append((rel, score))
    internal.sort(key=lambda p: -p[1].strength)
    external.sort(key=lambda p: -p[1].strength)
    context.sort(key=lambda p: -p[1].strength)

    pack = EvidencePack(cluster=cluster)
    entity_eid: dict[str, int] = {}

    def add_entity(entity_id: str) -> int:
        if entity_id in entity_eid:
            return entity_eid[entity_id]
        entity = by_id[entity_id]
        eid = len(pack.items) + 1
        shown = _shown_value(entity)
        tags = ", ".join([*_entity_tags(entity, cluster), *(facts or {}).get(entity_id, [])])
        text = public_value(entity) if shown else WITHHELD
        line = f"E:{eid} | entity | {entity.type} {text} [{tags}]"
        pack.items[eid] = Evidence(eid, "entity", entity_id, line, entity.type, shown)
        entity_eid[entity_id] = eid
        return eid

    for member in cluster.members:
        if member in by_id:
            add_entity(member)
    for rel, score in [*internal, *external, *context]:
        # A link needs room for itself and a possibly new neighbour entity.
        if len(pack.items) + 2 > MAX_ITEMS:
            pack.truncated += 1
            continue
        src_eid = add_entity(str(rel.src_entity_id))
        dst_eid = add_entity(str(rel.dst_entity_id))
        attrs = rel.attributes or {}
        first, last = _day(attrs.get("first_seen")), _day(attrs.get("last_seen"))
        window = (
            f"seen {first or '?'}..{last or '?'}"
            if attrs.get("timing") != "observed" and (first or last)
            else "undated"
        )
        sources = ", ".join(score.source_groups) or "unknown"
        link_facts = [
            f"E:{src_eid} {rel.type} E:{dst_eid}",
            f"computed strength {score.band} {score.strength:.2f} (indicative)",
            f"credibility {score.credibility}",
            f"best source rating {score.reliability} ({sources})",
            window,
        ]
        if score.notes:
            link_facts.append("penalties: " + "; ".join(score.notes))
        eid = len(pack.items) + 1
        pack.items[eid] = Evidence(
            eid,
            "link",
            str(rel.id),
            f"E:{eid} | link | " + " | ".join(link_facts),
            rel.type,
            endpoints=(src_eid, dst_eid),
        )
    return pack
