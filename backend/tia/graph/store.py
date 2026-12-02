"""Case graph persistence: merge a pivot's output into a case, with provenance (spec §6.1-6.2).

- Entities are unique per (case, type, normalised value): new ones are inserted, known ones get
  their attributes merged (new keys only, plus refreshed `noise` / `pivot_stats`).
- Relationship endpoints are entity *values*: each is resolved to an entity id, first among the
  output's own entities, then among the case's entities; unresolved edges are dropped and counted.
- A domain is linked to its nearest parent domain already in the case (`subdomain_of`, ADR-0008),
  derived from the validated names with the producing pivot's provenance.
- Every entity and relationship touched gets an `Observation` (source, transform, query,
  retrieved_at, raw blob) so the UI can answer "how we got here".
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.contracts.transforms import TransformOutput
from tia.db.models import Entity, Observation, RelationshipRow
from tia.engine.noise.warninglists import OVERRIDE_KEY
from tia.graph.vocabulary import ENTITY_TYPES, RELATIONSHIP_TYPES, EntityType, RelationshipType

# Attributes a later pivot may overwrite (they describe the latest observation).
_REFRESHED = frozenset({"noise", "pivot_stats", "shodan_count", "shodan_search", "shodan"})
MAX_VALUE_LEN = 2048
# Bound on the derived parent links of one merge (a crt.sh page can list hundreds of names).
MAX_SUBDOMAIN_LINKS = 200


@dataclass(frozen=True)
class MergeResult:
    new_entity_ids: list[uuid.UUID]
    updated_entity_ids: list[uuid.UUID]
    new_relationship_ids: list[uuid.UUID]
    dropped_relationships: int

    @property
    def summary(self) -> dict[str, int]:
        return {
            "new_entities": len(self.new_entity_ids),
            "updated_entities": len(self.updated_entity_ids),
            "new_relationships": len(self.new_relationship_ids),
            "dropped_relationships": self.dropped_relationships,
        }


def _attrs(item: Mapping[str, Any]) -> dict[str, Any]:
    value = item.get("attributes")
    if not isinstance(value, dict):
        return {}
    # A source's output never carries the analyst's lift of a warning-list block (ADR-0014).
    return {k: v for k, v in value.items() if k != OVERRIDE_KEY}


STRENGTH_RANK = {"low": 1, "medium": 2, "high": 3}


def _iso(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


def _edge_timing(attrs: Mapping[str, Any], now: datetime, strength: str | None) -> dict[str, Any]:
    """Normalise when an edge was true: source dates (first/last seen, cert validity) when the
    source gives them, else the observation time. Used by the UI's time-window filter."""
    out = dict(attrs)
    first = _iso(attrs.get("first_seen")) or _iso(attrs.get("not_before"))
    last = _iso(attrs.get("last_seen")) or _iso(attrs.get("not_after"))
    out["first_seen"] = first or last or now.isoformat()
    out["last_seen"] = last or first or now.isoformat()
    # `source`: the window comes from the source; `observed`: only our retrieval time, which the
    # scoring engine must not compare with real first/last-seen dates.
    out["timing"] = "source" if first or last else "observed"
    if strength in STRENGTH_RANK:
        out["strength"] = strength
    return out


def _merge_edge(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    merged = _merge_attributes(old, new)
    # A source-dated window is never widened by a mere retrieval time.
    old_dated, new_dated = old.get("timing") == "source", new.get("timing") == "source"
    sides = [old, new] if old_dated == new_dated else [old if old_dated else new]
    for key, pick in (("first_seen", min), ("last_seen", max)):
        values = [v for v in (side.get(key) for side in sides) if isinstance(v, str)]
        if values:
            merged[key] = pick(values)
    if "timing" in old or "timing" in new:
        merged["timing"] = "source" if old_dated or new_dated else "observed"
    ranks = [s for s in (old.get("strength"), new.get("strength")) if s in STRENGTH_RANK]
    if ranks:
        merged["strength"] = max(ranks, key=lambda s: STRENGTH_RANK[str(s)])
    return merged


def _merge_attributes(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(old)
    for key, value in new.items():
        if key == OVERRIDE_KEY:
            # The analyst's lift of a warning-list block is written by the case service only;
            # a source's output can neither set nor clear it (ADR-0014).
            continue
        if key == "issuer_key_ids" and isinstance(value, list):
            # F-015: every authority key id seen for an issuer name counts (union, capped).
            old_value = merged.get(key)
            before: list[Any] = old_value if isinstance(old_value, list) else []
            union = {v for v in [*before, *value] if isinstance(v, str)}
            merged[key] = sorted(union)[:16]
        elif key not in merged or key in _REFRESHED:
            merged[key] = value
    return merged


async def merge_output(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    output: TransformOutput,
    source: str,
    transform_id: str,
    query: str,
    raw_blob_ref: str | None = None,
    strength: str | None = None,
) -> MergeResult:
    """`strength`: the producing transform's pivot_strength_prior, kept on each edge (max wins)."""
    now = datetime.now(UTC)
    by_key: dict[tuple[str, str], Entity] = {}
    new_ids: list[uuid.UUID] = []
    updated_ids: list[uuid.UUID] = []

    for item in output.entities:
        etype, value = str(item.get("type")), str(item.get("value", ""))
        if etype not in ENTITY_TYPES or not value or len(value) > MAX_VALUE_LEN:
            continue
        attrs = _attrs(item)
        existing = await session.scalar(
            select(Entity).where(
                Entity.case_id == case_id, Entity.type == etype, Entity.normalised_value == value
            )
        )
        if existing is None:
            existing = Entity(
                case_id=case_id,
                type=etype,
                value=value,
                normalised_value=value,
                attributes=dict(attrs),
            )
            session.add(existing)
            await session.flush()
            new_ids.append(existing.id)
        else:
            merged = _merge_attributes(existing.attributes or {}, attrs)
            if merged != existing.attributes:
                existing.attributes = merged
                updated_ids.append(existing.id)
        by_key[(etype, value)] = existing
        session.add(
            _observation(
                case_id, source, transform_id, query, raw_blob_ref, now, entity_id=existing.id
            )
        )

    by_value: dict[str, list[Entity]] = {}
    for (_, value), entity in by_key.items():
        by_value.setdefault(value, []).append(entity)

    async def resolve(value: str) -> Entity | None:
        local = by_value.get(value)
        if local and len(local) == 1:
            return local[0]
        found = list(
            await session.scalars(
                select(Entity).where(Entity.case_id == case_id, Entity.normalised_value == value)
            )
        )
        return found[0] if len(found) == 1 else None  # ambiguous across types: drop

    derived = await _subdomain_links(session, case_id, list(by_key.values()))
    new_rel_ids: list[uuid.UUID] = []
    dropped = 0
    for rel in [*output.relationships, *derived]:
        rtype = str(rel.get("type"))
        src = await resolve(str(rel.get("src", "")))
        dst = await resolve(str(rel.get("dst", "")))
        if rtype not in RELATIONSHIP_TYPES or src is None or dst is None:
            dropped += 1
            continue
        attrs = _attrs(rel)
        row = await session.scalar(
            select(RelationshipRow).where(
                RelationshipRow.case_id == case_id,
                RelationshipRow.type == rtype,
                RelationshipRow.src_entity_id == src.id,
                RelationshipRow.dst_entity_id == dst.id,
            )
        )
        edge_attrs = _edge_timing(attrs, now, strength)
        if row is None:
            row = RelationshipRow(
                case_id=case_id,
                type=rtype,
                src_entity_id=src.id,
                dst_entity_id=dst.id,
                attributes=edge_attrs,
            )
            session.add(row)
            await session.flush()
            new_rel_ids.append(row.id)
        else:
            row.attributes = _merge_edge(row.attributes or {}, edge_attrs)
        session.add(
            _observation(
                case_id, source, transform_id, query, raw_blob_ref, now, relationship_id=row.id
            )
        )
    await session.flush()
    return MergeResult(new_ids, updated_ids, new_rel_ids, dropped)


def _ancestors(name: str) -> list[str]:
    """`a.b.example.com` -> [`b.example.com`, `example.com`]: nearest first, never a TLD."""
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def _like_suffix(name: str) -> str:
    escaped = name.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
    return "%." + escaped


def _unlinkable(entity: Entity, *, as_parent: bool) -> bool:
    """A hoster's reverse DNS name (`noise:shared_hostname`) names the hoster's customers, and a
    provider's own zone (`noise:shared_parent` naming the domain itself: a dynamic DNS or PaaS
    parent) names unrelated users: neither ties a subdomain to an operator."""
    for tag in (entity.attributes or {}).get("noise") or []:
        if not isinstance(tag, Mapping):
            continue
        if tag.get("category") == "shared_hostname":
            return True
        if (
            as_parent
            and tag.get("category") == "shared_parent"
            and tag.get("provider") == (entity.normalised_value)
        ):
            return True
    return False


async def _subdomain_links(
    session: AsyncSession, case_id: uuid.UUID, touched: list[Entity]
) -> list[dict[str, Any]]:
    """ADR-0008: each domain of this merge -> its nearest parent domain in the case, and the
    case's subdomains of it -> it. Derived from validated names only (the values passed
    `validate_domain` in the normalisers); the edges carry the producing pivot's provenance, so
    a name found by an unclustered transform (crt.sh) stays unclustered."""
    domain = EntityType.DOMAIN.value
    merged = {e.normalised_value: e for e in touched if e.type == domain}
    if not merged:
        return []
    known: dict[str, Entity] = dict(merged)
    names = sorted(merged)[:MAX_SUBDOMAIN_LINKS]
    for entity in await session.scalars(
        select(Entity).where(
            Entity.case_id == case_id,
            Entity.type == domain,
            or_(*(Entity.normalised_value.like(_like_suffix(n), escape="\\") for n in names)),
        )
    ):
        known.setdefault(entity.normalised_value, entity)
    wanted = {a for name in known for a in _ancestors(name)} - known.keys()
    if wanted:
        for entity in await session.scalars(
            select(Entity).where(
                Entity.case_id == case_id,
                Entity.type == domain,
                Entity.normalised_value.in_(sorted(wanted)),
            )
        ):
            known.setdefault(entity.normalised_value, entity)
    links: list[dict[str, Any]] = []
    for name in sorted(known):
        child = known[name]
        parent = next((known[a] for a in _ancestors(name) if a in known), None)
        if parent is None or (name not in merged and parent.normalised_value not in merged):
            continue
        if _unlinkable(child, as_parent=False) or _unlinkable(parent, as_parent=True):
            continue
        links.append(
            {
                "type": RelationshipType.SUBDOMAIN_OF.value,
                "src": name,
                "dst": parent.normalised_value,
            }
        )
        if len(links) >= MAX_SUBDOMAIN_LINKS:
            break
    return links


def _observation(
    case_id: uuid.UUID,
    source: str,
    transform_id: str,
    query: str,
    raw_blob_ref: str | None,
    now: datetime,
    *,
    entity_id: uuid.UUID | None = None,
    relationship_id: uuid.UUID | None = None,
) -> Observation:
    return Observation(
        case_id=case_id,
        entity_id=entity_id,
        relationship_id=relationship_id,
        source=source,
        transform_id=transform_id,
        query=query[:1000],
        retrieved_at=now,
        first_seen=now,
        last_seen=now,
        raw_blob_ref=raw_blob_ref,
    )


async def entity_attributes(
    session: AsyncSession, case_id: uuid.UUID, entity_id: str
) -> dict[str, Any] | None:
    try:
        key = uuid.UUID(entity_id)
    except ValueError:
        return None
    entity = await session.get(Entity, key)
    if entity is None or entity.case_id != case_id:
        return None
    return dict(entity.attributes or {})


HOST_TYPES = (EntityType.IPV4.value, EntityType.IPV6.value)


async def known_hosts(session: AsyncSession, case_id: uuid.UUID, entity_id: str) -> int:
    """Hosts of the case already tied to an entity: linked to it directly (a JARM, a body
    hash, a certificate), or through a certificate (an issuer CN or O names certificates, the
    hosts present them). A free count no larger than this finds nothing new (analyst
    2026-11-12: two credits were spent on certificate searches that returned the known host)."""
    try:
        key = uuid.UUID(entity_id)
    except ValueError:
        return 0
    rows = await session.execute(
        select(RelationshipRow.src_entity_id, RelationshipRow.dst_entity_id).where(
            RelationshipRow.case_id == case_id,
            or_(RelationshipRow.src_entity_id == key, RelationshipRow.dst_entity_id == key),
        )
    )
    neighbours = {a if b == key else b for a, b in rows}
    if not neighbours:
        return 0
    rows_typed = await session.execute(
        select(Entity.id, Entity.type).where(Entity.id.in_(neighbours))
    )
    typed: dict[uuid.UUID, str] = {row[0]: row[1] for row in rows_typed}
    hosts = {n for n, t in typed.items() if t in HOST_TYPES}
    certs = [n for n, t in typed.items() if t == EntityType.X509_CERTIFICATE.value]
    if certs:
        rows = await session.execute(
            select(RelationshipRow.src_entity_id, RelationshipRow.dst_entity_id).where(
                RelationshipRow.case_id == case_id,
                or_(
                    RelationshipRow.src_entity_id.in_(certs),
                    RelationshipRow.dst_entity_id.in_(certs),
                ),
            )
        )
        second = {x for pair in rows for x in pair} - set(certs) - {key}
        if second:
            hosts |= set(
                await session.scalars(
                    select(Entity.id).where(Entity.id.in_(second), Entity.type.in_(HOST_TYPES))
                )
            )
    return len(hosts)


async def case_host_counts(session: AsyncSession, case_id: uuid.UUID) -> dict[uuid.UUID, int]:
    """Every entity of the case -> the hosts of the case tied to it (same reading as
    `known_hosts`, in one pass): the facts the planner reads next to each trait (ADR-0007).

    Hosts tagged as noise (a CDN edge, a cloud range) are not counted: four Cloudflare addresses
    behind a domain are not four operator hosts (real case 2026-11-13). `known_hosts` keeps
    them, so the Shodan no-search rule stays as cautious with credits as before."""
    types: dict[uuid.UUID, str] = {}
    for entity_id, etype, attrs in await session.execute(
        select(Entity.id, Entity.type, Entity.attributes).where(Entity.case_id == case_id)
    ):
        noisy = etype in HOST_TYPES and bool((attrs or {}).get("noise"))
        types[entity_id] = "noise_host" if noisy else etype
    neighbours: dict[uuid.UUID, set[uuid.UUID]] = {}
    for src, dst in await session.execute(
        select(RelationshipRow.src_entity_id, RelationshipRow.dst_entity_id).where(
            RelationshipRow.case_id == case_id
        )
    ):
        neighbours.setdefault(src, set()).add(dst)
        neighbours.setdefault(dst, set()).add(src)
    out: dict[uuid.UUID, int] = {}
    for entity, around in neighbours.items():
        if types.get(entity) in HOST_TYPES:
            continue
        hosts = {n for n in around if types.get(n) in HOST_TYPES}
        for cert in (n for n in around if types.get(n) == EntityType.X509_CERTIFICATE.value):
            hosts |= {n for n in neighbours.get(cert, ()) if types.get(n) in HOST_TYPES}
        out[entity] = len(hosts)
    return out


async def case_graph(
    session: AsyncSession, case_id: uuid.UUID
) -> tuple[list[Entity], list[RelationshipRow]]:
    entities = list(
        await session.scalars(
            select(Entity).where(Entity.case_id == case_id).order_by(Entity.created_at, Entity.id)
        )
    )
    relationships = list(
        await session.scalars(
            select(RelationshipRow)
            .where(RelationshipRow.case_id == case_id)
            .order_by(RelationshipRow.created_at, RelationshipRow.id)
        )
    )
    return entities, relationships


async def edge_provenance(
    session: AsyncSession, case_id: uuid.UUID
) -> dict[uuid.UUID, dict[str, Any]]:
    """relationship id -> {sources, transforms, last_retrieved} from its observations."""
    rows = await session.execute(
        select(
            Observation.relationship_id,
            Observation.source,
            Observation.transform_id,
            Observation.retrieved_at,
        ).where(Observation.case_id == case_id, Observation.relationship_id.is_not(None))
    )
    out: dict[uuid.UUID, dict[str, Any]] = {}
    for rel_id, source, transform_id, retrieved_at in rows:
        if rel_id is None:
            continue
        entry = out.setdefault(rel_id, {"sources": set(), "transforms": set(), "last": None})
        entry["sources"].add(source)
        if transform_id:
            entry["transforms"].add(transform_id)
        if retrieved_at and (entry["last"] is None or retrieved_at > entry["last"]):
            entry["last"] = retrieved_at
    return {
        rel_id: {
            "sources": sorted(e["sources"]),
            "transforms": sorted(e["transforms"]),
            "last_retrieved": e["last"].isoformat() if e["last"] else None,
        }
        for rel_id, e in out.items()
    }


async def entity_observations(
    session: AsyncSession, case_id: uuid.UUID, entity_id: uuid.UUID, limit: int = 50
) -> list[Observation]:
    rows = await session.scalars(
        select(Observation)
        .where(Observation.case_id == case_id, Observation.entity_id == entity_id)
        .order_by(Observation.retrieved_at.desc().nulls_last())
        .limit(limit)
    )
    return list(rows)


def path_from_seed(
    target: uuid.UUID,
    seeds: set[uuid.UUID],
    edges: list[RelationshipRow],
    max_hops: int = 12,
) -> list[RelationshipRow] | None:
    """Shortest seed -> target chain of edges, ignoring edge direction (BFS). None if unreachable.

    The returned edges are ordered from the seed outwards.
    """
    if target in seeds:
        return []
    neighbours: dict[uuid.UUID, list[tuple[uuid.UUID, RelationshipRow]]] = {}
    for edge in edges:
        neighbours.setdefault(edge.src_entity_id, []).append((edge.dst_entity_id, edge))
        neighbours.setdefault(edge.dst_entity_id, []).append((edge.src_entity_id, edge))
    previous: dict[uuid.UUID, tuple[uuid.UUID, RelationshipRow] | None] = {target: None}
    frontier = [target]
    for _ in range(max_hops):
        nxt: list[uuid.UUID] = []
        for node in frontier:
            for other, edge in neighbours.get(node, []):
                if other in previous:
                    continue
                previous[other] = (node, edge)
                if other in seeds:
                    chain: list[RelationshipRow] = []
                    cursor: uuid.UUID = other
                    while (step := previous[cursor]) is not None:
                        cursor, via = step
                        chain.append(via)
                    return chain
                nxt.append(other)
        frontier = nxt
        if not frontier:
            break
    return None
