"""Score a persisted case graph: DB rows -> typed snapshot -> `engine.score_graph`."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Entity, RelationshipRow
from tia.engine.noise.filter import repo_noise_filter
from tia.engine.noise.warninglists import WARNINGLIST_CATEGORY, lifted
from tia.engine.transforms.catalog import TransformSpec
from tia.graph.store import case_graph, edge_provenance
from tia.scoring.config import ScoringSettings
from tia.scoring.engine import ScoredGraph, ScoreEdge, ScoreNode, score_graph

# Legacy edges (before `timing` was recorded): a window ending at our own retrieval time is
# taken as undated.
_SAME_AS_RETRIEVAL_S = 5.0


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _warninglist_blocks(entity: Entity, attrs: Mapping[str, Any]) -> bool:
    as_dict = {"type": entity.type, "value": entity.value, "attributes": dict(attrs)}
    return any(t.category == WARNINGLIST_CATEGORY for t in repo_noise_filter().classify(as_dict))


def _node(entity: Entity) -> ScoreNode:
    attrs = entity.attributes or {}
    noise = tuple(
        str(t["category"])
        for t in attrs.get("noise") or []
        if isinstance(t, dict)
        and isinstance(t.get("category"), str)
        and t["category"] != WARNINGLIST_CATEGORY
    )
    # T1.46 (ADR-0014): a warning-list block follows today's lists and settings (a stored tag
    # may predate a list moved to `warn`), and weakens no link once the analyst lifted it.
    if not lifted(attrs) and _warninglist_blocks(entity, attrs):
        noise += (WARNINGLIST_CATEGORY,)
    stats = attrs.get("pivot_stats")
    total = stats.get("total") if isinstance(stats, dict) else None
    counted = attrs.get("shodan_count")
    hosts = counted.get("total") if isinstance(counted, dict) else None
    return ScoreNode(
        id=str(entity.id),
        type=entity.type,
        noise=noise,
        seed=attrs.get("seed") is True,
        pivot_transform=str(stats.get("transform_id")) if isinstance(stats, dict) else None,
        pivot_total=total if isinstance(total, int) and not isinstance(total, bool) else None,
        host_count=hosts if isinstance(hosts, int) and not isinstance(hosts, bool) else None,
    )


def _edge(rel: RelationshipRow, provenance: Mapping[str, Any]) -> ScoreEdge:
    attrs = rel.attributes or {}
    first, last = _ts(attrs.get("first_seen")), _ts(attrs.get("last_seen"))
    timing = attrs.get("timing")
    if timing is None:
        retrieved = _ts(provenance.get("last_retrieved"))
        dated = not (
            last is not None
            and retrieved is not None
            and abs((last - retrieved).total_seconds()) < _SAME_AS_RETRIEVAL_S
        )
    else:
        dated = timing == "source"
    prior = attrs.get("strength")
    return ScoreEdge(
        id=str(rel.id),
        type=rel.type,
        src=str(rel.src_entity_id),
        dst=str(rel.dst_entity_id),
        prior=prior if isinstance(prior, str) else None,
        sources=tuple(provenance.get("sources") or ()),
        transforms=tuple(provenance.get("transforms") or ()),
        first_seen=first if dated else None,
        last_seen=last if dated else None,
    )


def score_rows(
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    provenance: Mapping[uuid.UUID, Mapping[str, Any]],
    specs: Mapping[str, TransformSpec],
    settings: ScoringSettings,
    now: datetime | None = None,
) -> ScoredGraph:
    return score_graph(
        [_node(e) for e in entities],
        [_edge(r, provenance.get(r.id, {})) for r in relationships],
        settings,
        {tid: spec.fanout_threshold for tid, spec in specs.items()},
        now or datetime.now(UTC),
    )


async def score_case(
    session: AsyncSession,
    case_id: uuid.UUID,
    specs: Mapping[str, TransformSpec],
    settings: ScoringSettings,
) -> ScoredGraph:
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    return score_rows(entities, relationships, provenance, specs, settings)
