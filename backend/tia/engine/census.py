"""Trait census (ADR-0007, analyst 2026-11-12): free Shodan counts the LLM can reason with.

How many hosts share a trait is the fact an analyst reads first: the FastAPI 404 body hash of the
TraderTraitor case is on 306,833 hosts, its private CA's issuer CN on 2. Before each planning
wave the agent counts, for free (`host/count`, 0 credit), a few shared traits of the case that
have no count yet, and stores the total as `shodan_count` on the entity. Code only counts: what
the count means is the planner's and the assessment's call.

Only values a pivot could send anyway are counted: the catalog's Shodan search transform for
the entity type (and certificate role) renders the query, cleared tokens only, no noise.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from tia.db.models import Entity
from tia.engine.digest import token_cleared
from tia.engine.noise.filter import NoiseFilter
from tia.engine.transforms.catalog import TransformSpec

log = structlog.get_logger(__name__)

# Most telling first: an issuer CN names a CA, an OU a machine (ADR-0008), then exact content
# hashes, then generic tokens.
ORDER = (
    "cert_cn",
    "cert_ou",
    "http_body_hash",
    "http_headers_fp",
    "favicon_mmh3",
    "jarm",
    "banner_hash",
    "http_header",
    "cert_org",
)
TOKEN_TYPES = frozenset({"cert_cn", "cert_org", "cert_ou", "http_header"})


def counted(attrs: Mapping[str, Any]) -> int | None:
    """The Shodan host count already known for an entity (census or a pivot's free count)."""
    for key in ("shodan_count", "pivot_stats"):
        stats = attrs.get(key)
        if not isinstance(stats, Mapping):
            continue
        if key == "pivot_stats" and not str(stats.get("transform_id", "")).startswith("shodan."):
            continue
        total = stats.get("total")
        if isinstance(total, int) and not isinstance(total, bool):
            return total
    return None


def count_spec(
    entity: Entity, specs: Mapping[str, TransformSpec], roles: frozenset[str]
) -> TransformSpec | None:
    """The catalog's Shodan search whose free count is this entity's `shodan_count`."""
    for spec in specs.values():
        if spec.source != "shodan" or spec.input.value != entity.type:
            continue
        if spec.cost.free_probe != "count" or not spec.filter or spec.value_from != "value":
            continue
        if spec.input_role and roles and spec.input_role not in roles:
            continue
        if spec.input_role and not roles and spec.input_role != "subject":
            continue
        return spec
    return None


def candidates(
    entities: Sequence[Entity],
    specs: Mapping[str, TransformSpec],
    noise: NoiseFilter,
    roles: Mapping[uuid.UUID, frozenset[str]],
    limit: int,
) -> list[tuple[Entity, TransformSpec]]:
    out: list[tuple[Entity, TransformSpec]] = []
    for etype in ORDER:
        for entity in entities:
            if len(out) >= limit:
                return out
            attrs = entity.attributes or {}
            if entity.type != etype or counted(attrs) is not None or attrs.get("noise"):
                continue
            if etype in TOKEN_TYPES and not token_cleared(attrs):
                continue
            spec = count_spec(entity, specs, roles.get(entity.id, frozenset()))
            if spec is not None:
                out.append((entity, spec))
    return out


async def run_census(
    session_factory: Any,
    entities: Sequence[Entity],
    specs: Mapping[str, TransformSpec],
    noise: NoiseFilter,
    roles: Mapping[uuid.UUID, frozenset[str]],
    shodan: Any,
    limit: int,
) -> dict[str, int]:
    """Count up to `limit` traits; return {entity type: traits counted}. A failed count is
    skipped (the trait simply stays uncounted), never fatal to the run."""
    if limit <= 0 or shodan is None or not getattr(shodan, "enabled", False):
        return {}
    done: dict[str, int] = {}
    for entity, spec in candidates(entities, specs, noise, roles, limit):
        try:
            stats = await shodan.count_stats([[spec.filter, entity.value]])
        except Exception as exc:  # noqa: BLE001 - a source failure only leaves the trait uncounted
            log.warning("census.count_failed", type=entity.type, error=type(exc).__name__)
            continue
        total = stats.get("total") if isinstance(stats, dict) else None
        if not isinstance(total, int) or isinstance(total, bool):
            continue
        fact = {"total": total, "census": True, "filter": spec.filter}
        async with session_factory() as session:
            row = await session.scalar(select(Entity).where(Entity.id == entity.id))
            if row is None:
                continue
            row.attributes = {**(row.attributes or {}), "shodan_count": fact}
            flag_modified(row, "attributes")
            await session.commit()
        entity.attributes = {**(entity.attributes or {}), "shodan_count": fact}
        done[entity.type] = done.get(entity.type, 0) + 1
    return done
