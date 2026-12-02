"""Case service: CRUD and seed import. Every write is case-scoped and audited (spec §8.1-8.2)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.iocs import ParseResult, SeedIOC, parse_seeds, url_host_seed
from tia.cases.kinds import CaseAction, CaseKind, check_kind
from tia.cases.qualify import blocking_lists, qualify
from tia.cases.schemas import CaseCreate, CaseStatus, CaseUpdate, SeedImportResult, SeedOut
from tia.db.models import (
    ApiCall,
    Assessment,
    Case,
    CaseRule,
    Cluster,
    CodeAnalysis,
    Entity,
    Feedback,
    HuntHypothesis,
    HuntQuery,
    LLMCall,
    Observation,
    RelationshipRow,
    Report,
    Run,
    RunEvent,
    RunReview,
    RunSteering,
    TrendCaseFramework,
    TrendHost,
    TrendSnapshot,
    TrendSnapshotHeuristic,
)
from tia.engine.noise.warninglists import OVERRIDE_KEY, SEED_HITS_KEY
from tia.feedback.library import forget_case_values

SEED_SOURCE = "analyst"


class CaseNotFoundError(LookupError):
    pass


class CaseBusyError(RuntimeError):
    """A run of the case is queued or running: stop it before deleting the case."""


class EntityNotFoundError(LookupError):
    pass


class NotBlockedError(ValueError):
    """The entity is on no blocking warning list (or its block is already lifted / in place)."""


# Runs in these states may still be writing to the case graph.
ACTIVE_RUN_STATUSES = ("queued", "running")


async def create_case(session: AsyncSession, data: CaseCreate) -> Case:
    case = Case(
        title=data.title,
        tlp=data.tlp.value,
        tags=data.tags,
        analyst=data.analyst,
        status=CaseStatus.OPEN.value,
        kind=data.kind.value,
    )
    session.add(case)
    await session.flush()
    await record_audit(
        session,
        category="case",
        action="create",
        payload={"tlp": case.tlp, "tags": case.tags, "kind": case.kind},
        case_id=case.id,
    )
    await session.commit()
    await session.refresh(case)
    return case


async def get_case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    case = await session.get(Case, case_id)
    if case is None:
        raise CaseNotFoundError(str(case_id))
    return case


async def list_cases(
    session: AsyncSession,
    *,
    status: CaseStatus | None,
    limit: int,
    offset: int,
    kind: CaseKind | None = None,
) -> tuple[list[Case], int]:
    query = select(Case)
    count = select(func.count()).select_from(Case)
    if status is not None:
        query = query.where(Case.status == status.value)
        count = count.where(Case.status == status.value)
    if kind is not None:
        query = query.where(Case.kind == kind.value)
        count = count.where(Case.kind == kind.value)
    rows = await session.scalars(
        query.order_by(Case.created_at.desc(), Case.id).limit(limit).offset(offset)
    )
    total = await session.scalar(count)
    return list(rows), int(total or 0)


async def update_case(session: AsyncSession, case_id: uuid.UUID, data: CaseUpdate) -> Case:
    case = await get_case(session, case_id)
    changes = data.model_dump(exclude_none=True, mode="json")
    for key, value in changes.items():
        setattr(case, key, value)
    if changes:
        await record_audit(
            session, category="case", action="update", payload=changes, case_id=case.id
        )
    await session.commit()
    await session.refresh(case)
    return case


def preview_seeds(text: str) -> ParseResult:
    return parse_seeds(text)


def seed_attributes(seed: SeedIOC) -> dict[str, object]:
    """The seed's attributes with its MISP warning-list hits (T1.46): preview and import."""
    return qualify(seed.type, seed.normalised_value, dict(seed.attributes))


async def import_seeds(session: AsyncSession, case_id: uuid.UUID, text: str) -> SeedImportResult:
    case = await get_case(session, case_id)
    check_kind(case, CaseAction.SEEDS)
    parsed = parse_seeds(text)
    existing = set(
        (t, v)
        for t, v in (
            await session.execute(
                select(Entity.type, Entity.normalised_value).where(Entity.case_id == case.id)
            )
        ).all()
    )
    now = datetime.now(UTC)
    added: list[SeedOut] = []
    already: list[SeedOut] = []
    # T2.27: a URL seed brings its host (domain or IP) as a seed of its own, so the free
    # enrichment checks the host too. A host the analyst pasted as well is imported once.
    pasted = {(s.type, s.normalised_value) for s in parsed.seeds}
    seeds: list[SeedIOC] = []
    for seed in parsed.seeds:
        seeds.append(seed)
        host = url_host_seed(seed)
        if host is not None and (host.type, host.normalised_value) not in pasted:
            pasted.add((host.type, host.normalised_value))
            seeds.append(host)
    for seed in seeds:
        attributes = seed_attributes(seed)
        out = SeedOut(type=seed.type, value=seed.normalised_value, attributes=attributes)
        if (seed.type, seed.normalised_value) in existing:
            if not seed.attributes.get("from_seed_url"):
                already.append(out)
            continue
        entity = Entity(
            case_id=case.id,
            type=seed.type,
            value=seed.normalised_value,
            normalised_value=seed.normalised_value,
            attributes={**attributes, "seed": True},
        )
        session.add(entity)
        await session.flush()
        session.add(
            Observation(
                case_id=case.id,
                entity_id=entity.id,
                source=SEED_SOURCE,
                transform_id=None,
                query=None,
                retrieved_at=now,
                first_seen=now,
                last_seen=now,
            )
        )
        added.append(out)
    await record_audit(
        session,
        category="case",
        action="seeds_import",
        payload={
            "added": len(added),
            "already_in_case": len(already),
            "rejected": len(parsed.rejected),
            "types": sorted({s.type for s in added}),
            # T1.46: counts only; the lists are named on each entity.
            "on_warning_lists": sum(1 for s in added if s.attributes.get(SEED_HITS_KEY)),
        },
        case_id=case.id,
    )
    await session.commit()
    return SeedImportResult(
        added=added,
        already_in_case=already,
        rejected=parsed.rejected,
        duplicates=parsed.duplicates,
        truncated=parsed.truncated,
    )


async def list_entities(session: AsyncSession, case_id: uuid.UUID) -> list[Entity]:
    case = await get_case(session, case_id)
    rows = await session.scalars(
        select(Entity).where(Entity.case_id == case.id).order_by(Entity.created_at, Entity.id)
    )
    return list(rows)


async def _case_entity(session: AsyncSession, case_id: uuid.UUID, entity_id: uuid.UUID) -> Entity:
    case = await get_case(session, case_id)
    entity = await session.scalar(
        select(Entity).where(Entity.id == entity_id, Entity.case_id == case.id)
    )
    if entity is None:
        raise EntityNotFoundError(str(entity_id))
    return entity


def _as_dict(entity: Entity) -> dict[str, object]:
    return {"type": entity.type, "value": entity.value, "attributes": entity.attributes or {}}


async def lift_warninglist_block(
    session: AsyncSession, case_id: uuid.UUID, entity_id: uuid.UUID, reason: str
) -> Entity:
    """The analyst's "force majeure" (T1.46, ADR-0014): pivots from this one entity run again
    despite its MISP warning lists. Only the `warninglist` block is lifted; the tag stays as a
    fact, the reason is kept on the entity and in the audit log, and it can be restored."""
    entity = await _case_entity(session, case_id, entity_id)
    attrs = dict(entity.attributes or {})
    lists = blocking_lists(_as_dict(entity))
    if not lists or attrs.get(OVERRIDE_KEY):
        raise NotBlockedError("this entity has no warning-list block to lift")
    attrs[OVERRIDE_KEY] = {
        "reason": reason,
        "lists": lists,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    entity.attributes = attrs
    await record_audit(
        session,
        category="case",
        action="warninglist_block_lifted",
        payload={
            "entity_id": str(entity.id),
            "entity_type": entity.type,
            "lists": lists,
            "reason": reason,
        },
        case_id=entity.case_id,
    )
    await session.commit()
    await session.refresh(entity)
    return entity


async def restore_warninglist_block(
    session: AsyncSession, case_id: uuid.UUID, entity_id: uuid.UUID
) -> Entity:
    entity = await _case_entity(session, case_id, entity_id)
    attrs = dict(entity.attributes or {})
    if OVERRIDE_KEY not in attrs:
        raise NotBlockedError("this entity has no lifted warning-list block")
    attrs.pop(OVERRIDE_KEY)
    entity.attributes = attrs
    await record_audit(
        session,
        category="case",
        action="warninglist_block_restored",
        payload={"entity_id": str(entity.id), "entity_type": entity.type},
        case_id=entity.case_id,
    )
    await session.commit()
    await session.refresh(entity)
    return entity


async def delete_case(session: AsyncSession, case_id: uuid.UUID) -> dict[str, int]:
    """Delete a case and everything it owns, in one transaction.

    Accounting and audit rows are kept, detached from the case: the audit trail stays
    append-only, LLM spend stays measurable, and API quota counters (e.g. VirusTotal's daily
    cap) keep counting calls made for a case that no longer exists.
    """
    case = await get_case(session, case_id)
    active = await session.scalar(
        select(func.count())
        .select_from(Run)
        .where(Run.case_id == case.id, Run.status.in_(ACTIVE_RUN_STATUSES))
    )
    if active:
        raise CaseBusyError(f"{active} run(s) still active: stop them first")
    snapshot_ids = select(TrendSnapshot.id).where(TrendSnapshot.case_id == case.id)
    busy = await session.scalar(
        select(func.count())
        .select_from(TrendSnapshot)
        .where(TrendSnapshot.case_id == case.id, TrendSnapshot.status.in_(("queued", "running")))
    )
    if busy:
        raise CaseBusyError("a trend snapshot is still running: wait for it to finish")
    counts = {
        "entities": int(
            await session.scalar(
                select(func.count()).select_from(Entity).where(Entity.case_id == case.id)
            )
            or 0
        ),
        "runs": int(
            await session.scalar(
                select(func.count()).select_from(Run).where(Run.case_id == case.id)
            )
            or 0
        ),
    }
    run_ids = select(Run.id).where(Run.case_id == case.id).scalar_subquery()
    # Library entries outlive the case, without its values (T1.35, ADR-0010).
    await forget_case_values(session, case.id)
    for stmt in (
        update(LLMCall).where(LLMCall.run_id.in_(run_ids)).values(run_id=None),
        update(LLMCall).where(LLMCall.case_id == case.id).values(case_id=None),
        update(ApiCall).where(ApiCall.case_id == case.id).values(case_id=None),
        # Children before parents: the foreign keys have no ON DELETE CASCADE.
        delete(HuntQuery).where(HuntQuery.case_id == case.id),
        delete(HuntHypothesis).where(HuntHypothesis.case_id == case.id),
        delete(Report).where(Report.case_id == case.id),
        delete(CaseRule).where(CaseRule.case_id == case.id),
        delete(Assessment).where(Assessment.case_id == case.id),
        delete(Observation).where(Observation.case_id == case.id),
        delete(RelationshipRow).where(RelationshipRow.case_id == case.id),
        delete(Cluster).where(Cluster.case_id == case.id),
        delete(Entity).where(Entity.case_id == case.id),
        delete(CodeAnalysis).where(CodeAnalysis.case_id == case.id),
        delete(RunEvent).where(RunEvent.run_id.in_(run_ids)),
        delete(RunSteering).where(RunSteering.run_id.in_(run_ids)),
        delete(Feedback).where(Feedback.case_id == case.id),
        delete(RunReview).where(RunReview.case_id == case.id),
        delete(Run).where(Run.case_id == case.id),
        # Trends (T1.38): a trends case's snapshots go with it; a framework case leaves the trends
        # cases that list it, and their past snapshots keep its title.
        delete(TrendHost).where(TrendHost.snapshot_id.in_(snapshot_ids.scalar_subquery())),
        delete(TrendSnapshotHeuristic).where(
            TrendSnapshotHeuristic.snapshot_id.in_(snapshot_ids.scalar_subquery())
        ),
        delete(TrendSnapshot).where(TrendSnapshot.case_id == case.id),
        delete(TrendCaseFramework).where(
            (TrendCaseFramework.case_id == case.id)
            | (TrendCaseFramework.framework_case_id == case.id)
        ),
    ):
        await session.execute(stmt)
    await session.delete(case)
    # The deletion itself is audited without a case link (the case is gone).
    await record_audit(
        session,
        category="case",
        action="delete",
        payload={"case_id": str(case_id), "tlp": case.tlp, **counts},
    )
    await session.commit()
    return counts
