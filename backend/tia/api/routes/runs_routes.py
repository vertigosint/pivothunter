"""Runs API (T1.14): manual pivots, run status, event replay and live SSE stream.

The SSE stream polls the persisted `run_events` table (one indexed query every 0.3 s), so a
stream works the same for a live run and for replaying a finished one, survives reconnects
(`Last-Event-ID` / `?after=`), and needs no broker in the API process.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.cases.kinds import CaseKindError
from tia.cases.verdict import pivot_case_verdict
from tia.contracts.events import RunEventType
from tia.db.models import Case, Entity, Run, RunEvent
from tia.db.session import get_db_session, get_session_factory
from tia.engine.digest import token_roles
from tia.engine.outcome import build_outcome, prevalence_threshold, rate_breadth
from tia.engine.runs import (
    TERMINAL,
    EngineDeps,
    RunError,
    RunStatus,
    create_manual_run,
    finish_paused_run,
    request_stop,
    steer_run,
)
from tia.engine.steering import SteeringCommand, load_steering
from tia.engine.transforms.catalog import TransformSpec
from tia.engine.transforms.runtime import ACTIVE_DISABLED
from tia.feedback.corrections import load_corrections
from tia.graph.store import (
    case_graph,
    edge_provenance,
    entity_observations,
    path_from_seed,
)
from tia.scoring.service import score_rows

router = APIRouter(prefix="/api/v1", tags=["runs"])
Session = Annotated[AsyncSession, Depends(get_db_session)]

SSE_POLL_SECONDS = 0.3
SSE_HEARTBEAT_SECONDS = 15.0
SSE_MAX_SECONDS = 3600.0
SSE_TERMINAL_GRACE_SECONDS = 5.0


def engine_deps(request: Request) -> EngineDeps:
    deps: EngineDeps = request.app.state.engine_deps()
    return deps


Deps = Annotated[EngineDeps, Depends(engine_deps)]


class TransformOut(BaseModel):
    id: str
    input: str
    output: list[str]
    source: str
    credits: int
    # Requests against the source's daily quota (VirusTotal); not paid credits.
    quota_requests: int = 0
    opsec: str = "passive"
    pivot_strength_prior: str
    description: str
    available: bool
    # Why `available` is false: missing key, or an active transform in passive mode.
    unavailable_reason: str | None = None
    blocked_reason: str | None = None


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str = Field(default="manual", pattern="^manual$")
    entity_id: uuid.UUID
    transform_id: str = Field(pattern=r"^[a-z0-9]+\.[a-z0-9_]{2,64}$")
    max_api_credits: int = Field(default=1, ge=0, le=10)


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    case_id: uuid.UUID
    mode: str
    status: str
    budget: dict[str, Any]
    checkpoints: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class EventOut(BaseModel):
    seq: int
    event_type: str
    data: dict[str, Any]
    created_at: datetime


class GraphEntity(BaseModel):
    id: uuid.UUID
    type: str
    value: str
    attributes: dict[str, Any]
    # Deterministic cluster this entity belongs to (`C1`...), from the scoring rules.
    cluster: str | None = None
    # Hidden-by-default noise (public-CA names, T2.18.b): the UI shows it only on request.
    hidden: bool = False


class GraphEdge(BaseModel):
    id: uuid.UUID
    type: str
    src: uuid.UUID
    dst: uuid.UUID
    attributes: dict[str, Any]
    # Which sources / transforms observed this edge (shown on hover).
    provenance: dict[str, Any] = Field(default_factory=dict)
    # Link strength, band, factors, reliability (A-F) and credibility (1-6): `tia.scoring`.
    score: dict[str, Any] = Field(default_factory=dict)


class ObservationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source: str
    # Admiralty rating of the source (config/sources.yaml); F when the source is not rated.
    reliability: str | None = None
    transform_id: str | None
    query: str | None
    retrieved_at: datetime | None
    raw_blob_ref: str | None


class PathStep(BaseModel):
    relationship_id: uuid.UUID
    type: str
    src: uuid.UUID
    dst: uuid.UUID
    transforms: list[str]


class PivotHop(BaseModel):
    """One discovery step: `transform_id` run on `from_entity_id` produced `entity_id`."""

    entity_id: uuid.UUID
    from_entity_id: uuid.UUID
    transform_id: str
    run_id: uuid.UUID


class PivotStepOut(BaseModel):
    """One pivot of the case's run history: the indicator it started from and what it found
    (the graph's pivot markers, the run feed's input/result highlight, the inspector)."""

    run_id: uuid.UUID
    entity_id: uuid.UUID  # the pivot's input indicator
    transform_id: str
    outcome: str  # "result" | "skipped"
    wave: int | None
    step: str | None
    credits: int
    new_entity_ids: list[uuid.UUID]
    new_relationship_ids: list[uuid.UUID]
    at: datetime


class ProvenanceOut(BaseModel):
    entity: GraphEntity
    is_seed: bool
    observations: list[ObservationOut]
    # Exact discovery chain from the run history, seed first (None: not found by a pivot).
    pivot_chain: list[PivotHop] | None
    # Graph fallback: shortest edge path from a seed (None when no seed reaches it).
    path: list[PathStep] | None


class ClusterOut(BaseModel):
    """A deterministic cluster: strong, temporally coherent links (spec §6.5)."""

    id: str
    key: str
    members: list[uuid.UUID]
    seeds: list[uuid.UUID]
    links: list[uuid.UUID]
    metrics: dict[str, Any]
    confidence: str
    # Every confidence level with each rule checked: why a level was or was not reached.
    trace: list[dict[str, Any]]


class GraphOut(BaseModel):
    entities: list[GraphEntity]
    relationships: list[GraphEdge]
    clusters: list[ClusterOut] = Field(default_factory=list)
    # T2.27: the hunt outcome of a pivot case, computed by code (None for other case kinds).
    verdict: dict[str, Any] | None = None


def _source_ok(deps: EngineDeps, source: str) -> bool:
    client = deps.sources.get(source)
    return client is not None and client.enabled


def _unavailable(deps: EngineDeps, spec: TransformSpec) -> str | None:
    if spec.opsec == "active" and not deps.allow_active:
        return ACTIVE_DISABLED
    if not _source_ok(deps, spec.source):
        return f"source {spec.source} is not configured (missing API key?)"
    return None


@router.get("/transforms")
async def list_transforms(deps: Deps) -> list[TransformOut]:
    return [
        TransformOut(
            id=s.id,
            input=s.input.value,
            output=[t.value for t in s.output],
            source=s.source,
            credits=s.cost.api_credits,
            quota_requests=s.cost.quota_requests,
            opsec=s.opsec,
            pivot_strength_prior=s.pivot_strength_prior,
            description=s.description,
            available=_unavailable(deps, s) is None,
            unavailable_reason=_unavailable(deps, s),
        )
        for s in deps.specs().values()
    ]


@router.get("/cases/{case_id}/entities/{entity_id}/transforms")
async def entity_transforms(
    case_id: uuid.UUID, entity_id: uuid.UUID, session: Session, deps: Deps
) -> list[TransformOut]:
    """Context menu: transforms that accept this entity, with availability and noise blocks."""
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case_id:
        raise HTTPException(status_code=404, detail="Entity not found")
    as_dict = {"type": entity.type, "value": entity.value, "attributes": entity.attributes or {}}
    return [
        TransformOut(
            id=s.id,
            input=s.input.value,
            output=[t.value for t in s.output],
            source=s.source,
            credits=s.cost.api_credits,
            quota_requests=s.cost.quota_requests,
            opsec=s.opsec,
            pivot_strength_prior=s.pivot_strength_prior,
            description=s.description,
            available=_unavailable(deps, s) is None,
            unavailable_reason=_unavailable(deps, s),
            blocked_reason=deps.noise.blocked(s.id, as_dict),
        )
        for s in deps.specs().values()
        if s.input.value == entity.type
    ]


@router.post("/cases/{case_id}/runs", status_code=status.HTTP_202_ACCEPTED)
async def create_run(
    case_id: uuid.UUID, body: RunCreate, request: Request, session: Session, deps: Deps
) -> RunOut:
    try:
        run = await create_manual_run(
            session,
            case_id=case_id,
            entity_id=body.entity_id,
            transform_id=body.transform_id,
            specs=deps.specs(),
            available=lambda source: _source_ok(deps, source),
            allow_active=deps.allow_active,
            max_api_credits=body.max_api_credits,
        )
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except RunError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)


@router.get("/cases/{case_id}/runs")
async def list_runs(
    case_id: uuid.UUID, session: Session, limit: Annotated[int, Query(ge=1, le=200)] = 50
) -> list[RunOut]:
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    rows = await session.scalars(
        select(Run).where(Run.case_id == case_id).order_by(Run.created_at.desc()).limit(limit)
    )
    return [RunOut.model_validate(r) for r in rows]


async def _get_run(session: AsyncSession, run_id: uuid.UUID) -> Run:
    run = await session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


@router.post("/runs/{run_id}/stop", status_code=status.HTTP_202_ACCEPTED)
async def stop_run(run_id: uuid.UUID, session: Session) -> RunOut:
    try:
        run = await request_stop(session, run_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="Run not found") from None
    except RunError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    if run.status == RunStatus.PAUSED.value:  # nothing will pick it up again: close it now
        await finish_paused_run(get_session_factory(), run_id)
        await session.refresh(run)
    return RunOut.model_validate(run)


@router.post("/runs/{run_id}/steer", status_code=status.HTTP_202_ACCEPTED)
async def steer(
    run_id: uuid.UUID, body: SteeringCommand, request: Request, session: Session
) -> RunOut:
    """Analyst controls for an agent run (T1.20): pause, resume, veto/approve a planned pivot,
    pin/unpin, exclude/include an entity or value, hint, budget change."""
    try:
        run, dispatch = await steer_run(session, run_id, body)
    except LookupError:
        raise HTTPException(status_code=404, detail="Run not found") from None
    except RunError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    if dispatch:
        await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)


class SteeringOut(BaseModel):
    pinned: list[str]
    excluded_ids: list[str]
    excluded_values: list[str]
    hints: list[str]
    budget: dict[str, Any]
    pause_requested: bool
    vetoed: list[str]
    approved: list[str]


@router.get("/runs/{run_id}/steering")
async def steering_state(run_id: uuid.UUID, session: Session) -> SteeringOut:
    await _get_run(session, run_id)
    state = await load_steering(get_session_factory(), run_id)
    return SteeringOut(
        **state.summary(), vetoed=sorted(state.vetoed), approved=sorted(state.approved)
    )


@router.get("/runs/{run_id}")
async def get_run(run_id: uuid.UUID, session: Session) -> RunOut:
    return RunOut.model_validate(await _get_run(session, run_id))


async def _events_after(session: AsyncSession, run_id: uuid.UUID, after: int) -> list[RunEvent]:
    rows = await session.scalars(
        select(RunEvent)
        .where(RunEvent.run_id == run_id, RunEvent.seq > after)
        .order_by(RunEvent.seq)
        .limit(500)
    )
    return list(rows)


@router.get("/runs/{run_id}/events")
async def list_events(
    run_id: uuid.UUID, session: Session, after: Annotated[int, Query(ge=0)] = 0
) -> list[EventOut]:
    await _get_run(session, run_id)
    return [
        EventOut(seq=e.seq, event_type=e.event_type, data=e.payload, created_at=e.created_at)
        for e in await _events_after(session, run_id, after)
    ]


def _sse(event: RunEvent) -> str:
    body = json.dumps({"seq": event.seq, "data": event.payload}, separators=(",", ":"))
    # json.dumps escapes newlines, so `data:` stays one line (no SSE field injection).
    return f"id: {event.seq}\nevent: {event.event_type}\ndata: {body}\n\n"


@router.get("/runs/{run_id}/stream")
async def stream_events(
    run_id: uuid.UUID,
    request: Request,
    session: Session,
    after: Annotated[int, Query(ge=0)] = 0,
) -> StreamingResponse:
    await _get_run(session, run_id)
    last_event_id = request.headers.get("last-event-id", "")
    cursor = max(after, int(last_event_id) if last_event_id.isdigit() else 0)
    factory = get_session_factory()

    async def generate() -> AsyncIterator[str]:
        nonlocal cursor
        started = last_beat = time.monotonic()
        terminal_since: float | None = None
        yield "retry: 2000\n\n"
        while time.monotonic() - started < SSE_MAX_SECONDS:
            async with factory() as poll:
                events = await _events_after(poll, run_id, cursor)
                run = await poll.get(Run, run_id)
            for event in events:
                cursor = event.seq
                yield _sse(event)
                if event.event_type in (
                    RunEventType.RUN_COMPLETED.value,
                    RunEventType.RUN_PAUSED.value,
                ):
                    return  # the final (or pausing) event is always delivered before closing
            if run is None:
                return
            if RunStatus(run.status) in TERMINAL:
                # Status flips just before `run_completed` is written: give it a short grace.
                terminal_since = terminal_since or time.monotonic()
                if time.monotonic() - terminal_since > SSE_TERMINAL_GRACE_SECONDS:
                    return
            if await request.is_disconnected():
                return
            if time.monotonic() - last_beat > SSE_HEARTBEAT_SECONDS:
                last_beat = time.monotonic()
                yield ": keep-alive\n\n"
            await asyncio.sleep(SSE_POLL_SECONDS)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/cases/{case_id}/graph")
async def get_graph(case_id: uuid.UUID, session: Session, deps: Deps) -> GraphOut:
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    # Scores are computed on read: always consistent with the graph and the current rules.
    scored = score_rows(entities, relationships, provenance, deps.specs(), deps.scoring)
    cluster_of = scored.cluster_of()
    verdict = await pivot_case_verdict(
        session,
        case,
        entities,
        relationships,
        scored.clusters,
        settings=deps.scoring,
        noise=deps.noise,
    )
    return GraphOut(
        entities=[
            GraphEntity(
                id=e.id,
                type=e.type,
                value=e.value,
                attributes=e.attributes or {},
                cluster=cluster_of.get(str(e.id)),
                hidden=deps.noise.hidden(
                    {"type": e.type, "value": e.value, "attributes": e.attributes or {}}
                ),
            )
            for e in entities
        ],
        relationships=[
            GraphEdge(
                id=r.id,
                type=r.type,
                src=r.src_entity_id,
                dst=r.dst_entity_id,
                attributes=r.attributes or {},
                provenance=provenance.get(r.id, {}),
                score=scored.links[str(r.id)].as_dict() if str(r.id) in scored.links else {},
            )
            for r in relationships
        ],
        clusters=[ClusterOut.model_validate(c.as_dict()) for c in scored.clusters],
        verdict=verdict,
    )


@router.get("/cases/{case_id}/outcome")
async def get_outcome(
    case_id: uuid.UUID,
    session: Session,
    deps: Deps,
    run_id: uuid.UUID | None = Query(default=None),
) -> dict[str, Any]:
    """What a run concluded (T1.30): the scored clusters and a candidate hunting rule per tool.
    Computed on read from the graph, like the scores; `run_id` only counts what that run added."""
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    since = None
    if run_id is not None:
        run = await session.get(Run, run_id)
        if run is None or run.case_id != case_id:
            raise HTTPException(status_code=404, detail="Run not found")
        since = run.created_at
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    scored = score_rows(entities, relationships, provenance, deps.specs(), deps.scoring)
    roles = await token_roles(session, case_id)
    corrections = await load_corrections(session, case_id)  # T1.35: generic traits, wrong fields
    above = prevalence_threshold(deps.scoring)  # T2.25.j: a prevalent trait makes no rule
    outcome = build_outcome(
        entities, relationships, scored.clusters, roles, since, corrections, above
    )
    await _rate_shodan_rules(outcome, deps)
    await _athar_shadow(
        session, case_id, outcome, entities, relationships, scored, roles, corrections, above
    )
    return outcome


async def _athar_shadow(
    session: Session,
    case_id: uuid.UUID,
    outcome: dict[str, Any],
    entities: Any,
    relationships: Any,
    scored: Any,
    roles: Any,
    corrections: Any,
    prevalent_above: int | None = None,
) -> None:
    """T2.25.d (ADR-0016): each cluster's Athar rules per service, shown before the per-engine
    rules; the case's TLP is their tag. A failure here never breaks the outcome."""
    from datetime import UTC, datetime

    from tia.athar.produce import attach_to_outcome, tlp_tag

    try:
        case = await session.get(Case, case_id)
        attach_to_outcome(
            outcome,
            entities,
            relationships,
            scored.clusters,
            roles,
            corrections,
            case_id=str(case_id),
            tlp=tlp_tag(case.tlp if case is not None else "CLEAR"),
            date=datetime.now(UTC).date().isoformat(),
            prevalent_above=prevalent_above,
        )
    except Exception:  # shadow output: logged, never fatal
        structlog.get_logger(__name__).warning("athar.shadow_failed", where="outcome")


# Free Shodan counts of outcome rules, per process: a reload must not count again (Shodan
# answers one request per second). Keyed by the canonical query, never by user text.
_COUNT_TTL_S = 3600.0
_COUNT_CACHE: dict[str, tuple[float, int | None]] = {}
_MAX_COUNTED = 3  # clusters whose rule is counted, largest first


async def _rate_shodan_rules(outcome: dict[str, Any], deps: Any) -> None:
    """Attach the free Shodan count and a breadth verdict to each cluster's Shodan rule (HR-17
    feedback 2026-11-11: a bare JARM matched 427,894 hosts and was shown as the answer). No
    credit is spent; without a Shodan key the rule stays unrated."""
    client = deps.sources.get("shodan")
    if client is None or not getattr(client, "enabled", False):
        return
    prevalent_above = deps.noise.policy.prevalence.count_above
    for cluster in outcome["clusters"][:_MAX_COUNTED]:
        rule = next((r for r in cluster["rules"] if r["tool"] == "shodan"), None)
        if rule is None or not rule["query"]:
            continue
        key, now = rule["query"], time.monotonic()
        cached = _COUNT_CACHE.get(key)
        if cached is not None and now - cached[0] < _COUNT_TTL_S:
            total = cached[1]
        else:
            try:
                stats = await client.count_stats(
                    [
                        [c["field"], c["values"] if "values" in c else c["value"], c["op"]]
                        for c in rule["clauses"]
                    ]
                )
                total = stats["total"]
            except Exception:  # noqa: BLE001 - an unrated rule beats a failed outcome
                total = None
            else:
                _COUNT_CACHE[key] = (now, total)
        rule["count"] = rate_breadth(total, prevalent_above)


@router.get("/cases/{case_id}/entities/{entity_id}/provenance")
async def get_provenance(
    case_id: uuid.UUID, entity_id: uuid.UUID, session: Session, deps: Deps
) -> ProvenanceOut:
    """Detail panel: observations of one entity and "how we got here" from a seed."""
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case_id:
        raise HTTPException(status_code=404, detail="Entity not found")
    entities, relationships = await case_graph(session, case_id)
    seeds = {e.id for e in entities if (e.attributes or {}).get("seed") is True}
    chain = path_from_seed(entity.id, seeds, relationships)
    pivot_chain = await _pivot_chain(session, case_id, entity.id, seeds)
    provenance = await edge_provenance(session, case_id)
    observations = await entity_observations(session, case_id, entity.id)
    return ProvenanceOut(
        entity=GraphEntity(
            id=entity.id, type=entity.type, value=entity.value, attributes=entity.attributes or {}
        ),
        is_seed=entity.id in seeds,
        observations=[
            ObservationOut.model_validate(o).model_copy(
                update={"reliability": deps.scoring.sources.rating(o.source)}
            )
            for o in observations
        ],
        pivot_chain=pivot_chain,
        path=None
        if chain is None
        else [
            PathStep(
                relationship_id=r.id,
                type=r.type,
                src=r.src_entity_id,
                dst=r.dst_entity_id,
                transforms=provenance.get(r.id, {}).get("transforms", []),
            )
            for r in chain
        ],
    )


_TRANSFORM_ID = re.compile(r"^[a-z0-9_]{1,40}\.[a-z0-9_]{1,80}$")
_STEP = re.compile(r"^W\d{1,3}S\d{1,3}$")
MAX_PIVOT_STEPS = 2000
MAX_IDS_PER_STEP = 1000


def _uuids(value: Any) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for item in value if isinstance(value, list) else []:
        try:
            out.append(uuid.UUID(str(item)))
        except ValueError:
            continue
        if len(out) >= MAX_IDS_PER_STEP:
            break
    return out


@router.get("/cases/{case_id}/pivots")
async def list_pivots(case_id: uuid.UUID, session: Session) -> list[PivotStepOut]:
    """Every pivot run in the case, oldest first, from the run events (no new storage).

    Only typed fields leave: ids, the catalog transform id, counts, wave and step. Event
    messages are not echoed (the feed already shows them)."""
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    kinds = {
        RunEventType.PIVOT_RESULT.value: "result",
        RunEventType.PIVOT_SKIPPED.value: "skipped",
    }
    rows = await session.execute(
        select(RunEvent.run_id, RunEvent.event_type, RunEvent.payload, RunEvent.created_at)
        .join(Run, Run.id == RunEvent.run_id)
        .where(Run.case_id == case_id, RunEvent.event_type.in_(list(kinds)))
        .order_by(RunEvent.created_at, RunEvent.seq)
        .limit(MAX_PIVOT_STEPS)
    )
    steps: list[PivotStepOut] = []
    for run_id, event_type, payload, created_at in rows:
        data = payload if isinstance(payload, dict) else {}
        transform_id = data.get("transform_id")
        try:
            entity_id = uuid.UUID(str(data.get("entity_id")))
        except ValueError:
            continue  # a planner step rejected before it had an input
        if not isinstance(transform_id, str) or not _TRANSFORM_ID.match(transform_id):
            continue
        wave, step, credits = data.get("wave"), data.get("step"), data.get("credits")
        steps.append(
            PivotStepOut(
                run_id=run_id,
                entity_id=entity_id,
                transform_id=transform_id,
                outcome=kinds[event_type],
                wave=wave if isinstance(wave, int) and not isinstance(wave, bool) else None,
                step=step if isinstance(step, str) and _STEP.match(step) else None,
                credits=credits if isinstance(credits, int) and credits >= 0 else 0,
                new_entity_ids=_uuids(data.get("new_entity_ids")),
                new_relationship_ids=_uuids(data.get("new_relationship_ids")),
                at=created_at,
            )
        )
    return steps


async def _pivot_chain(
    session: AsyncSession, case_id: uuid.UUID, target: uuid.UUID, seeds: set[uuid.UUID]
) -> list[PivotHop] | None:
    """Walk back through `pivot_result` events: who first created this entity, from what."""
    rows = await session.execute(
        select(RunEvent.run_id, RunEvent.payload)
        .join(Run, Run.id == RunEvent.run_id)
        .where(Run.case_id == case_id, RunEvent.event_type == RunEventType.PIVOT_RESULT.value)
        .order_by(RunEvent.created_at, RunEvent.seq)
    )
    origin: dict[uuid.UUID, PivotHop] = {}
    for run_id, payload in rows:
        try:
            source = uuid.UUID(str(payload.get("entity_id")))
            created = [uuid.UUID(str(i)) for i in payload.get("new_entity_ids") or []]
        except ValueError:
            continue
        for new_id in created:
            origin.setdefault(  # first discovery wins
                new_id,
                PivotHop(
                    entity_id=new_id,
                    from_entity_id=source,
                    transform_id=str(payload.get("transform_id", "")),
                    run_id=run_id,
                ),
            )
    if target not in origin:
        return None
    hops: list[PivotHop] = []
    cursor, seen = target, set()
    while cursor in origin and cursor not in seen and len(hops) < 50:
        seen.add(cursor)
        hop = origin[cursor]
        hops.append(hop)
        cursor = hop.from_entity_id
    return list(reversed(hops))
