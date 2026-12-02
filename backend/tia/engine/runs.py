"""Run engine core (T1.14): run state machine, persisted run events, manual-mode execution.

A run is executed by the arq worker (or inline in tests) through `execute_run`. Every step emits
a `RunEvent`, committed in its own short transaction so the SSE stream (which polls the table)
shows it within a second. Events are the run's replayable record (spec §6.4.1): they carry
validated values, counts, catalog text and plain-language messages, never raw source strings.

Manual mode (spec §6.4): the analyst picked one transform on one entity. Sequence:
wave_started → pivot_planned → (pivot_skipped | pivot_executing → pivot_result →
injection_flagged*) → budget_update → run_completed.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Coroutine, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tia.assessment.service import run_assessment
from tia.audit.writer import record_audit
from tia.cases.kinds import CaseAction, require_kind
from tia.codeanalysis.service import MODE as CODE_ANALYSIS_MODE
from tia.codeanalysis.service import run_code_analysis
from tia.contracts.events import RunEventType
from tia.contracts.sources import SourceClient
from tia.db.models import Entity, Run, RunEvent, RunSteering
from tia.engine.agent import LIVE_STATE_KEY, AgentBudget, RunPaused, run_agent
from tia.engine.noise.filter import NoiseFilter
from tia.engine.playbook import Playbook, PlaybookBudget, run_playbook
from tia.engine.query import CompositeQuery, QueryError, check_facets
from tia.engine.query import render as render_resolved
from tia.engine.query import resolve as resolve_query
from tia.engine.query_native import origins_for
from tia.engine.steering import SteeringCommand
from tia.engine.steps import (
    PROBE_CREDITS,
    QUERY_TRANSFORM_IDS,
    StepResult,
    query_step,
    transform_step,
)
from tia.engine.transforms.catalog import TransformSpec, load_transform_specs
from tia.engine.transforms.runtime import ACTIVE_DISABLED, CatalogTransform, build_transforms
from tia.gateway.sources.github.client import GitHubClient
from tia.graph.store import entity_attributes, known_hosts
from tia.llm.prompts import PromptLoader
from tia.llm.router import LLMRouter
from tia.logging import redact_text
from tia.scoring.config import ScoringSettings, default_scoring_settings
from tia.skills.store import FileSkillStore
from tia.trust.internal import internal_reason

log = structlog.get_logger(__name__)

SessionFactory = async_sessionmaker[AsyncSession]


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


TERMINAL = frozenset({RunStatus.COMPLETED, RunStatus.FAILED})
TRANSITIONS: dict[RunStatus, frozenset[RunStatus]] = {
    RunStatus.QUEUED: frozenset({RunStatus.RUNNING, RunStatus.FAILED}),
    RunStatus.RUNNING: frozenset({RunStatus.PAUSED, RunStatus.COMPLETED, RunStatus.FAILED}),
    # Resume (T1.20) requeues a paused run; the worker continues from `agent_state`.
    RunStatus.PAUSED: frozenset(
        {RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.COMPLETED, RunStatus.FAILED}
    ),
    RunStatus.COMPLETED: frozenset(),
    RunStatus.FAILED: frozenset(),
}


class RunError(ValueError):
    """Invalid run request (unknown entity/transform, type mismatch, budget)."""


class InvalidTransitionError(RuntimeError):
    pass


def transition(run: Run, target: RunStatus) -> None:
    current = RunStatus(run.status)
    if target not in TRANSITIONS[current]:
        raise InvalidTransitionError(f"run {run.id}: {current} -> {target} is not allowed")
    run.status = target.value


@dataclass
class EngineDeps:
    session_factory: SessionFactory
    catalog_dir: Path
    sources: Mapping[str, SourceClient]
    noise: NoiseFilter
    # Agentic mode only (planner): absent in deployments/tests without an LLM.
    router: LLMRouter | None = None
    prompts: PromptLoader | None = None
    skills: FileSkillStore | None = None
    # Daily request caps per source (VirusTotal), enforced by `transform_step` from `api_calls`.
    daily_quotas: Mapping[str, int] = field(default_factory=dict)
    # `opsec: active` transforms (live DNS): analyst opt-in, manual pivots only.
    allow_active: bool = False
    # Link strength, clusters and confidence rules (config/sources.yaml, config/scoring.yaml).
    scoring: ScoringSettings = field(default_factory=default_scoring_settings)
    # ADR-0006: classify pending pivot tokens (LLM `token_screen`) before each planning wave.
    # Off where planner answers are replayed (eval): the replay would serve them out of order.
    token_screening: bool = False
    # ADR-0006 (T2.18.d): one planner repair call when a planned native query fails to parse.
    # Off in the eval replay for the same order-based reason (recording is T2.18.e).
    planner_query_repair: bool = True
    # ADR-0005: "v1" (default) or "langgraph" (T2.17). `agent_checkpointer` opens the graph's
    # saver for one run; without one the graph state lives in memory and a resume restarts
    # from the wave saved in `agent_state`.
    agent_engine: str = "v1"
    agent_checkpointer: Callable[[], AbstractAsyncContextManager[Any]] | None = None
    # ADR-0005 decision 4: an LLM picks among the graph's allowed edges (T2.17.e). Off by default.
    agent_supervisor: bool = False
    # T2.25.f (ADR-0016 §4): `hunt_agent@v3`, the model proposes Athar conditions and code writes
    # the rule and picks the engine. Off until the analyst decides on the live eval (like #70).
    hunt_athar: bool = False
    # ADR-0005 decision 7: a finished run proposes lessons (T2.17.f). Off where answers are
    # replayed (eval), like `token_screening`.
    agent_memory: bool = False
    # A v1 run ends by assessing its confirmed clusters (analyst 2026-11-11). Off unless the
    # stack turns it on, so tests and the eval replay, which script the planner only, are not
    # asked for an assessment they never recorded. The LangGraph engine always assesses.
    agent_assess: bool = False
    # ADR-0007 trait census: free Shodan counts per planning wave (0 = off: tests that script
    # the source calls; the stack and the eval turn it on).
    agent_census: int = 0
    # LLM budget kept for the closing assessment: planning stops before it (0 = off, as in the
    # tests and the eval replay, which script the planner only).
    assess_reserve_usd: float = 0.0
    # T1.35 (ADR-0010): the analyst's library (examples, corrections) reaches the planner. Off
    # in the tests and the eval, so eval cases stay held out; on in the stack (`TIA_AGENT_LIBRARY`).
    library: bool = False
    # T2.31.a: wave 0 runs the free playbook once more on what the seeds' lookups produced
    # (`catalog/playbooks/enrichment.yaml`, `tier2`). Off in the tests and the eval replay (it
    # changes what the first digest holds); the stack follows `TIA_AGENT_TIER2_ENRICHMENT`.
    tier2_enrichment: bool = False
    # T2.31.b: when the planner stops with leads still open (`tia.engine.leads`), one more
    # planning call lists them, once per run. Off in the tests and the eval replay, whose
    # recordings hold no such call; the stack follows `TIA_AGENT_STOP_GUARD`.
    stop_guard: bool = False
    # T2.31.b: an agent run ends by counting what it left untried (`open_leads` in its summary,
    # one event). No LLM call. On in the stack; off where runs are compared event by event.
    open_leads: bool = False
    # ADR-0018 (T2.31.d, T2.31.e): what the planner reads. 5 (default): the last wave's
    # lines and the flat digest. 6: the run journal, its previous hypothesis, and links
    # and cluster membership in the digest, with `pivot_planning@v6` / `pivot_agent@v6`.
    # The stack follows `TIA_AGENT_PLANNER_CONTEXT`; 5 until the measure of T2.31.f.
    planner_context: int = 5
    # ADR-0018 decision 2, read at context 6 only: `cluster=C2/5` in the digest. Its own
    # switch, so it can be removed alone if the eval shows a drop in recall (HR-45).
    digest_clusters: bool = True
    # T2.31.k: a cluster assessment also argues the best explanation that is not "one
    # operator" and says what would rule it out (`cluster_assessment@v7`, checked by the
    # validator). Off: the default prompt (v5) and its schema, as the recordings hold
    # them. The stack follows `TIA_ASSESSMENT_ALTERNATIVE`.
    assessment_alternative: bool = False
    # ADR-0007: the HR-17 decisive-pivot rule forces a private CA's issuer CN first. Off by
    # default: the digest recommends it and the planner decides (`TIA_DECISIVE_RULE`).
    decisive_rule: bool = False
    # T1.32 framework code analysis (ADR-0008): read-only GitHub client, optional key.
    github: GitHubClient | None = None
    # T2.28: a code analysis first asks whether the repository is an offensive framework. Off
    # in tests and the code eval (their recordings hold no such call); on in the stack.
    repo_qualification: bool = False

    def specs(self) -> dict[str, TransformSpec]:
        return load_transform_specs(self.catalog_dir)

    def source_enabled(self, source: str) -> bool:
        """Whether `source` has a configured client (an API key) in this process."""
        client = self.sources.get(source)
        return client is not None and client.enabled

    def transforms(self, case_id: uuid.UUID) -> dict[str, CatalogTransform]:
        async def lookup(entity_id: str) -> dict[str, Any] | None:
            async with self.session_factory() as session:
                return await entity_attributes(session, case_id, entity_id)

        async def hosts(entity_id: str) -> int:
            async with self.session_factory() as session:
                return await known_hosts(session, case_id, entity_id)

        return build_transforms(
            self.catalog_dir, self.sources, lookup, allow_active=self.allow_active, hosts=hosts
        )


class EventLog:
    """Append-only, gap-free sequence of events for one run."""

    def __init__(self, session_factory: SessionFactory, run_id: uuid.UUID) -> None:
        self._factory = session_factory
        self._run_id = run_id
        self._seq: int | None = None

    async def emit(self, event_type: RunEventType, data: dict[str, Any]) -> int:
        async with self._factory() as session:
            if self._seq is None:
                last = await session.scalar(
                    select(func.max(RunEvent.seq)).where(RunEvent.run_id == self._run_id)
                )
                self._seq = int(last or 0)
            self._seq += 1
            session.add(
                RunEvent(
                    run_id=self._run_id, seq=self._seq, event_type=event_type.value, payload=data
                )
            )
            await session.commit()
            return self._seq


# --- request side (API) -------------------------------------------------------------------


async def create_manual_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    entity_id: uuid.UUID,
    transform_id: str,
    specs: Mapping[str, TransformSpec],
    available: Callable[[str], bool],
    allow_active: bool = False,
    max_api_credits: int,
) -> Run:
    await require_kind(session, case_id, CaseAction.TRANSFORM)
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case_id:
        raise RunError("entity not found in this case")
    spec = specs.get(transform_id)
    if spec is None:
        raise RunError(f"unknown transform {transform_id!r}")
    if spec.input.value != entity.type:
        raise RunError(f"{transform_id} takes {spec.input.value}, not {entity.type}")
    if spec.opsec == "active" and not allow_active:
        raise RunError(f"{transform_id}: {ACTIVE_DISABLED}")
    if (internal := internal_reason(entity.type, entity.value)) is not None:
        raise RunError(f"{transform_id}: {internal}")
    if not available(spec.source):
        raise RunError(f"source {spec.source!r} is not configured (missing API key?)")
    if spec.cost.api_credits > max_api_credits:
        raise RunError(
            f"{transform_id} may cost {spec.cost.api_credits} credit(s); the run budget is "
            f"{max_api_credits}"
        )
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode="manual",
        budget={"max_api_credits": max_api_credits},
        status=RunStatus.QUEUED.value,
        checkpoints={"entity_id": str(entity_id), "transform_id": transform_id},
    )
    session.add(run)
    await session.flush()
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={"run_id": str(run.id), "mode": "manual", "transform_id": transform_id},
    )
    await session.commit()
    await session.refresh(run)
    return run


async def create_query_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    query: CompositeQuery,
    anchor_entity_id: uuid.UUID | None,
    available: Callable[[str], bool],
    max_api_credits: int,
    credits_confirmed: bool = False,
    # T2.18.d (ADR-0006): origin of each literal (entity_ref / analyst / planner), recorded in
    # the run events with the canonical query, never with raw source text. Defaults to
    # `origins_for(query, "analyst")`.
    literals: list[dict[str, Any]] | None = None,
) -> Run:
    """A composite search as a run. Shodan: free count first, then the 1-credit search.
    Censys/urlscan (T2.07.b): one probe (1 credit / 1 daily-quota request) = total + one page.
    `credits_confirmed`: a source with no free count that charges credits (Censys) runs only
    after the analyst confirmed the spend (analyst decision 2026-11-04)."""
    await require_kind(session, case_id, CaseAction.HUNT)  # never in a trends case (T1.38)
    if not available(query.source):
        raise RunError(f"source {query.source!r} is not configured (missing API key?)")
    if PROBE_CREDITS.get(query.source, 0) and not credits_confirmed:
        raise RunError(
            f"a {query.source} query spends {PROBE_CREDITS[query.source]} credit on every run "
            "(there is no free count): confirm the spend to run it"
        )
    if max_api_credits < PROBE_CREDITS.get(query.source, 1):
        raise RunError(
            f"a {query.source} search may cost 1 credit; raise the run budget to at least 1"
        )
    if anchor_entity_id is not None:
        anchor = await session.get(Entity, anchor_entity_id)
        if anchor is None or anchor.case_id != case_id:
            raise RunError("anchor entity not found in this case")
    try:
        resolved = await resolve_query(query, session, case_id)
        # T2.25.e: a one-service group is rendered, and sent (`query_step(same_service=)`)
        rendered = render_resolved(resolved, query.source, same_service=query.same_service)
        if query.source == "shodan":  # facets are a Shodan count feature
            check_facets(query.facets)
    except QueryError as exc:
        raise RunError(str(exc)) from None
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode="query",
        budget={"max_api_credits": max_api_credits},
        status=RunStatus.QUEUED.value,
        checkpoints={
            "transform_id": QUERY_TRANSFORM_IDS[query.source],
            "query": query.model_dump(mode="json"),
            "resolved": [list(item) for item in resolved],
            "rendered": rendered,
            "anchor_entity_id": str(anchor_entity_id) if anchor_entity_id else None,
            "literals": literals if literals is not None else origins_for(query, "analyst"),
        },
    )
    session.add(run)
    await session.flush()
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={
            "run_id": str(run.id),
            "mode": "query",
            "source": query.source,
            "query": rendered,
        },
    )
    await session.commit()
    await session.refresh(run)
    return run


async def create_agent_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    budget: AgentBudget,
    llm_available: bool,
) -> Run:
    await require_kind(session, case_id, CaseAction.AGENT)
    if not llm_available:
        raise RunError("no LLM provider is configured for the planner")
    seeds = [
        e
        for e in await session.scalars(select(Entity).where(Entity.case_id == case_id))
        if (e.attributes or {}).get("seed") is True
    ]
    if not seeds:
        raise RunError("add seed indicators before starting the agent")
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode="agentic",
        budget=budget.model_dump(),
        status=RunStatus.QUEUED.value,
        checkpoints={"transform_id": "agent"},
    )
    session.add(run)
    await session.flush()
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={"run_id": str(run.id), "mode": "agentic", "budget": budget.model_dump()},
    )
    await session.commit()
    await session.refresh(run)
    return run


async def create_playbook_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    playbook_id: str,
    budget: PlaybookBudget,
    playbooks: Mapping[str, Playbook],
) -> Run:
    """A deterministic playbook run (T2.06, spec §6.4): ordered catalog transforms, no LLM."""
    await require_kind(session, case_id, CaseAction.PLAYBOOK)
    if playbook_id not in playbooks:
        raise RunError(f"unknown playbook {playbook_id!r}")
    seeds = [
        e
        for e in await session.scalars(select(Entity).where(Entity.case_id == case_id))
        if (e.attributes or {}).get("seed") is True
    ]
    if not seeds:
        raise RunError("add seed indicators before starting a playbook")
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode="playbook",
        budget=budget.model_dump(),
        status=RunStatus.QUEUED.value,
        checkpoints={"playbook_id": playbook_id, "transform_id": "playbook"},
    )
    session.add(run)
    await session.flush()
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={
            "run_id": str(run.id),
            "mode": "playbook",
            "playbook_id": playbook_id,
            "budget": budget.model_dump(),
        },
    )
    await session.commit()
    await session.refresh(run)
    return run


async def request_stop(session: AsyncSession, run_id: uuid.UUID) -> Run:
    """Ask a queued/running run to stop at its next checkpoint (before any further query)."""
    run = await session.get(Run, run_id)
    if run is None:
        raise LookupError("run not found")
    if RunStatus(run.status) in TERMINAL:
        raise RunError(f"run is already {run.status}")
    run.checkpoints = {**(run.checkpoints or {}), "stop_requested": True}  # new dict: JSONB dirty
    await record_audit(
        session,
        category="run",
        action="stop",
        case_id=run.case_id,
        payload={"run_id": str(run_id)},
    )
    await session.commit()
    await session.refresh(run)
    return run


INTERRUPTED = "interrupted (worker timeout or restart)"


async def _interrupted(
    run_id: uuid.UUID,
    mode: str,
    checkpoints: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
) -> None:
    """An agent run pauses with its last checkpointed state (resumable); others fail."""
    state = checkpoints.get(LIVE_STATE_KEY)
    resumable = mode == "agentic" and isinstance(state, dict)
    async with deps.session_factory() as session:
        run = await session.get(Run, run_id)
        if run is None or RunStatus(run.status) is not RunStatus.RUNNING:
            return
        if resumable:
            transition(run, RunStatus.PAUSED)
            run.checkpoints = {**(run.checkpoints or {}), "agent_state": state}
        else:
            transition(run, RunStatus.FAILED)
        await session.commit()
    log.warning("run.interrupted", run_id=str(run_id), resumable=resumable)
    if resumable:
        await events.emit(
            RunEventType.RUN_PAUSED,
            {"reason": INTERRUPTED, **(state or {}), "message": f"Run paused: {INTERRUPTED}"},
        )
    else:
        await events.emit(
            RunEventType.RUN_COMPLETED,
            {"status": "failed", "message": f"Run failed: {INTERRUPTED}"},
        )


async def recover_orphaned_runs(deps: EngineDeps) -> int:
    """At worker start, runs still `running` belong to a worker that died without its
    cancellation handler (killed container): close them so they never look alive."""
    async with deps.session_factory() as session:
        orphans = list(
            await session.scalars(select(Run).where(Run.status == RunStatus.RUNNING.value))
        )
        for run in orphans:
            saved = (run.checkpoints or {}).get("agent_state")
            if run.mode == "agentic" and isinstance(saved, dict):
                transition(run, RunStatus.PAUSED)  # paused before: resume from that state
            else:
                transition(run, RunStatus.FAILED)
        await session.commit()
    for run in orphans:
        events = EventLog(deps.session_factory, run.id)
        if run.status == RunStatus.PAUSED.value:
            await events.emit(
                RunEventType.RUN_PAUSED,
                {"reason": INTERRUPTED, "message": f"Run paused: {INTERRUPTED}"},
            )
        else:
            await events.emit(
                RunEventType.RUN_COMPLETED,
                {"status": "failed", "message": f"Run failed: {INTERRUPTED}"},
            )
    return len(orphans)


async def finish_paused_run(factory: SessionFactory, run_id: uuid.UUID) -> None:
    """Stop on a paused run: nothing executes it any more, so close it here."""
    async with factory() as session:
        run = await session.get(Run, run_id)
        if run is None or RunStatus(run.status) is not RunStatus.PAUSED:
            return
        transition(run, RunStatus.COMPLETED)
        await session.commit()
    await EventLog(factory, run_id).emit(
        RunEventType.RUN_COMPLETED,
        {"status": "completed", "stopped": True, "message": "Run stopped by the analyst"},
    )


async def steer_run(
    session: AsyncSession, run_id: uuid.UUID, command: SteeringCommand
) -> tuple[Run, bool]:
    """Record an analyst control for an agent run (T1.20). Returns (run, needs_dispatch):
    a resume requeues the paused run, and the caller hands it back to the worker."""
    run = await session.get(Run, run_id)
    if run is None:
        raise LookupError("run not found")
    current = RunStatus(run.status)
    if current in TERMINAL:
        raise RunError(f"run is already {run.status}")
    if run.mode not in ("agentic", "playbook"):
        raise RunError("steering applies to agent and playbook runs; use Stop for a single pivot")
    if run.mode == "playbook" and command.action in ("budget", "hint"):
        # Playbook budgets are fixed at creation; hints are planner-only. Pause/resume/stop,
        # veto, pin/exclude all apply (a resumed playbook skips what is already done).
        raise RunError(
            f"{command.action!r} steering is planner-only; playbook runs steer with "
            "pause/resume/stop/veto/exclude"
        )
    if command.entity_id is not None:
        entity = await session.get(Entity, command.entity_id)
        if entity is None or entity.case_id != run.case_id:
            raise RunError("entity not found in this case")
    if command.action == "budget":
        rows = await session.scalars(
            select(RunSteering.payload)
            .where(RunSteering.run_id == run_id, RunSteering.action == "budget")
            .order_by(RunSteering.created_at, RunSteering.id)
        )
        merged = dict(run.budget or {})
        for payload in rows:
            merged.update((payload or {}).get("budget") or {})
        try:
            AgentBudget.model_validate({**merged, **(command.budget or {})})
        except ValueError as exc:
            raise RunError(f"invalid budget: {exc}") from None
    if command.action == "pause" and current is RunStatus.PAUSED:
        raise RunError("run is already paused")
    dispatch = False
    if command.action == "resume":
        if current is not RunStatus.PAUSED:
            raise RunError("only a paused run can be resumed")
        transition(run, RunStatus.QUEUED)
        dispatch = True
    row = RunSteering(run_id=run_id, action=command.action, payload=command.payload())
    row.created_at = datetime.now(UTC)  # microsecond order: commands fold in sequence
    session.add(row)
    await record_audit(
        session,
        category="run",
        action=f"steer.{command.action}",
        case_id=run.case_id,
        payload={"run_id": str(run_id), **command.payload()},
    )
    await session.commit()
    await session.refresh(run)
    return run, dispatch


async def _stop_requested(factory: SessionFactory, run_id: uuid.UUID) -> bool:
    async with factory() as session:
        run = await session.get(Run, run_id)
        return bool(run and (run.checkpoints or {}).get("stop_requested"))


# --- execution side (worker) --------------------------------------------------------------


async def execute_run(run_id: uuid.UUID, deps: EngineDeps) -> RunStatus:
    events = EventLog(deps.session_factory, run_id)
    async with deps.session_factory() as session:
        run = await session.get(Run, run_id)
        if run is None:
            raise LookupError(f"run {run_id} not found")
        if RunStatus(run.status) is not RunStatus.QUEUED:
            log.warning("run.already_started", run_id=str(run_id), status=run.status)
            return RunStatus(run.status)
        # Atomic claim (queued -> running is a valid `transition`): if two jobs ever carry the
        # same run, only the one whose UPDATE matches executes it.
        claimed = await session.execute(
            update(Run)
            .where(Run.id == run_id, Run.status == RunStatus.QUEUED.value)
            .values(status=RunStatus.RUNNING.value)
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        if getattr(claimed, "rowcount", 0) != 1:
            log.warning("run.claimed_elsewhere", run_id=str(run_id))
            return RunStatus.RUNNING
        await session.refresh(run)
        case_id, mode = run.case_id, run.mode
        checkpoints, budget = dict(run.checkpoints), dict(run.budget)

    try:
        if mode == "manual":
            summary = await _manual(run_id, case_id, checkpoints, budget, deps, events)
        elif mode == "query":
            summary = await _query(run_id, case_id, checkpoints, budget, deps, events)
        elif mode == "agentic":
            summary = await run_agent(run_id, case_id, checkpoints, budget, deps, events)
        elif mode == "playbook":
            summary = await run_playbook(run_id, case_id, checkpoints, budget, deps, events)
        elif mode == "assessment":
            summary = await run_assessment(
                run_id,
                case_id,
                checkpoints,
                budget,
                deps,
                events,
                lambda: _stop_requested(deps.session_factory, run_id),
            )
        elif mode == CODE_ANALYSIS_MODE:
            summary = await run_code_analysis(
                run_id,
                case_id,
                checkpoints,
                budget,
                deps,
                events,
                lambda: _stop_requested(deps.session_factory, run_id),
            )
        else:
            raise RunError(f"mode {mode!r} is not implemented yet")
        status = RunStatus.COMPLETED
    except asyncio.CancelledError:
        # Worker timeout or shutdown: never leave the run "running" with nobody executing it.
        await asyncio.shield(_interrupted(run_id, mode, checkpoints, deps, events))
        raise
    except RunPaused as paused:
        # Budget exhausted (spec §6.4 rule 2): pause, keep the state for a resume (T1.20).
        async with deps.session_factory() as session:
            run = await session.get(Run, run_id)
            assert run is not None
            transition(run, RunStatus.PAUSED)
            run.checkpoints = {**(run.checkpoints or {}), "agent_state": paused.state}
            await session.commit()
        await events.emit(
            RunEventType.RUN_PAUSED,
            {"reason": paused.reason, **paused.state, "message": f"Run paused: {paused.reason}"},
        )
        return RunStatus.PAUSED
    except Exception as exc:  # noqa: BLE001 — a failed run must end with an explicit event
        log.warning("run.failed", run_id=str(run_id), error=type(exc).__name__)
        # Shown in the UI: keep it short and pass it through the secret redactor.
        summary = {"error": type(exc).__name__, "message": redact_text(str(exc))[:300]}
        status = RunStatus.FAILED

    async with deps.session_factory() as session:
        run = await session.get(Run, run_id)
        assert run is not None
        transition(run, status)
        await session.commit()
    await events.emit(
        RunEventType.RUN_COMPLETED,
        {"status": status.value, **summary, "message": _completion_message(status, summary)},
    )
    return status


async def _manual(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
) -> dict[str, Any]:
    transform = deps.transforms(case_id).get(str(checkpoints.get("transform_id")))
    if transform is None:
        raise RunError("transform no longer in the catalog")
    async with deps.session_factory() as session:
        row = await session.get(Entity, uuid.UUID(str(checkpoints.get("entity_id"))))
        if row is None or row.case_id != case_id:
            raise RunError("entity no longer in this case")
        entity = {"type": row.type, "value": row.value, "attributes": dict(row.attributes or {})}
        entity_id = str(row.id)

    await events.emit(
        RunEventType.WAVE_STARTED,
        {"wave": 1, "mode": "manual", "message": "Manual pivot requested"},
    )
    result = await transform_step(
        run_id=run_id,
        case_id=case_id,
        transform=transform,
        entity=entity,
        entity_id=entity_id,
        deps=deps,
        events=events,
        wave=1,
        rationale="Requested by the analyst",
        stop_requested=await _stop_requested(deps.session_factory, run_id),
    )
    await _budget(events, budget, credits=result.credits, source=transform.spec.source)
    return _step_summary(result)


async def _query(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
) -> dict[str, Any]:
    await events.emit(
        RunEventType.WAVE_STARTED, {"wave": 1, "mode": "query", "message": "Analyst query"}
    )
    anchor = checkpoints.get("anchor_entity_id")
    query = checkpoints.get("query") or {}
    source = str(query.get("source") or "shodan")
    if source not in QUERY_TRANSFORM_IDS:
        raise RunError(f"unknown query source {source!r}")
    result = await query_step(
        run_id=run_id,
        case_id=case_id,
        resolved=[list(item) for item in checkpoints.get("resolved") or []],
        rendered=str(checkpoints.get("rendered")),
        facets=list(query.get("facets") or []) if source == "shodan" else [],
        anchor_id=str(anchor) if anchor else None,
        deps=deps,
        events=events,
        wave=1,
        rationale="Composite query written by the analyst",
        stop_requested=await _stop_requested(deps.session_factory, run_id),
        source=source,
        origins=checkpoints.get("literals"),
        same_service=bool(query.get("same_service")),
    )
    await _budget(events, budget, credits=result.credits, source=source)
    return _step_summary(result)


def _step_summary(result: StepResult) -> dict[str, Any]:
    if result.skipped_reason:
        stopped = result.skipped_reason.startswith("stopped by the analyst")
        out: dict[str, Any] = {
            "skipped": 1,
            "skipped_reason": result.skipped_reason[:200],
            "new_entities": 0,
            "new_relationships": 0,
        }
        if stopped:
            out["stopped"] = True
        if result.total is not None:
            out["total"] = result.total
        return out
    return {"skipped": 0, **result.summary, "credits": result.credits}


async def _budget(
    events: EventLog, budget: dict[str, Any], *, credits: int, source: str | None = None
) -> None:
    limit = int(budget.get("max_api_credits", 0))
    await events.emit(
        RunEventType.BUDGET_UPDATE,
        {
            "api_credits_used": credits,
            "api_credits_limit": limit,
            "by_source": {source: credits} if source else {},
            "message": f"API credits: {credits} / {limit}",
        },
    )


def _completion_message(status: RunStatus, summary: dict[str, Any]) -> str:
    if status is RunStatus.FAILED:
        return f"Run failed: {summary.get('message', 'unknown error')}"
    if summary.get("code_analysis"):
        stopped = " (stopped by the analyst)" if summary.get("stopped") else ""
        return (
            f"Code analysis completed{stopped}: {summary.get('files_read', 0)} file(s) read, "
            f"{summary.get('traits', 0)} trait(s) kept"
        )
    if summary.get("stopped"):
        return "Run stopped by the analyst"
    if "assessed" in summary:
        spent = " (LLM budget spent)" if summary.get("budget_spent") else ""
        return (
            f"Assessment completed: {summary['accepted']} accepted, "
            f"{summary['rejected']} rejected by the validator{spent}"
        )
    if "playbook" in summary:
        return (
            f"Playbook {summary['playbook']} — {summary.get('stop_reason', 'done')}: "
            f"{summary.get('steps_run', 0)}/{summary.get('steps', 0)} steps, "
            f"{summary.get('new_entities', 0)} new entities, "
            f"{summary.get('new_relationships', 0)} new links"
        )
    if summary.get("skipped"):
        # Noise, a spent quota, a fan-out above the threshold: say which.
        return f"Run completed: pivot skipped ({summary.get('skipped_reason') or 'noise'})"
    assessment = summary.get("assessment")
    assessed = (
        f", {assessment['accepted']} assessment(s) accepted, {assessment['rejected']} rejected"
        if assessment
        else ""
    )
    lessons = summary.get("lessons")
    proposed = f", {lessons['proposed']} lesson(s) to review" if lessons else ""
    return (
        f"Run completed: {summary.get('new_entities', 0)} new entities, "
        f"{summary.get('new_relationships', 0)} new links{assessed}{proposed}"
    )


RunExecutor = Callable[[uuid.UUID], Coroutine[Any, Any, RunStatus]]
