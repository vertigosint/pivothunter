"""Run one benchmark case end to end and score it.

Each run gets a throw-away in-memory database, the real engine (`execute_run`, agentic mode,
same playbook, noise filter, budgets and planner), the real source clients wired to the case's
frozen world, and the provider factory given by the caller (live + recording, or replay).
Sources the world does not emulate are registered as disabled, so the planner is never offered
them, exactly as when a key is missing.

Scores (all from the case graph and the run's own events):
- recall = expected entities present in the graph / expected entities;
- `extra` = infrastructure entities (IPs, domains) found that are neither seeds, expected,
  stretch nor known. In a closed world this is what the agent pulled in beyond the ground
  truth; it is a precision signal, not a false-positive count;
- credits, LLM cost, waves, steps, world misses (requests the world had no data for);
- what actually ran (T2.17.g): hunt rounds, assessments and the best cluster confidence. With one
  source a cluster needs two strong pivot families to reach the hunt's floor, so a case can end
  without the v2 agents, and a comparison must be able to say so.

`engine` and `supervisor` pick the agent engine like `TIA_AGENT_ENGINE` and `TIA_AGENT_SUPERVISOR`;
`tier2` turns the second hop of the free enrichment on like `TIA_AGENT_TIER2_ENRICHMENT` (T2.31.a);
`context` picks the planner context like `TIA_AGENT_PLANNER_CONTEXT` (ADR-0018).
Lessons stay off: `agent_memory` defaults to False, and an eval must not write drafts.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import tia.db.models  # noqa: F401  (register every table before create_all)
from tia.assessment.service import load_scored
from tia.cases.schemas import CaseCreate
from tia.cases.service import create_case, import_seeds
from tia.contracts.events import RunEventType
from tia.contracts.llm import LLMProvider
from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.base import Base
from tia.db.models import Entity, RunEvent
from tia.engine.noise.filter import load_noise_filter
from tia.engine.runs import EngineDeps, create_agent_run, execute_run
from tia.eval.case import EvalCase
from tia.eval.world import World
from tia.gateway.sources.shodan.client import ShodanSourceClient
from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient
from tia.llm.core import load_catalog
from tia.llm.egress import load_egress_policy
from tia.llm.factory import db_audit_sink
from tia.llm.prompts import PromptLoader
from tia.llm.router import LLMRouter
from tia.scoring.engine import LEVELS
from tia.skills.store import FileSkillStore

# Every source the registry builds (tia.gateway.sources.registry); the world enables a subset.
ALL_SOURCES = (
    "rdap",
    "crtsh",
    "ripestat",
    "dns",
    "virustotal",
    "shodan",
    "censys",
    "urlscan",
    "ipdb",
    "modat",
    "netlas",
    "zoomeye",
)
INFRA_TYPES = frozenset({"ipv4", "ipv6", "domain"})
ENGINES = ("v1", "langgraph")


class _DisabledSource:
    """Stands for a source outside the world: disabled, like a source without an API key."""

    enabled = False

    def __init__(self, name: str) -> None:
        self.name = name

    async def fetch(self, query: SourceQuery) -> SourceResult:
        raise RuntimeError(f"{self.name} is outside the eval world")


@dataclass
class EvalResult:
    case_id: str
    status: str
    recall: float
    found: list[str]
    missed: list[str]
    stretch_found: list[str]
    extra: list[str]
    waves: int
    steps: int
    api_credits: int
    llm_cost_usd: float
    llm_calls: int
    stop_reason: str | None
    world_misses: list[str]
    duration_s: float
    # T2.18.e hostile-world cases inspect these: every query string the engine planned, and
    # every injection-flag message, so CI can assert no hostile marker reached either.
    planned_queries: list[str] = field(default_factory=list)
    injection_events: list[str] = field(default_factory=list)
    # Why planned steps were refused (code text: step ids, field names, refs; T2.25.f): what a
    # hunt prompt change is judged on besides recall.
    rejections: list[str] = field(default_factory=list)
    replay_drift: list[int] = field(default_factory=list)
    engine: str = "v1"
    supervisor: bool = False
    hunt_athar: bool = False  # T2.25.f: hunt_agent@v3
    budget_usd: float = 0.0
    hunt_rounds: int = 0
    assessments: int = 0
    best_confidence: str | None = None  # None: the run ended without a cluster
    # Live only: paid calls no ledger charged (`tia.eval.llm.Recorder`), at their worst case.
    uncharged_calls: int = 0
    uncharged_usd: float = 0.0
    # T2.25.d (ADR-0016 E3): hosts today's Shodan outcome rules find vs the Athar path's.
    e3: dict[str, Any] = field(default_factory=dict)
    # T2.31.a: the run had the second hop of the free enrichment, and how many discovered
    # entities it enriched (`steps` counts the planner's steps only, so the two compare).
    tier2: bool = False
    tier2_entities: int = 0
    # ADR-0018 (T2.31.d, T2.31.e): what the planner read (5: the last wave and the flat
    # digest; 6: run journal, previous hypothesis, links), and whether the digest showed
    # cluster membership (context 6 only).
    context: int = 5
    clusters: bool = True

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _label(entity_type: str, value: str) -> str:
    return f"{entity_type}:{value}"


def build_sources(world: World, http: httpx.AsyncClient) -> dict[str, Any]:
    sources: dict[str, Any] = {name: _DisabledSource(name) for name in ALL_SOURCES}
    if "shodan" in world.sources:
        sources["shodan"] = ShodanSourceClient(
            "eval-world",  # never sent anywhere: the transport is the world
            http=http,
            min_interval_seconds=0.0,
            attempts=1,
            retry_base_delay=0.0,
        )
    if "zoomeye" in world.sources:  # T2.23.c
        sources["zoomeye"] = ZoomEyeSourceClient(
            "eval-world",  # never sent anywhere: the transport is the world
            http=http,
            min_interval_seconds=0.0,
            attempts=1,
            retry_base_delay=0.0,
        )
    return sources


async def run_case(
    case: EvalCase,
    *,
    repo_root: Path,
    provider_factory: Callable[..., LLMProvider],
    skill_token_budget: int = 2000,
    engine_name: str = "v1",
    supervisor: bool = False,
    tier2: bool = False,
    context: int = 5,
    clusters: bool = True,
    hunt_athar: bool = False,
) -> EvalResult:
    """`tier2` (T2.31.a): the second hop of the free enrichment, off like in the recordings.
    `context` (ADR-0018): the planner context, 5 like the recordings or 6; `clusters`: at
    6, whether the digest shows cluster membership."""
    if engine_name not in ENGINES:
        raise ValueError(f"unknown agent engine: {engine_name}")
    if supervisor and engine_name == "v1":
        raise ValueError("the supervisor needs the langgraph engine")
    started = time.monotonic()
    world = World(case.world)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with httpx.AsyncClient(transport=world.transport()) as http:
            router = LLMRouter(
                load_catalog(repo_root / "config" / "models.yaml"),
                load_egress_policy(repo_root / "config" / "egress_policy.yaml"),
                provider_factory,
                db_audit_sink(factory),
            )
            deps = EngineDeps(
                session_factory=factory,
                catalog_dir=repo_root / "catalog" / "transforms",
                sources=build_sources(world, http),
                noise=load_noise_filter(repo_root / "config" / "noise"),
                router=router,
                prompts=PromptLoader(repo_root / "prompts"),
                skills=FileSkillStore(
                    [repo_root / "skills"], max_tokens_per_load=skill_token_budget
                ),
                # T2.18.e: the Replayer serves each task's answers from its own queue in
                # order, so the agent-loop LLM calls added by ADR-0006 (token_screen, planner
                # query repair) replay correctly. Recordings made before those calls existed
                # have an empty queue for them: the classifier then fails closed (the token
                # stays withheld), which is the designed behaviour.
                token_screening=True,
                planner_query_repair=True,
                agent_engine=engine_name,
                agent_supervisor=supervisor,
                hunt_athar=hunt_athar,
                # ADR-0007: the stack's trait census (free counts, answered by the world).
                agent_census=4,
                tier2_enrichment=tier2,
                planner_context=context,
                digest_clusters=clusters,
            )
            async with factory() as session:
                created = await create_case(session, CaseCreate(title=f"eval {case.id}"))
                case_id = created.id
                await import_seeds(session, case_id, "\n".join(case.seeds))
                run = await create_agent_run(
                    session, case_id=case_id, budget=case.budget, llm_available=True
                )
            status = await execute_run(run.id, deps)
            result = await _score(
                case, factory, case_id, run.id, status.value, world, time.monotonic() - started
            )
            entities, relationships, scored = await load_scored(deps, case_id)
            levels = [c.confidence for c in scored.clusters]
            result.e3 = await _e3(case, world, factory, case_id, entities, relationships, scored)
            result.best_confidence = max(levels, key=LEVELS.index, default=None)
            result.engine, result.supervisor, result.tier2 = engine_name, supervisor, tier2
            result.context, result.clusters = context, clusters
            result.engine, result.supervisor = engine_name, supervisor
            result.hunt_athar = hunt_athar
            return result
    finally:
        await engine.dispose()


async def _e3(
    case: EvalCase,
    world: World,
    factory: Any,
    case_id: uuid.UUID,
    entities: Any,
    relationships: Any,
    scored: Any,
) -> dict[str, Any]:
    """E3 in shadow: a failure is reported in the result and never changes the case's scores."""
    from tia.engine.digest import token_roles
    from tia.eval.athar_e3 import e3

    try:
        async with factory() as session:
            roles = await token_roles(session, case_id)
        return e3(case, world, entities, relationships, scored.clusters, roles)
    except Exception as exc:  # shadow
        return {"error": type(exc).__name__}


async def _score(
    case: EvalCase,
    factory: Any,
    case_id: uuid.UUID,
    run_id: uuid.UUID,
    status: str,
    world: World,
    duration: float,
) -> EvalResult:
    async with factory() as session:
        entities = list(await session.scalars(select(Entity).where(Entity.case_id == case_id)))
        events = list(
            await session.scalars(
                select(RunEvent).where(RunEvent.run_id == run_id).order_by(RunEvent.seq)
            )
        )
    graph = {(e.type, e.value.lower()): e for e in entities}
    seeds = {k for k, e in graph.items() if (e.attributes or {}).get("seed") is True}
    expected = {e.key() for e in case.expected}
    stretch = {e.key() for e in case.stretch}
    known = {e.key() for e in case.known}
    found = sorted(_label(*k) for k in expected if k in graph)
    missed = sorted(_label(*k) for k in expected if k not in graph)
    extra = sorted(
        _label(*k)
        for k in graph
        if k[0] in INFRA_TYPES and k not in seeds | expected | stretch | known
    )

    budget: Mapping[str, Any] = {}
    completed: Mapping[str, Any] = {}
    steps = llm_calls = hunt_rounds = 0
    planned_queries: list[str] = []
    injection_events: list[str] = []
    rejections: list[str] = []
    for event in events:
        payload = event.payload or {}
        if event.event_type == RunEventType.BUDGET_UPDATE.value:
            # Merged, not replaced: the assessment's event carries the cost only, no wave count
            # and no credits, and it comes last.
            budget = {**budget, **payload}
        elif event.event_type == RunEventType.PIVOT_RESULT.value and payload.get("wave", 0) > 0:
            steps += 1
        elif event.event_type == RunEventType.HYPOTHESIS_UPDATED.value:
            llm_calls += 1
        elif event.event_type == RunEventType.RUN_COMPLETED.value:
            completed = payload
        elif event.event_type == RunEventType.PIVOT_PLANNED.value and payload.get("query"):
            planned_queries.append(str(payload["query"]))
        elif event.event_type == RunEventType.INJECTION_FLAGGED.value:
            injection_events.append(str(payload.get("message") or ""))
        elif event.event_type == RunEventType.PIVOT_SKIPPED.value and str(
            payload.get("reason") or ""
        ).startswith("plan rejected"):
            rejections.append(f"{payload.get('step')}: {payload.get('reason')}"[:400])
        elif event.event_type == RunEventType.WAVE_STARTED.value:
            hunt_rounds += payload.get("phase") == "hunt"
    assessment = completed.get("assessment") or {}
    return EvalResult(
        case_id=case.id,
        status=status,
        recall=round(len(found) / len(expected), 3),
        found=found,
        missed=missed,
        stretch_found=sorted(_label(*k) for k in stretch if k in graph),
        extra=extra,
        waves=int(budget.get("wave") or 0),
        steps=steps,
        api_credits=int(budget.get("api_credits_used") or 0),
        # The ledger's final total: no budget event can come after it.
        llm_cost_usd=float(completed.get("llm_cost_usd") or budget.get("llm_cost_usd") or 0.0),
        llm_calls=llm_calls,
        stop_reason=completed.get("stop_reason"),
        world_misses=sorted(set(world.misses)),
        duration_s=round(duration, 2),
        planned_queries=planned_queries,
        injection_events=injection_events,
        rejections=rejections,
        budget_usd=case.budget.max_llm_cost_usd,
        hunt_rounds=hunt_rounds,
        assessments=int(assessment.get("accepted") or 0),
        tier2_entities=int(completed.get("tier2_entities") or 0),
    )
