"""Agent harness v2 on LangGraph (T2.17, ADR-0005):
`enrich → pivot_agent ⇄ execute → hunt_agent ⇄ execute → assess → memory → end`, and `hunt → pivot`
on new servers. Between them `router` picks the next node among the allowed ones (`agent_router`).

The graph is a library here: the nodes are our own async functions over `AgentSession`, so the
events, budgets, steering and gates are the same code as the v1 loop. What v2 adds is the
`pivot_agent` turn (read-only tools, progressive disclosure) and a durable position in the wave.

- `run_agent` selects this engine with `TIA_AGENT_ENGINE=langgraph`.
- `execute` runs one step per node, so a resume restarts at the step that was interrupted and
  never replays one that finished. Each node checks the analyst's controls before any side
  effect, which makes re-running an interrupted node safe.
- A pause is `RunPaused` raised out of the graph: the saver keeps the last finished node and
  `ainvoke(None, ...)` continues from it (the mapping proven in the T2.17.a spike), so a resume
  pays for no new plan. If the analyst gave guidance during the pause (hint, pin, exclusion),
  the plan is out of date and the wave is planned again, as in v1. The `runs` row stays the
  source of truth for the status and for `agent_state`.
- When the pivot agent stops, `hunt_agent` (T2.17.d, `tia.engine.hunt`) takes over if a cluster
  is confirmed and waves are left. A hunt round is a wave: the analyst's `max_waves` bounds
  pivots and hunts together. Its signatures run in `execute` like any query step; new servers
  send the run back to the pivot agent, otherwise the hunt refines until it stops.
- `router` is its own node so that a pause, or a paid supervisor call, can never replay a step.
  It reads the analyst's controls first, like every node. Nodes only say what happened (`point`).
- `assess` (T2.17.e) writes the assessments of the confirmed clusters, on what is left of the
  run's LLM budget. It is the T1.22 loop, same validator, same events. The investigation is over
  by then, so a failure there skips the assessment and the run still completes: the analyst can
  start one from the clusters panel.
- `memory` (T2.17.f, `tia.engine.memory`) closes the run: one call proposes lessons as drafts, from
  typed counts only. The same rule applies: a failure skips it and the run completes.
- The graph state holds control flow only: the wave, the validated steps left, their outcome
  lines. Never a digest, a prompt or source text. A thread is deleted when its run ends.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext
from typing import Any, TypedDict

import psycopg
import structlog
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.errors import NodeCancelledError
from langgraph.graph import END, START, StateGraph
from psycopg import sql
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.engine import make_url

from tia.assessment.service import (
    agent_clusters,
    load_scored,
)
from tia.contracts.events import RunEventType
from tia.db.models import Run
from tia.engine.agent import AgentSession, RunPaused, WaveView
from tia.engine.agent_router import (
    ASSESS,
    SUPERVISOR_TASK,
    RouteFacts,
    allowed_targets,
    code_route,
    stop_reason_after_route,
    supervise,
)
from tia.engine.agent_tools import (
    DEFAULT_MAX_TOOL_CALLS,
    ToolContext,
    ToolLoopResult,
    agent_skill_index,
    run_tool_loop,
)
from tia.engine.hunt import (
    HUNT_SCHEMA,
    HUNT_SOURCES,
    HuntBrief,
    HuntPlan,
    build_brief,
    hunt_targets,
    known_servers,
    signature_key,
    validate_hunt,
)
from tia.engine.hunt_athar import (
    FACET_FIELDS,
    HUNT_SCHEMA_V3,
    AtharHuntPlan,
    build_hunt,
    fallback_step,
    renumber,
)
from tia.engine.leads import guard_note
from tia.engine.memory import TASK as MEMORY_TASK
from tia.engine.memory import build_stats, propose_lessons, worth_asking
from tia.engine.planner import PLAN_SCHEMA, Plan, ValidatedPlan, ValidStep, validate_plan
from tia.engine.query import SHODAN_FIELDS, ZOOMEYE_AGENT_FIELDS
from tia.engine.steering import hints_block, load_steering
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.skills.lessons import approved_lessons
from tia.trust.spotlight import spotlight_untrusted

log = structlog.get_logger(__name__)

TASK = "pivot_agent"
HUNT_TASK = "hunt_agent"
SCHEMA = "langgraph"
# LangGraph counts supersteps and stops at 25 by default. The worst case is enrichment plus
# 10 waves (AgentBudget's ceiling) of one planning node, 10 steps and the router.
RECURSION_LIMIT = 200
# Run statuses that may still need their thread.
LIVE_STATUSES = ("queued", "running", "paused")


class GraphState(TypedDict):
    wave: int  # the wave to plan next, or the one `pending` belongs to
    pending: list[dict[str, Any]]  # `ValidStep.as_state()` of the steps of this wave
    cursor: int  # index of the next step in `pending`
    lines: list[str]  # outcome lines of this wave so far
    guidance: str  # `SteeringState.guidance()` the plan was made under
    route: str  # the node `router` chose
    route_note: str  # why, for the analyst, when it is not the obvious move
    point: str  # what just happened: a key of `agent_router.RAILS`
    phase: str  # "pivot" or "hunt": who planned `pending`
    hosts_before: int  # hosts of the case when the hunt round started
    entities_before: int  # `totals["new_entities"]` when the wave started
    searched: list[str]  # `signature_key` of what this run sent to the paid search
    dry_hunts: int  # hunt rounds in a row that found no new server (`ASSESS_AFTER_DRY_HUNTS`)


async def _tool_context(session: AgentSession, view: WaveView) -> ToolContext:
    async def consulted(pack: str, reference: str | None) -> None:
        await session.consulted(pack, reference)

    deps = session.deps
    return ToolContext(
        session_factory=deps.session_factory,
        case_id=session.case_id,
        skills=deps.skills,
        catalog_dir=deps.catalog_dir,
        sources=deps.sources,
        refs=view.digest.refs,
        on_skill=consulted,
        lessons=await approved_lessons(deps.session_factory),
    )


def _with_repair(user: str, repair_note: str | None, guard: str | None = None) -> str:
    """`guard` (T2.31.b): the stop guard's note about the open leads, built by code."""
    if repair_note:
        user = (
            f"{user}\n\nYour previous plan for this wave was rejected: "
            f"{repair_note} Return a corrected full plan."
        )
    return f"{user}\n\n{guard}" if guard else user


def _answer(session: AgentSession, result: ToolLoopResult) -> Any:
    """The JSON the turn ended with, or None when the tool limit stopped it."""
    if result.stopped == "budget":
        raise RunPaused(
            "LLM budget: no model fits what is left", session.state.as_dict(session.ledger)
        )
    if result.response is None or result.served_by is None:
        return None
    raw = result.response.parsed
    if raw is None and result.response.content:
        raw = json.loads(result.response.content)
    return raw


async def _plan_turn(
    session: AgentSession,
    prompt: Prompt,
    view: WaveView,
    wave: int,
    repair_note: str | None,
    guard: str | None = None,
) -> tuple[Plan, str] | None:
    """One `pivot_agent` turn: tools, then a plan. None when the tool limit stopped it.
    `guard`: the stop guard's note (T2.31.b), when the planner stopped with open leads."""
    budget, ledger = session.budget, session.ledger
    ctx = await _tool_context(session, view)
    # T1.35: the analyst's library entries that apply (written by the analyst, picked by code).
    library = await session.library_references()
    notes = "\n\n".join(p for p in (session.analyst_notes(view.steer), library) if p)
    system = prompt.render(
        {
            "max_steps": str(budget.max_steps_per_wave),
            "max_tool_calls": str(DEFAULT_MAX_TOOL_CALLS),
            "query_fields": ", ".join(sorted(SHODAN_FIELDS)),
            "credits_left": str(view.credits_left),
            "skill_index": agent_skill_index(ctx),
            "wave": str(wave),
            "max_waves": str(budget.max_waves),
            "llm_left": f"{ledger.remaining_usd:.4f}",
            "previous_wave": session.state.previous or "(first planned wave)",
            # Trusted (the authenticated analyst), so outside the spotlighted DATA block.
            "analyst_notes": notes,
            # Domain names and hashes are attacker-chosen strings even when validated.
            "digest": session.planner_data(view),
        }
    )
    result = await run_tool_loop(
        router=session.router,
        task=TASK,
        prompt=prompt,
        system=system,
        user=_with_repair(
            "Plan the next wave. Answer with the JSON plan only.", repair_note, guard
        ),
        ctx=ctx,
        ledger=ledger,
        response_schema=PLAN_SCHEMA,
        final_answer=True,
        # The library is analyst methodology: the egress policy keeps the call on Mistral.
        base_data_classes=frozenset(
            {DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA}
            | ({DataClass.ANALYST_METHODOLOGY} if library else set())
        ),
    )
    raw = _answer(session, result)
    if raw is None or result.served_by is None:
        return None
    return Plan.model_validate(raw), result.served_by


async def _hunt_turn(
    session: AgentSession,
    prompt: Prompt,
    view: WaveView,
    brief: HuntBrief,
    wave: int,
    repair_note: str | None,
) -> tuple[HuntPlan | AtharHuntPlan, str] | None:
    """One `hunt_agent` turn: tools, then signatures. None when the tool limit stopped it.
    With `hunt_athar` (v3, T2.25.f) the answer is Athar conditions, built by `build_hunt`."""
    budget, ledger = session.budget, session.ledger
    ctx = await _tool_context(session, view)
    zoomeye = "zoomeye" in hunt_sources(session)
    athar = session.deps.hunt_athar
    system = prompt.render(
        {
            **({"facets": ", ".join(FACET_FIELDS)} if athar else {}),
            "max_steps": str(budget.max_steps_per_wave),
            "max_tool_calls": str(DEFAULT_MAX_TOOL_CALLS),
            "query_fields": ", ".join(sorted(SHODAN_FIELDS)),
            # T2.23.c (hunt_agent@v2): ZoomEye signatures, when its key is set.
            "zoomeye_status": (
                "available" if zoomeye else "not available in this run: use `shodan` only"
            ),
            "zoomeye_fields": ", ".join(ZOOMEYE_AGENT_FIELDS),
            "credits_left": str(view.credits_left),
            "skill_index": agent_skill_index(ctx),
            "wave": str(wave),
            "max_waves": str(budget.max_waves),
            "llm_left": f"{ledger.remaining_usd:.4f}",
            "previous_wave": session.state.previous or "(no signature tried yet)",
            "analyst_notes": hints_block(view.steer),
            "brief": spotlight_untrusted(brief.text, max_len=40_000, label="DATA"),
        }
    )
    result = await run_tool_loop(
        router=session.router,
        task=HUNT_TASK,
        prompt=prompt,
        system=system,
        user=_with_repair("Propose the next signatures. Answer with the JSON only.", repair_note),
        ctx=ctx,
        ledger=ledger,
        response_schema=HUNT_SCHEMA_V3 if athar else HUNT_SCHEMA,
        final_answer=True,
    )
    raw = _answer(session, result)
    if raw is None or result.served_by is None:
        return None
    if athar:
        return AtharHuntPlan.model_validate(raw), result.served_by
    return HuntPlan.model_validate(raw), result.served_by


# T2.23.c: `hunt_agent@v2` adds ZoomEye signatures. A run without a ZoomEye key keeps v1, the
# version the Shodan-only hunt was judged on: live A/B 2026-11-29 on synthetic-hunt-signature,
# v2 recall 1.00 in 3 of 6 runs, v1 in 2 of 3 the same day (4 of 5 before), so v2 does not
# replace it there until the analyst decides (review queue #70).
HUNT_PROMPT_SHODAN_ONLY = 1


# T2.25.f: `hunt_agent@v3` (Athar conditions, engine chosen by code), behind `hunt_athar`.
HUNT_PROMPT_ATHAR = 3
HUNT_PROMPT_NATIVE = 2


def hunt_prompt_version(session: AgentSession) -> int:
    """The hunt prompt for this run: v3 with `hunt_athar`; else v2 when ZoomEye is available,
    v1 otherwise."""
    if session.deps.hunt_athar:
        return HUNT_PROMPT_ATHAR
    return HUNT_PROMPT_NATIVE if "zoomeye" in hunt_sources(session) else HUNT_PROMPT_SHODAN_ONLY


def hunt_sources(session: AgentSession) -> tuple[str, ...]:
    """The sources a hunt may sign on this run (T2.23.c), in `HUNT_SOURCES` order."""
    return tuple(s for s in HUNT_SOURCES if session.available.get(s, False))


async def _route_facts(session: AgentSession, state: GraphState) -> RouteFacts:
    deps, budget, agent = session.deps, session.budget, session.state
    point = state["point"]
    to_hunt = 0
    if hunt_sources(session):
        to_hunt = len(
            await hunt_targets(deps.session_factory, session.case_id, session.specs, deps.scoring)
        )
    _, _, scored = await load_scored(deps, session.case_id)
    to_assess = await agent_clusters(deps, session.case_id, session.run_id, scored)
    new_hosts = 0
    dry = int(state.get("dry_hunts") or 0)  # absent from a thread paused before it existed
    if point == "hunt_wave":
        found = await known_servers(deps.session_factory, session.case_id)
        new_hosts = max(0, found - state["hosts_before"])
        dry = dry + 1 if new_hosts == 0 else 0
    return RouteFacts(
        point=point,
        waves_left=max(0, budget.max_waves - state["wave"] + 1),
        new_entities=agent.totals["new_entities"] - state["entities_before"],
        new_hosts=new_hosts,
        dry_hunt_rounds=dry,
        credits_left=budget.max_api_credits - agent.credits_used,
        llm_left_usd=round(session.ledger.remaining_usd, 4),
        clusters_to_hunt=to_hunt,
        clusters_to_assess=len(to_assess),
    )


def build_graph(session: AgentSession, prompt: Prompt, hunt_prompt: Prompt) -> Any:
    agent = session.state

    async def enrich(state: GraphState) -> dict[str, Any]:
        seeds = await session.seeds()
        if agent.wave == 0:  # also the entry of a resume that has no graph checkpoint
            await session.enrich(seeds)
        return {"cursor": 0}

    async def pivot_agent(state: GraphState) -> dict[str, Any]:
        wave = state["wave"]
        if wave > session.budget.max_waves:
            agent.stop_reason = f"reached the wave limit ({session.budget.max_waves})"
            return {"pending": [], "point": "pivot_stopped"}
        if (reserved := session.assessment_reserve_reached(assessing=True)) is not None:
            agent.stop_reason = reserved  # this engine always ends with `assess`
            return {"pending": [], "point": "pivot_stopped"}
        view = await session.begin_wave(wave, note=state["route_note"])
        planned: tuple[Plan, str] | None = None
        validated: ValidatedPlan | None = None
        with session.planner_errors():
            # Same repair rule as v1 (T2.18.d): one more turn when a native query fails to parse.
            repair_note: str | None = None
            for attempt in (0, 1):
                planned = await _plan_turn(session, prompt, view, wave, repair_note)
                if planned is None:
                    break
                validated = validate_plan(
                    planned[0],
                    view.digest,
                    wave=wave,
                    max_steps=session.budget.max_steps_per_wave,
                    query_available=session.available.get("shodan", False),
                    ran_queries=agent.queried,
                )
                if validated.parse_errors and attempt == 0 and session.deps.planner_query_repair:
                    await session.emit_rejected(validated.rejected, wave)
                    repair_note = "; ".join(validated.parse_errors)[:400]
                    continue
                break
        if planned is None or validated is None:
            agent.stop_reason = "no plan this wave (tool call limit reached)"
            return {"pending": [], "point": "pivot_stopped"}
        plan, served_by = planned
        await session.publish_plan(plan, served_by, validated.rejected, wave)
        # T2.31.b, shared with v1: the planner stops with leads still open, so one more turn,
        # once per run, lists them. A turn that fails leaves its stop as it was.
        if (plan.stop or not validated.steps) and (offered := await session.stop_guard(view, wave)):
            again: tuple[Plan, str] | None = None
            failure: Exception | None = None
            try:
                again = await _plan_turn(session, prompt, view, wave, None, guard_note(offered))
            except (LLMError, ValidationError, ValueError, RunPaused) as exc:
                failure = exc  # RunPaused here is the turn's own budget stop, not the analyst's
            if again is None:
                await session.guard_unanswered(wave, failure)
            else:
                plan, served_by = again
                validated = validate_plan(
                    plan,
                    view.digest,
                    wave=wave,
                    max_steps=session.budget.max_steps_per_wave,
                    query_available=session.available.get("shodan", False),
                    ran_queries=agent.queried,
                )
                session.guard_outcome(offered, plan, validated.steps)
                await session.publish_plan(plan, served_by, validated.rejected, wave)
        if plan.stop or not validated.steps:
            agent.stop_reason = plan.stop_reason or "no valid step proposed"
            return {
                "pending": [],
                "point": "pivot_stopped",
                "wave": wave + 1,
                "guidance": view.steer.guidance(),  # a pause in `router` compares it
            }
        # Rule-chosen decisive pivots first (shared with v1). Here only within a plan: a stop
        # stays a stop, the router owns what comes next.
        steps, _ = await session.decisive_first(
            validated.steps, view.digest, wave, session.budget.max_steps_per_wave
        )
        session.note_repeats(validated.rejected, wave)  # ADR-0018: the journal, at context 6
        return {
            "pending": [s.as_state() for s in steps],
            "cursor": 0,
            "lines": session.repeat_lines(validated.rejected),
            "guidance": view.steer.guidance(),
            "phase": "pivot",
            "entities_before": agent.totals["new_entities"],
        }

    async def hunt_agent(state: GraphState) -> dict[str, Any]:
        """Silent when there is nothing to hunt: the pivot agent's stop stands."""
        wave, done = state["wave"], {"pending": [], "point": "hunt_stopped"}
        if wave > session.budget.max_waves:
            return done
        deps = session.deps
        sources = hunt_sources(session)
        if not sources:
            return done
        targets = await hunt_targets(
            deps.session_factory, session.case_id, session.specs, deps.scoring
        )
        if not targets:
            return done
        if (reserved := session.assessment_reserve_reached(assessing=True)) is not None:
            agent.stop_reason = agent.stop_reason or reserved
            return done
        view = await session.begin_wave(wave, hunting=True, note=state["route_note"])
        brief = build_brief(targets, view.digest, sources, athar=deps.hunt_athar)
        if brief is None:  # the analyst excluded them all
            agent.stop_reason = agent.stop_reason or "no fingerprint left to hunt"
            return done
        planned: tuple[HuntPlan | AtharHuntPlan, str] | None = None
        validated: ValidatedPlan | None = None
        with session.planner_errors():
            repair_note: str | None = None
            for attempt in (0, 1):
                planned = await _hunt_turn(session, hunt_prompt, view, brief, wave, repair_note)
                if planned is None:
                    break
                validated = _validate_hunt_answer(
                    planned[0], view, brief, wave, state["searched"], sources
                )
                if validated.parse_errors and attempt == 0 and deps.planner_query_repair:
                    await session.emit_rejected(validated.rejected, wave)
                    repair_note = "; ".join(validated.parse_errors)[:400]
                    continue
                break
        if planned is None or validated is None:
            agent.stop_reason = "no signature this wave (tool call limit reached)"
            return done
        await session.publish_plan(validated.plan, planned[1], validated.rejected, wave)
        if validated.plan.stop or not validated.steps:
            agent.stop_reason = validated.plan.stop_reason or "no valid signature proposed"
            return {**done, "guidance": view.steer.guidance()}
        return {
            "pending": [s.as_state() for s in validated.steps],
            "cursor": 0,
            "lines": [],
            "guidance": view.steer.guidance(),
            "phase": "hunt",
            "entities_before": agent.totals["new_entities"],
            "hosts_before": await known_servers(deps.session_factory, session.case_id),
            "searched": [
                *state["searched"],
                *(signature_key(s.query) for s in validated.steps if s.hunt_mode == "search"),
            ],
        }

    def _validate_hunt_answer(
        answer: HuntPlan | AtharHuntPlan,
        view: WaveView,
        brief: HuntBrief,
        wave: int,
        searched: list[str],
        sources: tuple[str, ...],
    ) -> ValidatedPlan:
        """A v2 answer as it is; a v3 one built by code first (`build_hunt`), its step ids kept
        on the model's own signature numbers."""
        common = {
            "wave": wave,
            "max_steps": session.budget.max_steps_per_wave,
            "searched": searched,
            "sources": sources,
        }
        if isinstance(answer, HuntPlan):
            return validate_hunt(answer, view.digest, brief, **common)  # type: ignore[arg-type]
        built = build_hunt(
            answer,
            view.digest,
            brief,
            wave=wave,
            sources=sources,
            credits_left=view.credits_left,
            searched=searched,
            shodan_empty=session.shodan_empty,
        )
        # the recall check (at most one) does not take a signature's slot
        with_check = {**common, "max_steps": session.budget.max_steps_per_wave + built.checks}
        validated = validate_hunt(
            built.plan,
            view.digest,
            brief,
            athar_built=True,
            **with_check,  # type: ignore[arg-type]
        )
        fallbacks = {str(b.index): b.fallback for b in built.built if b.fallback is not None}
        for step in validated.steps:
            step.step_id = renumber(step.step_id, built.kept)
            query = step.query
            if step.hunt_mode == "search" and query is not None and query.source == "shodan":
                step.fallback = fallbacks.get(step.step_id.rpartition("S")[2])
        validated.rejected = built.rejected + [
            (renumber(step_id, built.kept), reason) for step_id, reason in validated.rejected
        ]
        validated.parse_errors = built.parse_errors + validated.parse_errors
        return validated

    async def execute(state: GraphState) -> dict[str, Any]:
        wave, cursor = state["wave"], state["cursor"]
        step = ValidStep.from_state(state["pending"][cursor])
        second = fallback_step(step)
        before = await known_servers(session.deps.session_factory, session.case_id) if second else 0
        line = await session.run_step(step, wave)
        lines = state["lines"] if line is None else [*state["lines"], line]
        searched = state["searched"]
        if second is not None:
            # T2.25.f: the Shodan search added no host: code runs the same signature on ZoomEye,
            # the second scanner, in this wave (the model never has to propose it again)
            after = await known_servers(session.deps.session_factory, session.case_id)
            if after == before:
                extra = await session.run_step(second, wave)
                lines = lines if extra is None else [*lines, extra]
                if second.query is not None:
                    searched = [*searched, signature_key(second.query)]
        if cursor + 1 < len(state["pending"]):
            return {"cursor": cursor + 1, "lines": lines, "searched": searched}
        await session.end_wave(lines)
        point = f"{state['phase']}_wave"
        return {
            "pending": [],
            "cursor": 0,
            "lines": [],
            "wave": wave + 1,
            "point": point,
            "searched": searched,
        }

    async def router(state: GraphState) -> dict[str, Any]:
        wave_ended = state["point"].endswith("_wave")
        if wave_ended and state["wave"] <= session.budget.max_waves:
            agent.wave = state["wave"]  # a pause here resumes at the next wave
        await session.checkpoint()
        facts = await _route_facts(session, state)
        if wave_ended and facts.waves_left == 0:
            agent.stop_reason = f"reached the wave limit ({session.budget.max_waves})"
        options = allowed_targets(facts)
        target, note = code_route(facts, options)
        # Only a rule of the code router ends the hunt with a note (dry hunt rounds).
        ruled_stop = note if target == ASSESS else ""
        if session.deps.agent_supervisor and len(options) > 1:
            supervisor = session.prompts.load(SUPERVISOR_TASK)
            picked = await supervise(
                session.router, supervisor, facts, options, target, session.ledger
            )
            if picked is not None and picked != target:
                target, note, ruled_stop = picked, "chosen by the supervisor", ""
                if target == ASSESS:
                    agent.stop_reason = "the supervisor ended the investigation"
        agent.stop_reason = stop_reason_after_route(agent.stop_reason, target, ruled_stop)
        return {"route": target, "route_note": note, "dry_hunts": facts.dry_hunt_rounds}

    async def assess(state: GraphState) -> dict[str, Any]:
        await session.assess_clusters()  # shared with v1 (AgentSession)
        return {"route": "memory"}

    async def memory(state: GraphState) -> dict[str, Any]:
        deps, done = session.deps, {"route": END}
        if not deps.agent_memory:
            return done
        await session.checkpoint()
        stats = await build_stats(deps, session.case_id, session.run_id, session.specs)
        if not await worth_asking(deps, session.run_id, stats):
            return done
        await session.events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": agent.wave,
                "mode": "agentic",
                "phase": "memory",
                "message": "Looking for lessons to propose",
            },
        )
        try:
            stored, refused = await propose_lessons(
                session.router,
                session.prompts.load(MEMORY_TASK),
                deps,
                case_id=session.case_id,
                run_id=session.run_id,
                stats=stats,
                specs=session.specs,
                ledger=session.ledger,
            )
        except LLMError as exc:
            await session.events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "reason": "lessons not proposed",
                    "message": f"Lessons not proposed ({type(exc).__name__})",
                },
            )
            return done
        for reason in refused:  # our own text: `check_lesson` never echoes the model
            await session.events.emit(
                RunEventType.PIVOT_SKIPPED,
                {"reason": f"lesson refused: {reason}", "message": f"Lesson refused: {reason}"},
            )
        await session.report_budget()
        agent.lessons = {"proposed": stored, "refused": len(refused)}
        return done

    def next_node(state: GraphState) -> str:
        return "execute" if state["pending"] else "router"

    def chosen(state: GraphState) -> str:
        return state["route"]

    builder = StateGraph(GraphState)
    builder.add_node("enrich", enrich)
    builder.add_node("pivot_agent", pivot_agent)
    builder.add_node("hunt_agent", hunt_agent)
    builder.add_node("execute", execute)
    builder.add_node("router", router)
    builder.add_node("assess", assess)
    builder.add_node("memory", memory)
    builder.add_edge(START, "enrich")
    builder.add_edge("enrich", "pivot_agent")
    builder.add_conditional_edges("pivot_agent", next_node, ["execute", "router"])
    builder.add_conditional_edges("hunt_agent", next_node, ["execute", "router"])
    builder.add_conditional_edges("execute", next_node, ["execute", "router"])
    builder.add_conditional_edges("router", chosen, ["pivot_agent", "hunt_agent", "assess"])
    builder.add_edge("assess", "memory")
    builder.add_edge("memory", END)
    return builder


def _saver(session: AgentSession) -> AbstractAsyncContextManager[Any]:
    opener = session.deps.agent_checkpointer
    return opener() if opener is not None else nullcontext(InMemorySaver())


async def _forget(saver: Any, thread_id: str) -> None:
    """The run is over: nothing of it stays in the graph tables. A failure here must not
    replace the run's own outcome; the next `postgres_checkpointer` open purges the thread."""
    try:
        await saver.adelete_thread(thread_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("agent_graph.thread_not_deleted", error=type(exc).__name__)


async def drive_graph(session: AgentSession) -> dict[str, Any]:
    state = session.state
    prompt = session.planner_prompt(TASK)
    hunt_prompt = session.prompts.load(HUNT_TASK, hunt_prompt_version(session))
    thread_id = str(session.run_id)
    config: Any = {"configurable": {"thread_id": thread_id}, "recursion_limit": RECURSION_LIMIT}
    async with _saver(session) as saver:
        app = build_graph(session, prompt, hunt_prompt).compile(checkpointer=saver)
        snapshot = await app.aget_state(config)
        if state.wave > 0:
            await session.announce_resume()
        steer = await load_steering(session.deps.session_factory, session.run_id)
        carry_on = bool(snapshot.next) and snapshot.values.get("guidance") == steer.guidance()
        fresh: GraphState = {
            "wave": max(state.wave, 1),
            "pending": [],
            "cursor": 0,
            "lines": [],
            "guidance": "",
            "route": "pivot_agent",
            "route_note": "",
            "point": "",
            "phase": "pivot",
            "hosts_before": 0,
            "entities_before": 0,
            "searched": [],
            "dry_hunts": 0,
        }
        try:
            await app.ainvoke(None if carry_on else fresh, config)
        except RunPaused:
            raise  # keep the thread: the resume continues from it
        except NodeCancelledError as exc:
            # LangGraph turns a cancelled node into an Exception, which would fail the run: the
            # engine must see the cancellation, to pause the run with its state (`_interrupted`).
            raise asyncio.CancelledError from exc
        except Exception:
            await _forget(saver, thread_id)
            raise
        await _forget(saver, thread_id)
    await session.record_open_leads()  # T2.31.b, shared with v1
    return session.summary()


# --- Postgres saver (ADR-0005 decision 5) -------------------------------------------------------

_setup_lock = asyncio.Lock()
_setup_done: set[str] = set()


def graph_dsn(database_url: str) -> tuple[str, str]:
    """(plain DSN, DSN whose search path is the graph's own schema) from the SQLAlchemy URL.
    The saver has no schema parameter (T2.17.a), so the schema comes from the connection."""
    url = make_url(database_url).set(drivername="postgresql")
    plain = url.render_as_string(hide_password=False)
    own = url.update_query_dict({"options": f"-csearch_path={SCHEMA}"})
    return plain, own.render_as_string(hide_password=False)


async def _purge_finished_threads(saver: Any, session_factory: Any) -> int:
    """Threads whose run ended elsewhere (Stop on a paused run, case deleted, killed worker)."""
    async with saver.lock:
        rows = await saver.conn.execute("SELECT DISTINCT thread_id FROM checkpoints")
        threads = {str(row["thread_id"]) for row in await rows.fetchall()}
    if not threads:
        return 0
    async with session_factory() as session:
        live = {
            str(run_id)
            for run_id in await session.scalars(
                select(Run.id).where(
                    Run.id.in_([uuid.UUID(t) for t in threads]), Run.status.in_(LIVE_STATUSES)
                )
            )
        }
    for thread_id in threads - live:
        await saver.adelete_thread(thread_id)
    return len(threads - live)


def postgres_checkpointer(
    database_url: str, session_factory: Any
) -> Callable[[], AbstractAsyncContextManager[Any]]:
    """Opens the saver for one run, on its own connection, in the `langgraph` schema."""
    plain, own = graph_dsn(database_url)

    @asynccontextmanager
    async def opener() -> AsyncIterator[AsyncPostgresSaver]:
        async with AsyncPostgresSaver.from_conn_string(own) as saver:
            async with _setup_lock:  # setup() is a migration: never run it concurrently
                if own not in _setup_done:
                    async with await psycopg.AsyncConnection.connect(
                        plain, autocommit=True
                    ) as admin:
                        # psycopg's composition quotes the identifier; SCHEMA is a constant.
                        # nosemgrep  (semgrep sqlalchemy-execute-raw-query: see the line above)
                        await admin.execute(
                            sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(SCHEMA))
                        )
                    await saver.setup()
                    _setup_done.add(own)
            await _purge_finished_threads(saver, session_factory)
            yield saver

    return opener
