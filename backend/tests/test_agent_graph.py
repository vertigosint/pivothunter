"""LangGraph harness (T2.17.c, ADR-0005): what only the v2 engine does.

Parity with v1 is proven elsewhere: every test of `test_agent.py` and `test_steering.py` runs on
both engines. Here: the tool turn, the durable position in a wave, the graph state's content,
the thread lifecycle, and the real Postgres saver (skipped without TIA_SPIKE_POSTGRES_DSN).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from typing import Any

import pytest
from httpx import AsyncClient

if sys.platform == "win32":  # host dev only: psycopg async needs a selector loop (Linux CI is fine)
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from tests.conftest import login
from tests.test_agent import REPO_ROOT, ScriptedPlanner, agent_deps, plan, start, transform
from tests.test_runs import seed
from tests.test_steering import events_of, refs_with_option, steer
from tia.contracts.llm import LLMRequest, LLMResponse
from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.models import Run, RunSteering
from tia.engine.agent import AgentBudget
from tia.engine.agent_graph import RECURSION_LIMIT, graph_dsn, postgres_checkpointer
from tia.engine.planner import ValidStep
from tia.engine.query import Clause, CompositeQuery
from tia.engine.runs import RunStatus, execute_run
from tia.llm.prompts import PromptLoader

CERT = "crtsh.cert_fingerprint"
STOP = [lambda d: plan([], stop=True, reason="done")]


class AgentPlanner(ScriptedPlanner):
    """A script step returns a plan, or an LLMResponse (a tool-calling turn)."""

    def __init__(self, script: list[Any], cost: float = 0.0005) -> None:
        super().__init__(script, cost)
        self.requests: list[LLMRequest] = []
        self.before_call: Any = None

    async def complete(self, req: LLMRequest) -> LLMResponse:
        self.requests.append(req)
        if self.before_call is not None:
            await self.before_call(self.calls)
        system = str(req.messages[0]["content"])
        self.prompts.append(system)
        step = self.script[min(self.calls, len(self.script) - 1)](system)
        self.calls += 1
        if isinstance(step, LLMResponse):
            return step
        return LLMResponse(
            content=json.dumps(step),
            parsed=step,
            cost_usd=self.cost,
            usage={"input_tokens": 1000, "output_tokens": 200},
        )


def tools(*calls: tuple[str, dict[str, Any]]) -> Any:
    return lambda d: LLMResponse(
        tool_calls=[
            {"id": f"c{i}", "name": name, "arguments": args} for i, (name, args) in enumerate(calls)
        ],
        cost_usd=0.0001,
        usage={"input_tokens": 100, "output_tokens": 10},
    )


def graph_deps(app: Any, factory: Any, planner: ScriptedPlanner) -> Any:
    deps = agent_deps(app, factory, planner)
    deps.agent_engine = "langgraph"
    return deps


async def add_steering(factory: Any, run_id: uuid.UUID, action: str, **payload: Any) -> None:
    async with factory() as session:
        session.add(RunSteering(run_id=run_id, action=action, payload=payload))
        await session.commit()


async def thread(deps: Any, run_id: uuid.UUID) -> Any:
    async with deps.agent_checkpointer() as saver:
        return await saver.aget_tuple({"configurable": {"thread_id": str(run_id)}})


async def test_agent_reads_with_tools_then_plans(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    planner = AgentPlanner(
        [
            tools(
                ("consult_skill", {"pack": "source-shodan", "reference": "syntax"}),
                ("entity_details", {"entity_id": "E1"}),
            ),
            lambda d: plan([transform(CERT, refs_with_option(d, CERT, 1)[0])]),
            lambda d: plan([], stop=True, reason="answered"),
        ]
    )
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    consulted = [e[2] for e in events if e[1] == "skill_consulted"]
    assert [(c["pack"], c["reference"]) for c in consulted] == [("source-shodan", "syntax")]
    assert any(e[1] == "pivot_result" and e[2].get("wave") == 1 for e in events)
    assert events[-1][1] == "run_completed" and events[-1][2]["stop_reason"] == "answered"

    first, after_tools = planner.requests[0], planner.requests[1]
    assert first.task_type == "pivot_agent" and first.tools and first.response_schema
    tool_messages = [m for m in after_tools.messages if m["role"] == "tool"]
    assert len(tool_messages) == 2
    assert all("DATA" in str(m["content"]) for m in tool_messages)  # spotlighted
    assert '"type": "domain"' in str(tool_messages[1]["content"])
    # Progressive disclosure: the prompt has the pack index, never a pack's body.
    assert "- source-shodan:" in planner.prompts[0]
    assert "Full cheat sheet" not in planner.prompts[0]


async def test_a_failed_tool_read_is_not_reported_as_consulted(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = AgentPlanner([tools(("consult_skill", {"pack": "no-such-pack"})), *STOP])
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert not [e for e in await events_of(client, run_id) if e[1] == "skill_consulted"]


async def test_tool_limit_means_no_plan_this_wave(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    planner = AgentPlanner([tools(("transform_catalog", {}))])  # never answers with a plan
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert "tool call limit" in events[-1][2]["stop_reason"]
    assert planner.calls == 9 and not [
        e for e in events if e[1] == "pivot_planned" and e[2]["wave"]
    ]


async def test_at_the_tool_limit_the_agent_still_gets_to_plan(
    client: AsyncClient, memory_app: Any
) -> None:
    """Live 2026-11-06: a model read until the limit and the wave was lost. It now gets one
    last call, and no tool runs in it."""
    app, factory = memory_app
    reader = tools(("transform_catalog", {}))
    planner = AgentPlanner(
        [
            *[reader] * 8,
            lambda d: plan([transform(CERT, refs_with_option(d, CERT, 1)[0])]),
            lambda d: plan([], stop=True, reason="answered"),
        ]
    )
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert any(e[1] == "pivot_result" and e[2].get("wave") == 1 for e in events)
    assert events[-1][2]["stop_reason"] == "answered"
    last = planner.requests[8].messages
    assert last[-1]["role"] == "user" and "Tool limit reached" in str(last[-1]["content"])
    assert sum(m["role"] == "tool" for m in last) == 8


async def test_no_affordable_model_pauses_before_any_call(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = AgentPlanner(STOP)
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_llm_cost_usd=0.0001)
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    events = await events_of(client, run_id)
    assert events[-1][1] == "run_paused" and "LLM budget" in events[-1][2]["reason"]
    assert planner.calls == 0


async def test_resume_continues_the_wave_without_replaying_a_finished_step(
    client: AsyncClient, memory_app: Any
) -> None:
    """Pause lands between two steps: the second runs on resume, the first never runs twice,
    and no new plan is paid for."""
    app, factory = memory_app
    planner = AgentPlanner(
        [
            lambda d: plan([transform(CERT, ref) for ref in refs_with_option(d, CERT, 2)]),
            lambda d: plan([], stop=True, reason="answered"),
        ]
    )
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_waves=2)
    crtsh = deps.sources["crtsh"]
    original, executed = crtsh.fetch, []

    async def fetch(q: SourceQuery) -> SourceResult:
        if q.params.get("op") == "cert":
            executed.append(q.params["entity_value"])
            if len(executed) == 1:
                await add_steering(factory, run_id, "pause")
        return await original(q)

    crtsh.fetch = fetch

    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    assert len(executed) == 1
    saved = await thread(deps, run_id)
    assert saved is not None  # the pause keeps the thread
    assert {k for k in saved.checkpoint["channel_values"] if ":" not in k} <= {
        "wave",
        "pending",
        "cursor",
        "lines",
        "guidance",
        "route",
        "route_note",
        "point",
        "phase",
        "hosts_before",
        "entities_before",
        "searched",
        "dry_hunts",
    }
    assert "digest" not in json.dumps(saved.checkpoint["channel_values"], default=str)

    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert len(executed) == 2 and len(set(executed)) == 2
    assert planner.calls == 2  # the plan, then the stop: the wave was not planned again
    assert await thread(deps, run_id) is None  # nothing of the run stays in the graph tables


@pytest.mark.parametrize(
    ("action", "payload"),
    [("hint", {"text": "look at the mail servers"}), ("exclude", {"value": "example.net"})],
)
async def test_guidance_during_a_pause_replans_the_wave(
    client: AsyncClient, memory_app: Any, action: str, payload: dict[str, Any]
) -> None:
    app, factory = memory_app
    planner = AgentPlanner(
        [
            lambda d: plan([transform(CERT, refs_with_option(d, CERT, 1)[0])]),
            lambda d: plan([], stop=True, reason="answered"),
        ]
    )
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    async def press_pause(call: int) -> None:
        if call == 0:
            await add_steering(factory, run_id, "pause")

    planner.before_call = press_pause
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    assert (await steer(client, h, run_id, action=action, **payload)).status_code == 202
    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert planner.calls == 2
    assert not any(
        e[1] == "pivot_result" and e[2].get("wave") for e in await events_of(client, run_id)
    )
    if action == "hint":
        assert "look at the mail servers" in planner.prompts[1]


async def test_failed_and_stopped_runs_leave_no_thread(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = AgentPlanner([lambda d: plan([transform(CERT, refs_with_option(d, CERT, 1)[0])])])
    deps = graph_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    async def press_stop(call: int) -> None:
        async with factory() as session:
            run = await session.get(Run, run_id)
            run.checkpoints = {**(run.checkpoints or {}), "stop_requested": True}
            await session.commit()

    planner.before_call = press_stop
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert events[-1][2].get("stopped") is True
    assert await thread(deps, run_id) is None

    other = AgentPlanner(STOP)
    deps = graph_deps(app, factory, other)
    case_id, _ = await seed(client, h, "example.org")
    run_id = await start(client, h, case_id)

    def boom(_: Any) -> list[tuple[uuid.UUID, str]]:
        raise RuntimeError("lost the database")

    async def fail(call: int) -> None:
        boom(call)

    other.before_call = fail
    assert await execute_run(run_id, deps) is RunStatus.FAILED
    assert await thread(deps, run_id) is None


def test_graph_can_reach_the_largest_budget() -> None:
    ceiling = AgentBudget(max_waves=10, max_steps_per_wave=10)
    # enrichment, then per wave the planning node, its steps and the router, then the end
    worst = 1 + ceiling.max_waves * (1 + ceiling.max_steps_per_wave + 1) + 3
    assert worst < RECURSION_LIMIT


def test_prompt_stays_short_and_renders() -> None:
    prompt = PromptLoader(REPO_ROOT / "prompts").load("pivot_agent")
    assert len(prompt.text.splitlines()) <= 60  # ADR-0005 decision 6
    for marker in ("$skill_index", "$digest", "$analyst_notes", "$max_tool_calls"):
        assert marker in prompt.text


def test_step_survives_the_checkpoint() -> None:
    entity = uuid.uuid4()
    query = CompositeQuery(
        clauses=[
            Clause(field="ssl.cert.subject.cn", op="eq", entity_id=entity),
            Clause(field="port", op="neq", value="22"),
        ]
    )
    step = ValidStep(
        "W1S1",
        "query",
        "same CN",
        "high",
        entity_id=entity,
        query=query,
        origins=[{"field": "port", "op": "neq", "origin": "planner"}],
    )
    saved = json.loads(json.dumps(step.as_state()))
    assert ValidStep.from_state(saved) == step
    plain = ValidStep("W1S2", "transform", "r", "low", transform_id=CERT, entity_id=entity)
    assert ValidStep.from_state(json.loads(json.dumps(plain.as_state()))) == plain


def test_graph_dsn_uses_its_own_schema() -> None:
    plain, own = graph_dsn("postgresql+asyncpg://tia:s3cret@postgres:5432/tia")
    assert plain == "postgresql://tia:s3cret@postgres:5432/tia"
    assert own.startswith(plain + "?options=") and "search_path" in own and "langgraph" in own


@pytest.mark.skipif(
    not os.environ.get("TIA_SPIKE_POSTGRES_DSN"),
    reason="needs a throwaway Postgres: set TIA_SPIKE_POSTGRES_DSN",
)
async def test_pause_and_resume_on_the_real_saver(client: AsyncClient, memory_app: Any) -> None:
    """The saver on Postgres, the runs in the test database: own schema, a thread that survives
    the end of the worker's connection, and the purge of threads whose run ended elsewhere."""
    import psycopg

    dsn = os.environ["TIA_SPIKE_POSTGRES_DSN"]
    app, factory = memory_app

    def script() -> list[Any]:
        return [
            lambda d: plan([transform(CERT, ref) for ref in refs_with_option(d, CERT, 2)]),
            lambda d: plan([], stop=True, reason="answered"),
        ]

    planner = AgentPlanner(script())
    deps = graph_deps(app, factory, planner)
    deps.agent_checkpointer = postgres_checkpointer(dsn, factory)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_waves=2)
    crtsh = deps.sources["crtsh"]
    original = crtsh.fetch

    async def fetch(q: SourceQuery) -> SourceResult:
        if q.params.get("op") == "cert":
            await add_steering(factory, run_id, "pause")
        return await original(q)

    crtsh.fetch = fetch
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    assert await thread(deps, run_id) is not None
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin:
        rows = await admin.execute(
            "SELECT table_schema FROM information_schema.tables WHERE table_name = 'checkpoints'"
        )
        assert {row[0] for row in await rows.fetchall()} == {"langgraph"}

    crtsh.fetch = original
    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert planner.calls == 2
    assert await thread(deps, run_id) is None

    # A paused run closed by the API (Stop): the next open purges its thread.
    second = AgentPlanner(script())
    deps2 = graph_deps(app, factory, second)
    deps2.agent_checkpointer = deps.agent_checkpointer
    case_id, _ = await seed(client, h, "example.org")
    run_id = await start(client, h, case_id, max_waves=2)
    crtsh2 = deps2.sources["crtsh"]
    original2 = crtsh2.fetch

    async def fetch2(q: SourceQuery) -> SourceResult:
        if q.params.get("op") == "cert":
            await add_steering(factory, run_id, "pause")
        return await original2(q)

    crtsh2.fetch = fetch2
    assert await execute_run(run_id, deps2) is RunStatus.PAUSED
    assert await thread(deps2, run_id) is not None  # a paused run keeps it through a purge
    async with factory() as session:
        run = await session.get(Run, run_id)
        run.status = RunStatus.COMPLETED.value
        await session.commit()
    assert await thread(deps2, run_id) is None
