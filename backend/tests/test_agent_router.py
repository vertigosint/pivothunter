"""Router, supervisor and `assess` node (T2.17.e, ADR-0005 decision 4).

The rails and the code rules are pure functions over typed facts. The flows run the real graph,
scoring and validator; answers are scripted per task, so a routing call cannot shift the script
of the agents. Clusters here score `low` (one source), so the flows lower both floors, and the
fixture's three clusters are capped to one; the real floor and cap have their own tests.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml
from httpx import AsyncClient
from sqlalchemy import select

import tia.assessment.service as assessment_service
import tia.engine.agent_router as agent_router
import tia.engine.hunt as hunt_module
from tests.conftest import login
from tests.test_agent import plan, transform
from tests.test_agent_graph import AgentPlanner, add_steering
from tests.test_assessment import answer, name_searches_cluster
from tests.test_hunt_agent import JARM, STOP, hunt, launch, shodan, signature
from tests.test_steering import events_of, refs_with_option, steer
from tia.assessment.service import agent_clusters, load_scored
from tia.contracts.llm import LLMRequest, LLMResponse
from tia.db.models import Assessment
from tia.engine.agent_router import (
    ASSESS,
    HUNT,
    PIVOT,
    RAILS,
    RouteFacts,
    allowed_targets,
    code_route,
    stop_reason_after_route,
    supervise,
    supervisor_schema,
)
from tia.engine.runs import RunStatus, execute_run
from tia.llm.errors import LLMOutputError, LLMTransientError
from tia.llm.prompts import PromptLoader
from tia.llm.router import CostLedger

REPO_ROOT = Path(__file__).resolve().parents[2]
CERT = "crtsh.cert_fingerprint"
PIVOT_ONCE = lambda d: plan([transform(CERT, refs_with_option(d, CERT, 1)[0])])  # noqa: E731
DONE = hunt(stop=True, reason="nothing better")


@pytest.fixture(autouse=True)
def any_cluster(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hunt_module, "MIN_CONFIDENCE", "low")
    monkeypatch.setattr(assessment_service, "AGENT_MIN_CONFIDENCE", "low")
    monkeypatch.setattr(assessment_service, "AGENT_MAX_CLUSTERS", 1)


class ByTask(AgentPlanner):
    """One script per task; its last answer repeats."""

    def __init__(self, cost: float = 0.0005, **answers: list[Any]) -> None:
        super().__init__([], cost)
        self.answers = answers

    async def complete(self, req: LLMRequest) -> LLMResponse:
        queue = self.answers[req.task_type or ""]
        self.script, self.calls = [queue.pop(0) if len(queue) > 1 else queue[0]], 0
        return await super().complete(req)


def facts(point: str = "pivot_wave", **overrides: Any) -> RouteFacts:
    values: dict[str, Any] = {
        "point": point,
        "waves_left": 3,
        "new_entities": 5,
        "new_hosts": 0,
        "credits_left": 2,
        "llm_left_usd": 0.1,
        "clusters_to_hunt": 1,
        "clusters_to_assess": 1,
    }
    return RouteFacts(**{**values, **overrides})


def tasks(planner: AgentPlanner) -> list[str | None]:
    return [r.task_type for r in planner.requests]


# -- the rails ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("point", "overrides", "expected"),
    [
        ("pivot_wave", {}, (PIVOT, HUNT)),
        ("pivot_wave", {"clusters_to_hunt": 0}, (PIVOT,)),
        ("pivot_wave", {"waves_left": 0}, (HUNT,)),  # the pass-through to `assess`
        ("pivot_stopped", {}, (HUNT,)),
        ("pivot_stopped", {"waves_left": 0}, (HUNT,)),
        ("hunt_wave", {}, (HUNT, PIVOT, ASSESS)),
        ("hunt_wave", {"clusters_to_hunt": 0}, (PIVOT, ASSESS)),
        ("hunt_wave", {"waves_left": 0}, (ASSESS,)),
        ("hunt_stopped", {}, (ASSESS,)),
    ],
)
def test_budget_and_case_close_the_rails(
    point: str, overrides: dict[str, Any], expected: tuple[str, ...]
) -> None:
    assert allowed_targets(facts(point, **overrides)) == expected


def test_only_the_hunt_leads_to_the_assessment() -> None:
    """ADR-0005: `hunt → assess`. Nothing may skip the hunt, or go back from the assessment."""
    assert ASSESS not in RAILS["pivot_wave"] + RAILS["pivot_stopped"]
    assert set(RAILS) == {"pivot_wave", "pivot_stopped", "hunt_wave", "hunt_stopped"}


@pytest.mark.parametrize(
    ("point", "overrides", "target", "note"),
    [
        ("pivot_wave", {}, PIVOT, ""),
        ("pivot_wave", {"waves_left": 1}, HUNT, "last wave kept for the hunt"),
        ("pivot_wave", {"new_entities": 0}, HUNT, "the last wave added nothing"),
        ("pivot_wave", {"waves_left": 1, "clusters_to_hunt": 0}, PIVOT, ""),
        ("hunt_wave", {}, HUNT, ""),
        ("hunt_wave", {"new_hosts": 2}, PIVOT, "new servers to look at"),
        ("hunt_wave", {"clusters_to_hunt": 0}, ASSESS, ""),
        ("hunt_wave", {"waves_left": 0, "new_hosts": 2}, ASSESS, ""),
        # Code review 2026-11-30: a hunt that stopped finding servers no longer loops to the
        # wave limit. Two dry rounds are a normal refinement; three in a row go to assess.
        ("hunt_wave", {"dry_hunt_rounds": 2}, HUNT, ""),
        ("hunt_wave", {"dry_hunt_rounds": 3}, ASSESS, "3 hunt rounds in a row found no new server"),
        ("hunt_wave", {"dry_hunt_rounds": 3, "new_hosts": 1}, PIVOT, "new servers to look at"),
    ],
)
def test_code_router_rules(point: str, overrides: dict[str, Any], target: str, note: str) -> None:
    state = facts(point, **overrides)
    assert code_route(state, allowed_targets(state)) == (target, note)


def test_analyst_can_turn_the_wave_rules_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_router, "KEEP_LAST_WAVE_FOR_HUNT", False)
    monkeypatch.setattr(agent_router, "HUNT_WHEN_PIVOTS_DRY", False)
    state = facts(waves_left=1, new_entities=0)
    assert code_route(state, allowed_targets(state)) == (PIVOT, "")
    monkeypatch.setattr(agent_router, "ASSESS_AFTER_DRY_HUNTS", 0)
    dry = facts("hunt_wave", dry_hunt_rounds=5)
    assert code_route(dry, allowed_targets(dry)) == (HUNT, "")


@pytest.mark.parametrize(
    ("current", "target", "ruled", "expected"),
    [
        # Code review 2026-11-30: the pivot agent stopped, a hunt found servers, the router
        # sends the pivot agent back: its old stop no longer stands.
        ("pivot done", PIVOT, "", ""),
        ("pivot done", HUNT, "", "pivot done"),  # the hunt may still stop silently on it
        (
            "pivot done",
            ASSESS,
            "2 hunt rounds in a row found no new server",
            "2 hunt rounds in a row found no new server",
        ),
        ("", ASSESS, "", "no cluster left to hunt"),
        ("reached the wave limit (4)", ASSESS, "", "reached the wave limit (4)"),
    ],
)
def test_the_stop_reason_follows_the_route(
    current: str, target: str, ruled: str, expected: str
) -> None:
    assert stop_reason_after_route(current, target, ruled) == expected


async def test_a_hunt_that_keeps_finding_nothing_goes_to_the_assessment(
    client: AsyncClient, memory_app: Any
) -> None:
    """Code review 2026-11-30: a dry hunt looped back to itself until the wave limit, one
    planner call (and maybe probes) per wave for nothing."""
    seen: list[str] = []
    planner = ByTask(
        pivot_agent=[STOP],
        hunt_agent=[hunt(signature(f"ssl.jarm:{JARM}"))],  # a free count: never a new server
        cluster_assessment=[answer],
    )
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen), max_waves=6)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", *["hunt_agent"] * 3, "cluster_assessment"]
    done = (await events_of(client, run_id))[-1][2]
    assert done["stop_reason"] == "3 hunt rounds in a row found no new server"


# -- the supervisor -----------------------------------------------------------------------------


class FakeRouter:
    def __init__(self, parsed: Any = None, content: str = "", error: Exception | None = None):
        self.parsed, self.content, self.error = parsed, content, error
        self.calls: list[tuple[str, LLMRequest, set[Any]]] = []

    async def complete(
        self, task: str, request: LLMRequest, *, data_classes: set[Any], ledger: CostLedger
    ) -> Any:
        self.calls.append((task, request, data_classes))
        if self.error is not None:
            raise self.error
        response = LLMResponse(content=self.content, parsed=self.parsed, cost_usd=0.0)
        return type("Routed", (), {"response": response})()


async def ask(router: FakeRouter, options: tuple[str, ...] = (PIVOT, HUNT)) -> str | None:
    prompt = PromptLoader(REPO_ROOT / "prompts").load("agent_supervisor")
    return await supervise(
        router,  # type: ignore[arg-type]
        prompt,
        facts(),
        options,
        options[0],
        CostLedger(1.0),
    )


async def test_supervisor_reads_typed_state_and_answers_an_enum() -> None:
    router = FakeRouter(parsed={"next": HUNT})
    assert await ask(router) == HUNT
    task, request, classes = router.calls[0]
    assert task == "agent_supervisor" and {c.value for c in classes} == {"case_metadata"}
    assert request.response_schema == supervisor_schema((PIVOT, HUNT))
    assert not request.tools
    system = str(request.messages[0]["content"])
    assert '"clusters_to_hunt": 1' in system and "Options: pivot_agent, hunt_agent" in system


def test_supervisor_state_has_no_room_for_text() -> None:
    """Counts, levels and a catalog point: nothing a third party wrote can get in."""
    fields = RouteFacts.__dataclass_fields__
    assert {n for n, f in fields.items() if f.type == "str"} == {"point"}


@pytest.mark.parametrize(
    "router",
    [
        FakeRouter(parsed={"next": ASSESS}),  # a real target, but not an open one
        FakeRouter(parsed={"next": "end"}),
        FakeRouter(parsed=["hunt_agent"]),
        FakeRouter(content="not json"),
        FakeRouter(error=LLMOutputError("mistral", "bad")),
    ],
)
async def test_a_bad_supervisor_answer_leaves_the_code_routers_choice(router: FakeRouter) -> None:
    assert await ask(router) is None


async def test_supervisor_redirects_within_the_rails(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(assessment_service, "AGENT_MIN_CONFIDENCE", "high")
    seen: list[str] = []
    # The scripted wave adds nothing, so the code router would go on to the hunt.
    planner = ByTask(
        pivot_agent=[PIVOT_ONCE, STOP],
        agent_supervisor=[lambda _: {"next": PIVOT}],
        hunt_agent=[DONE],
    )
    deps, run_id, case_id = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_supervisor = True

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "agent_supervisor", "pivot_agent", "hunt_agent"]
    system = str(planner.requests[1].messages[0]["content"])
    assert "example.com" not in system and JARM not in system
    events = await events_of(client, run_id)
    started = [e[2] for e in events if e[1] == "wave_started"]
    assert [w.get("route") for w in started if w.get("route")] == ["chosen by the supervisor"]


async def test_supervisor_can_end_the_investigation(client: AsyncClient, memory_app: Any) -> None:
    seen: list[str] = []
    planner = ByTask(
        pivot_agent=[STOP],
        hunt_agent=[hunt(signature(f"ssl.jarm:{JARM}"))],
        agent_supervisor=[lambda _: {"next": ASSESS}],
        cluster_assessment=[answer],
    )
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_supervisor = True

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == [
        "pivot_agent",
        "hunt_agent",
        "agent_supervisor",
        "cluster_assessment",
    ]
    done = (await events_of(client, run_id))[-1][2]
    assert done["stop_reason"] == "the supervisor ended the investigation"


async def test_a_failing_supervisor_never_stops_the_run(
    client: AsyncClient, memory_app: Any
) -> None:
    def down(_: str) -> dict[str, Any]:
        raise LLMTransientError("mistral", "overloaded")

    seen: list[str] = []
    planner = ByTask(
        pivot_agent=[PIVOT_ONCE, STOP],
        agent_supervisor=[down],
        hunt_agent=[DONE],
        cluster_assessment=[answer],
    )
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_supervisor = True

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    agents = [t for t in tasks(planner) if t != "agent_supervisor"]
    assert agents == ["pivot_agent", "hunt_agent", "cluster_assessment"]  # the code's route
    assert "agent_supervisor" in tasks(planner)


async def test_supervisor_is_not_asked_when_there_is_no_choice(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_supervisor = True  # no `agent_supervisor` script: a call would raise KeyError

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED


# -- wave rules in a run ------------------------------------------------------------------------


async def test_the_last_wave_goes_to_the_hunt(client: AsyncClient, memory_app: Any) -> None:
    seen: list[str] = []
    planner = ByTask(pivot_agent=[PIVOT_ONCE], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen), max_waves=2)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent", "cluster_assessment"]
    events = await events_of(client, run_id)
    hunting = next(e[2] for e in events if e[1] == "wave_started" and e[2].get("phase") == "hunt")
    assert hunting["route"] == "last wave kept for the hunt"
    assert "last wave kept for the hunt" in hunting["message"]


async def test_wave_limit_during_a_hunt_still_assesses(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = ByTask(
        pivot_agent=[STOP],
        hunt_agent=[hunt(signature(f"ssl.jarm:{JARM}"))],
        cluster_assessment=[answer],
    )
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen), max_waves=2)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent", "cluster_assessment"]
    done = (await events_of(client, run_id))[-1][2]
    assert done["stop_reason"] == "reached the wave limit (2)"


# -- the assess node ----------------------------------------------------------------------------


async def test_a_run_ends_with_the_assessment_of_its_confirmed_cluster(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, case_id = await launch(client, memory_app, planner, shodan({}, seen))

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent", "cluster_assessment"]
    events = await events_of(client, run_id)
    written = next(e[2] for e in events if e[1] == "assessment_written")
    assert written["status"] == "accepted" and written["confidence_computed"] == "low"
    assert any(e[2].get("phase") == "assess" for e in events if e[1] == "wave_started")
    assert any(e[1] == "skill_consulted" and e[2]["pack"] == "intel-writing" for e in events)
    done = events[-1][2]
    assert events[-1][1] == "run_completed"
    assert done["stop_reason"] == "nothing better"  # the assessment does not overwrite it
    assert done["assessment"] == {"accepted": 1, "rejected": 0}
    assert "1 assessment(s) accepted" in done["message"]
    assert done["llm_cost_usd"] == pytest.approx(0.0015)  # one ledger for the whole run

    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert len(listed) == 1 and listed[0]["status"] == "accepted"


async def test_a_weak_cluster_is_not_assessed_by_default(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(assessment_service, "AGENT_MIN_CONFIDENCE", "moderate")
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent"]
    done = (await events_of(client, run_id))[-1][2]
    assert "assessment" not in done


async def test_the_agent_assesses_at_most_its_cap_of_clusters(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(assessment_service, "AGENT_MAX_CLUSTERS", 2)
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))
    # The second cluster is the seed's crt.sh certificates (see `name_searches_cluster`).
    deps.scoring = name_searches_cluster(deps.scoring)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner).count("cluster_assessment") == 2


async def test_v1_does_not_assess(client: AsyncClient, memory_app: Any) -> None:
    seen: list[str] = []
    planner = ByTask(pivot_planning=[STOP])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_engine = "v1"

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_planning"]


async def test_no_budget_left_skips_the_assessment_and_completes(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = ByTask(0.03, pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(
        client, memory_app, planner, shodan({}, seen), max_llm_cost_usd=0.06
    )

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent"]  # never reached a provider
    events = await events_of(client, run_id)
    assert any(e[1] == "pivot_skipped" and e[2]["reason"] == "LLM budget spent" for e in events)


async def test_a_failing_writer_leaves_the_investigation_complete(
    client: AsyncClient, memory_app: Any
) -> None:
    def down(_: str) -> dict[str, Any]:
        raise LLMTransientError("mistral", "overloaded")

    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[down])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    skipped = next(e[2] for e in events if e[2].get("reason") == "assessment not written")
    assert "overloaded" not in json.dumps(skipped)
    assert events[-1][2]["stop_reason"] == "nothing better"


async def test_a_pause_before_the_assessment_keeps_the_stop_reason(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))

    async def press_pause(_: int) -> None:
        if planner.requests[-1].task_type == "hunt_agent":
            await add_steering(factory, run_id, "pause")
            planner.before_call = None

    planner.before_call = press_pause
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    assert tasks(planner) == ["pivot_agent", "hunt_agent"]

    h = {"x-csrf-token": await login(client, app)}
    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert tasks(planner) == ["pivot_agent", "hunt_agent", "cluster_assessment"]
    assert (await events_of(client, run_id))[-1][2]["stop_reason"] == "nothing better"


async def test_stop_before_the_assessment_spends_nothing_more(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    seen: list[str] = []
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[answer])
    deps, run_id, _ = await launch(client, memory_app, planner, shodan({}, seen))

    async def press_stop(_: int) -> None:
        if planner.requests[-1].task_type == "hunt_agent":
            h = {"x-csrf-token": await login(client, app)}
            assert (await steer(client, h, run_id, action="stop")).status_code < 300

    planner.before_call = press_stop
    await execute_run(run_id, deps)
    assert "cluster_assessment" not in tasks(planner)


async def test_a_run_never_pays_twice_for_the_same_cluster(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rejected draft is not retried by its own run (a resume would pay for it again), but a
    later run may try. An accepted one stands until the members change."""
    seen: list[str] = []
    rejected = lambda s: answer(s, extra=" It also used [E:99].")  # noqa: E731
    planner = ByTask(pivot_agent=[STOP], hunt_agent=[DONE], cluster_assessment=[rejected])
    deps, run_id, case_id = await launch(client, memory_app, planner, shodan({}, seen))
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    done = (await events_of(client, run_id))[-1][2]
    assert done["assessment"] == {"accepted": 0, "rejected": 1}

    monkeypatch.setattr(assessment_service, "AGENT_MAX_CLUSTERS", 5)
    case = uuid.UUID(case_id)
    _, _, scored = await load_scored(deps, case)

    async def keys(run: uuid.UUID) -> set[str]:
        return {c.key for c in await agent_clusters(deps, case, run, scored)}

    async with deps.session_factory() as session:
        row = await session.scalar(select(Assessment).where(Assessment.case_id == case))
        written = row.attributes["cluster_key"]
        assert written not in await keys(run_id)
        assert written in await keys(uuid.uuid4())
        row.attributes = {**row.attributes, "status": "accepted"}
        await session.commit()
    assert written not in await keys(uuid.uuid4())


def test_supervisor_prompt_and_chain() -> None:
    prompt = PromptLoader(REPO_ROOT / "prompts").load("agent_supervisor")
    assert len(prompt.text.splitlines()) <= 60  # ADR-0005 decision 6
    rendered = prompt.render({"state": "{}", "options": "a", "default": "a"})
    assert "$" not in rendered
    models = yaml.safe_load((REPO_ROOT / "config" / "models.yaml").read_text(encoding="utf-8"))
    assert models["max_tokens"]["agent_supervisor"] <= 1024
    assert all("haiku" in ref or "small" in ref for ref in models["tasks"]["agent_supervisor"])


# -- v1 ends with the same assessment (analyst 2026-11-11) ---------------------------------------


@pytest.mark.parametrize("assess", [True, False])
async def test_a_v1_run_ends_with_the_assessment_when_enabled(
    client: AsyncClient, memory_app: Any, assess: bool
) -> None:
    from tests.test_agent import plan as v1_plan

    seen: list[str] = []
    planner = ByTask(
        pivot_planning=[lambda d: v1_plan([], stop=True, reason="enough")],
        cluster_assessment=[answer],
    )
    deps, run_id, case_id = await launch(client, memory_app, planner, shodan({}, seen))
    deps.agent_engine, deps.agent_assess = "v1", assess

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    expected = ["pivot_planning", "cluster_assessment"] if assess else ["pivot_planning"]
    assert tasks(planner) == expected
    events = await events_of(client, run_id)
    done = events[-1][2]
    assert events[-1][1] == "run_completed" and done["stop_reason"] == "enough"
    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    if assess:
        assert any(e[2].get("phase") == "assess" for e in events if e[1] == "wave_started")
        assert done["assessment"] == {"accepted": 1, "rejected": 0}
        assert len(listed) == 1 and listed[0]["status"] == "accepted"
    else:
        assert "assessment" not in done and listed == []
