"""Per-run provider budgets and the preferred search provider (T2.26, analyst 2026-11-29).

The analyst caps each quota provider for one agent run and names the provider they hold the
most quota on. Code enforces both: a capped provider's transforms leave the digest once its
budget cannot pay for them, a step over the cap is skipped before any request, and the
preferred provider's options come first. With neither set, the digest and the prompt are the
ones the eval recordings hold (byte for byte). The trait census and the hunt stay on Shodan.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from pydantic import ValidationError

from tests.conftest import login
from tests.test_agent import (
    ScriptedPlanner,
    agent_deps,
    both_engines,  # noqa: F401 - autouse: every e2e test runs on both engines
    plan,
    start,
    transform,
)
from tests.test_runs import FakeSource, parse_sse, seed
from tia.contracts.sources import SourceResult
from tia.engine.agent import AgentBudget, AgentState, provider_guidance, source_left
from tia.engine.runs import RunStatus, execute_run


def _line(digest: str, value: str) -> str:
    return next(line for line in digest.splitlines() if f" | {value} | " in line)


def _options(line: str) -> list[str]:
    text = line.split("options:", 1)[1].strip()
    return [] if text == "none" else [o.split("[", 1)[0] for o in text.split(", ")]


def _refs(digest: str) -> dict[str, str]:
    """value -> E-ref, for the domain seeds."""
    out = {}
    for line in digest.splitlines():
        parts = line.split(" | ")
        if len(parts) > 2 and parts[1] == "domain":
            out[parts[2]] = parts[0].strip()
    return out


def _quota_deps(app: Any, factory: Any, planner: ScriptedPlanner) -> Any:
    deps = agent_deps(app, factory, planner)
    empty = SourceResult(entities=[], relationships=[])
    deps.sources = {
        **deps.sources,
        "zoomeye": FakeSource("zoomeye", empty),
        "netlas": FakeSource("netlas", empty),
    }
    deps.daily_quotas = {**deps.daily_quotas, "zoomeye": 400, "netlas": 40}
    return deps


async def test_per_run_provider_budget_and_preference_are_enforced_by_code(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app

    def wave1(d: str) -> dict[str, Any]:
        refs = _refs(d)
        return plan(
            [transform("zoomeye.domain_services", refs[v]) for v in ("example.com", "example.org")]
        )

    planner = ScriptedPlanner([wave1, lambda d: plan([], stop=True, reason="done")])
    deps = _quota_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com\nexample.org")

    run_id = await start(
        client,
        h,
        case_id,
        source_limits={"zoomeye": 2, "netlas": 0},
        preferred_source="zoomeye",
    )
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    first, second = planner.prompts[0], planner.prompts[1]

    # The preference and the budgets reach the planner as code-built guidance, outside DATA.
    guidance = first.split("BEGIN DATA", 1)[0]
    assert "Search provider preference for this run: `zoomeye`" in guidance
    assert "netlas 0 request(s)" in guidance and "zoomeye 2 request(s)" in guidance
    options = _options(_line(first, "example.com"))
    assert options and options[0] == "zoomeye.domain_services"  # preferred first
    assert not any(o.startswith("netlas.") for o in options)  # a 0 cap: never offered

    # One ZoomEye probe (2 requests) fits the cap; the second step is skipped before sending.
    zoomeye = deps.sources["zoomeye"]
    assert zoomeye.calls >= 1 and deps.sources["netlas"].calls == 0
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    skipped = [e[2] for e in events if e[1] == "pivot_skipped"]
    assert any(s.get("reason") == "zoomeye budget for this run" for s in skipped)
    ran = [
        e[2]["transform_id"]
        for e in events
        if e[1] == "pivot_result" and e[2].get("transform_id") == "zoomeye.domain_services"
    ]
    assert len(ran) == 1
    # Spent: the next wave says so, and offers no ZoomEye transform any more.
    assert "zoomeye 0 request(s)" in second.split("BEGIN DATA", 1)[0]
    assert not any(o.startswith("zoomeye.") for o in _options(_line(second, "example.org")))
    budget = [e[2] for e in events if e[1] == "budget_update"][-1]
    assert budget["source_budgets"]["zoomeye"] == {"used": 2, "limit": 2}
    done = events[-1][2]
    assert done["source_used"] == {"zoomeye": 2}


async def test_without_provider_choices_the_prompt_is_unchanged(
    client: AsyncClient, memory_app: Any
) -> None:
    """The eval replays recordings by prompt SHA: no choice set, no new byte in the prompt."""
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    deps = _quota_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    prompt = planner.prompts[0]
    assert "Search provider preference" not in prompt
    assert "Per-run provider budget" not in prompt
    assert "(no analyst guidance)" in prompt
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    assert all("source_budgets" not in e[2] for e in events if e[1] == "budget_update")
    assert "source_used" not in events[-1][2]


async def test_hints_and_provider_guidance_share_the_section(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    deps = _quota_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, preferred_source="netlas")
    steered = await client.post(
        f"/api/v1/runs/{run_id}/steer",
        json={"action": "hint", "text": "Look at the mail servers first."},
        headers=h,
    )
    assert steered.status_code == 202, steered.text
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    guidance = planner.prompts[0].split("BEGIN DATA", 1)[0]
    assert "- Look at the mail servers first." in guidance
    assert "Search provider preference for this run: `netlas`" in guidance


async def test_api_refuses_a_preferred_provider_without_key_and_unknown_caps(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    _quota_deps(app, factory, planner)  # zoomeye + netlas keys set; Censys has none
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    url = f"/api/v1/cases/{case_id}/agent/runs"

    no_key = await client.post(url, json={"budget": {"preferred_source": "censys"}}, headers=h)
    assert no_key.status_code == 422 and "no API key" in no_key.json()["detail"]
    for bad in (
        {"source_limits": {"shodan": 3}},  # Shodan is `max_api_credits`, not a per-source cap
        {"source_limits": {"zoomeye": -1}},
        {"source_limits": {"zoomeye": 5000}},
        {"preferred_source": "virustotal"},  # never planned
        {"preferred_source": "evil"},
    ):
        resp = await client.post(url, json={"budget": bad}, headers=h)
        assert resp.status_code == 422, bad


async def test_estimate_lists_the_providers_with_their_counters(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    _quota_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    body = {"budget": {"source_limits": {"zoomeye": 10}, "preferred_source": "zoomeye"}}
    est = (
        await client.post(f"/api/v1/cases/{case_id}/agent/estimate", json=body, headers=h)
    ).json()
    assert est["estimate"]["source_limits"] == {"zoomeye": 10}
    assert est["estimate"]["preferred_source"] == "zoomeye"
    rows = {p["name"]: p for p in est["providers"]}
    assert rows["zoomeye"]["enabled"] is True and rows["zoomeye"]["limitable"] is True
    assert rows["zoomeye"]["window"] == "day" and rows["zoomeye"]["unit"] == "requests"
    assert rows["shodan"]["limitable"] is False and rows["shodan"]["searchable"] is True
    assert rows["censys"]["unit"] == "credits" and rows["censys"]["enabled"] is False
    assert "virustotal" not in rows  # never planned: not a provider choice
    # Typed numbers only: no key material, no free text from a source.
    assert set(rows["zoomeye"]) == {
        "name",
        "label",
        "window",
        "unit",
        "used",
        "limit",
        "enabled",
        "limitable",
        "searchable",
    }


def test_guidance_is_empty_without_choices_and_typed_otherwise() -> None:
    state = AgentState()
    assert provider_guidance(AgentBudget(), state) == ""
    assert source_left(AgentBudget(), state) == {}
    budget = AgentBudget(source_limits={"censys": 3, "modat": 2}, preferred_source="modat")
    state.source_used = {"censys": 1, "modat": 5}
    assert source_left(budget, state) == {"censys": 2, "modat": 0}
    text = provider_guidance(budget, state)
    assert "censys 2 credit(s)" in text and "modat 0 request(s)" in text
    with pytest.raises(ValidationError):
        AgentBudget.model_validate({"preferred_source": "dns"})  # active, never planned


def test_state_restore_keeps_only_known_providers() -> None:
    state = AgentState()
    state.restore({"source_used": {"zoomeye": 4, "evil": 9, "netlas": "x"}})
    assert state.source_used == {"zoomeye": 4}
