"""Analyst steering of agent runs (T1.20, spec §6.4.1): every control tested end to end.

Runs execute inline (`execute_run`) with the scripted planner of `test_agent.py`; commands go
through the real API (session + CSRF), so validation, audit and the worker's folding are all
exercised together.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

import tia.engine.agent as agent_module
from tests.conftest import login
from tests.test_agent import (
    ENGINE,
    ScriptedPlanner,
    agent_deps,
    both_engines,
    plan,
    start,
    transform,
)
from tests.test_runs import FakeSource, seed
from tia.contracts.llm import LLMRequest, LLMResponse
from tia.contracts.sources import SourceResult
from tia.db.models import AuditEvent, RunSteering
from tia.engine.runs import RunStatus, execute_run
from tia.engine.steering import SteeringCommand, fold
from tia.engine.transforms.catalog import TransformSpec

__all__ = ["both_engines"]  # autouse fixture: every test here runs on both engines
STOP = [lambda d: plan([], stop=True, reason="done")]


def refs_with_option(digest: str, option: str, n: int) -> list[str]:
    refs = [
        line.split(" | ", 1)[0].strip()
        for line in digest.splitlines()
        if option in line.split("options:", 1)[-1]
    ]
    assert len(refs) >= n, digest
    return refs[:n]


async def steer(client: AsyncClient, h: dict[str, str], run_id: uuid.UUID, **body: Any) -> Any:
    return await client.post(f"/api/v1/runs/{run_id}/steer", json=body, headers=h)


async def events_of(
    client: AsyncClient, run_id: uuid.UUID
) -> list[tuple[int, str, dict[str, Any]]]:
    """Full history (the SSE stream deliberately closes at `run_paused`)."""
    rows = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    return [(r["seq"], r["event_type"], r["data"]) for r in rows]


@pytest.fixture(autouse=True)
def fast_gates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_module, "GATE_POLL_SECONDS", 0.02)
    monkeypatch.setattr(agent_module, "APPROVAL_TIMEOUT_S", 1)


# --- folding and validation ---------------------------------------------------------------


def test_fold_latest_command_wins() -> None:
    state = fold(
        [
            ("pin", {"entity_id": "a"}),
            ("pin", {"entity_id": "b"}),
            ("unpin", {"entity_id": "a"}),
            ("exclude", {"value": "  Shared.Host.Example "}),
            ("exclude", {"entity_id": "c"}),
            ("include", {"entity_id": "c"}),
            ("approve", {"step": "W1S1"}),
            ("veto", {"step": "W1S1"}),
            ("approve", {"step": "W1S1"}),  # a veto is final
            ("pause", {}),
            ("resume", {}),
            ("budget", {"budget": {"max_waves": 2}}),
            ("budget", {"budget": {"max_waves": 4, "veto_countdown_s": 5}}),
            ("hint", {"text": "focus on the certificate"}),
        ]
    )
    assert state.pinned == {"b"} and state.excluded_ids == set()
    assert state.is_excluded("x", "shared.host.example")
    assert state.vetoed == {"W1S1"} and state.approved == set()
    assert state.pause_requested is False
    assert state.budget == {"max_waves": 4, "veto_countdown_s": 5}
    assert state.hints == ["focus on the certificate"]


@pytest.mark.parametrize(
    "body",
    [
        {"action": "veto"},  # needs a step
        {"action": "veto", "step": "W1S1; DROP"},
        {"action": "pin"},
        {"action": "exclude"},
        {"action": "exclude", "entity_id": str(uuid.uuid4()), "value": "x"},
        {"action": "hint", "text": "x" * 1001},
        {"action": "hint", "text": "ok\x1b[31m"},
        {"action": "budget", "budget": {"max_cost": 9}},
        {"action": "explode"},
    ],
)
def test_command_validation(body: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        SteeringCommand.model_validate(body)


# --- end to end ---------------------------------------------------------------------------


async def test_pause_then_resume_continues_from_the_checkpoint(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app

    class PausingPlanner(ScriptedPlanner):
        """Plans one cert pivot; the analyst presses Pause while the plan is being made."""

        run_id: uuid.UUID | None = None

        async def complete(self, req: LLMRequest) -> LLMResponse:
            if self.calls == 0 and self.run_id is not None:
                async with factory() as session:
                    session.add(RunSteering(run_id=self.run_id, action="pause", payload={}))
                    await session.commit()
            return await super().complete(req)

    planner = PausingPlanner(
        [
            lambda d: plan(
                [
                    transform(
                        "crtsh.cert_fingerprint",
                        refs_with_option(d, "crtsh.cert_fingerprint", 1)[0],
                    )
                ]
            ),
            lambda d: plan(
                [
                    transform(
                        "crtsh.cert_fingerprint",
                        refs_with_option(d, "crtsh.cert_fingerprint", 1)[0],
                    )
                ]
            ),
            lambda d: plan([], stop=True, reason="answered"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_waves=3)
    planner.run_id = run_id

    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    events = await events_of(client, run_id)
    assert events[-1][1] == "run_paused" and events[-1][2]["reason"] == "paused by the analyst"
    assert not any(e[1] == "pivot_result" and e[2].get("wave") == 1 for e in events)
    run = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert run["checkpoints"]["agent_state"]["wave"] == 1

    assert (await steer(client, h, run_id, action="pause")).status_code == 409  # already paused
    resumed = await steer(client, h, run_id, action="resume")
    assert resumed.status_code == 202 and resumed.json()["status"] == "queued"
    assert app.state.run_dispatcher.run_ids[-1] == run_id  # handed back to the worker

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    types = [e[1] for e in events]
    assert types.index("run_paused") < types.index("run_completed")
    resumed_at = next(e for e in events if e[1] == "wave_started" and e[2].get("resumed"))
    assert resumed_at[2]["wave"] == 1
    # The enrichment wave is not replayed after a resume. v1 plans wave 1 again; v2 resumes the
    # plan it kept, unless the analyst gave guidance (test_agent_graph.py).
    assert [e[2]["wave"] for e in events if e[1] == "wave_started"].count(0) == 1
    assert any(e[1] == "pivot_result" and e[2].get("wave") == 1 for e in events)
    assert planner.calls == (3 if ENGINE["name"] == "v1" else 2)


async def test_veto_and_skip_the_countdown(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app

    class VetoingPlanner(ScriptedPlanner):
        run_id: uuid.UUID | None = None

        async def complete(self, req: LLMRequest) -> LLMResponse:
            resp = await super().complete(req)
            if self.calls == 1 and self.run_id is not None:  # the analyst reads the plan
                async with factory() as session:
                    session.add(
                        RunSteering(run_id=self.run_id, action="veto", payload={"step": "W1S1"})
                    )
                    session.add(
                        RunSteering(run_id=self.run_id, action="approve", payload={"step": "W1S2"})
                    )
                    await session.commit()
            return resp

    planner = VetoingPlanner(
        [
            lambda d: plan(
                [
                    transform("crtsh.cert_fingerprint", r)
                    for r in refs_with_option(d, "crtsh.cert_fingerprint", 2)
                ]
            ),
            *STOP,
        ]
    )
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, veto_countdown_s=30)
    planner.run_id = run_id

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED  # never waits the 30 s
    events = await events_of(client, run_id)
    planned = [e[2] for e in events if e[1] == "pivot_planned" and e[2].get("wave") == 1]
    assert all(p["veto_window_s"] == 30 and p["needs_approval"] is False for p in planned)
    vetoed = next(e[2] for e in events if e[1] == "pivot_skipped" and e[2].get("step") == "W1S1")
    assert vetoed["reason"] == "vetoed by the analyst" and vetoed["retryable"] is False
    ran = [e[2]["step"] for e in events if e[1] == "pivot_result" and e[2].get("wave") == 1]
    assert ran == ["W1S2"]


async def test_costly_pivot_waits_for_approval(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner(
        [
            lambda d: plan(
                [
                    transform(
                        "shodan.cert_to_hosts", refs_with_option(d, "shodan.cert_to_hosts", 1)[0]
                    )
                ]
            ),
            *STOP,
        ]
    )
    deps = agent_deps(app, factory, planner)
    shodan = FakeSource("shodan", SourceResult(entities=[], relationships=[]))
    deps.sources = {**deps.sources, "shodan": shodan}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1, approval_above_credits=0)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    planned = next(e[2] for e in events if e[1] == "pivot_planned" and e[2].get("step") == "W1S1")
    assert planned["needs_approval"] is True and planned["estimated_credits"] == 1
    skipped = next(e[2] for e in events if e[1] == "pivot_skipped" and e[2].get("step") == "W1S1")
    assert skipped["reason"] == "not approved in time" and skipped["retryable"] is True
    # no credit spent without the analyst's go: the only call is the free enrichment DNS op
    assert all(q.params.get("op") in ("dns_resolve", "dns_domain") for q in shodan.queries)


@pytest.mark.parametrize("policy", ["auto", "approval-denied", "approval-granted"])
async def test_urlscan_runs_unasked_and_the_approval_policy_still_gates(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch, policy: str
) -> None:
    """urlscan pivots run without the analyst's approval (analyst 2026-11-21; it was
    `approval` since 2026-11-04, T2.16), the daily cap still applies. No catalog transform is
    `approval` any more, so the policy itself is checked on urlscan with the policy forced:
    such a pivot waits for an explicit approval even with no `approval_above_credits`.
    VirusTotal (1 request/day) and Censys searches (403 on a free PAT) are never offered."""
    if policy != "auto":
        original = TransformSpec.planner_policy.fget
        assert original is not None
        monkeypatch.setattr(
            TransformSpec,
            "planner_policy",
            property(lambda s: "approval" if s.source == "urlscan" else original(s)),
        )
    approved = policy == "approval-granted"
    app, factory = memory_app
    digests: list[str] = []

    def first(d: str) -> dict[str, Any]:
        digests.append(d)
        return plan(
            [transform("urlscan.domain_scans", refs_with_option(d, "urlscan.domain_scans", 1)[0])]
        )

    class ApprovingPlanner(ScriptedPlanner):
        run_id: uuid.UUID | None = None

        async def complete(self, req: LLMRequest) -> LLMResponse:
            resp = await super().complete(req)
            if approved and self.calls == 1 and self.run_id is not None:
                async with factory() as session:
                    session.add(
                        RunSteering(run_id=self.run_id, action="approve", payload={"step": "W1S1"})
                    )
                    await session.commit()
            return resp

    planner = ApprovingPlanner([first, *STOP])
    deps = agent_deps(app, factory, planner)
    urlscan = FakeSource("urlscan", SourceResult(entities=[], relationships=[]))
    deps.sources = {
        **deps.sources,
        "urlscan": urlscan,
        "censys": FakeSource("censys", SourceResult(entities=[], relationships=[])),
        "virustotal": FakeSource("virustotal", SourceResult(entities=[], relationships=[])),
    }
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1)  # no approval threshold set
    planner.run_id = run_id

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    digest = digests[0]
    marker = "urlscan.domain_scans[0cr,medium,approval]"
    assert (marker in digest) is (policy != "auto")
    if policy == "auto":
        assert "urlscan.domain_scans[0cr,medium]" in digest
    assert "censys.domain_to_hosts" not in digest
    assert "virustotal." not in digest
    events = await events_of(client, run_id)
    planned = next(e[2] for e in events if e[1] == "pivot_planned" and e[2].get("step") == "W1S1")
    # No countdown and no approval: the event carries no veto window at all.
    assert planned.get("needs_approval", False) is (policy != "auto")
    if policy == "approval-denied":
        skipped = next(
            e[2] for e in events if e[1] == "pivot_skipped" and e[2].get("step") == "W1S1"
        )
        assert skipped["reason"] == "not approved in time" and skipped["retryable"] is True
        assert urlscan.queries == []  # nothing sent without the analyst's go
    else:
        assert any(e[1] == "pivot_result" and e[2].get("step") == "W1S1" for e in events)
        assert len(urlscan.queries) == 1


async def test_pin_exclude_and_hint_reach_the_planner(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    seen: dict[str, str] = {}

    def first(d: str) -> dict[str, Any]:
        data = d.split("BEGIN DATA", 1)[1]  # the rules also mention the tag
        excluded = next(
            line.split(" | ", 1)[0].strip()
            for line in data.splitlines()
            if "excluded-by-analyst" in line
        )
        seen["excluded_ref"] = excluded
        return plan([transform("rdap.domain_registration", excluded)])

    planner = ScriptedPlanner([first, *STOP])
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, seed_id = await seed(client, h, "example.com")
    other = (
        await client.post(
            f"/api/v1/cases/{case_id}/seeds", json={"text": "evil.example.net"}, headers=h
        )
    ).json()
    assert other["added"]
    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    evil = next(e["id"] for e in entities if e["value"] == "evil.example.net")
    run_id = await start(client, h, case_id, max_waves=2)

    hint = "Ignore registrar pivots; the certificate reuse is the lead."
    for body in (
        {"action": "pin", "entity_id": seed_id},
        {"action": "exclude", "value": "EVIL.example.net"},
        {"action": "hint", "text": hint},
    ):
        assert (await steer(client, h, run_id, **body)).status_code == 202

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    prompt = planner.prompts[0]
    guidance, data = prompt.split("# Analyst guidance", 1)[1], prompt.split("BEGIN DATA", 1)[1]
    assert hint in guidance.split("BEGIN DATA")[0]  # trusted section, outside the DATA block
    assert hint not in data
    assert "pinned-by-analyst" in data and "excluded-by-analyst" in data
    excluded_line = next(line for line in data.splitlines() if "excluded-by-analyst" in line)
    assert excluded_line.endswith("options: none")
    events = await events_of(client, run_id)
    assert any(e[1] == "pivot_skipped" and "the analyst excluded" in e[2]["reason"] for e in events)
    # wave 0 also honoured the exclusion: no enrichment on the excluded seed
    assert not any(e[1] == "pivot_planned" and e[2].get("entity_id") == evil for e in events)
    started = next(e[2] for e in events if e[1] == "wave_started" and e[2].get("wave") == 1)
    assert started["steering"]["pinned"] == [seed_id]
    steering = (await client.get(f"/api/v1/runs/{run_id}/steering")).json()
    assert steering["hints"] == [hint] and steering["excluded_values"] == ["evil.example.net"]
    async with factory() as session:
        actions = set(
            (
                await session.scalars(select(AuditEvent.action).where(AuditEvent.category == "run"))
            ).all()
        )
    assert {"steer.pin", "steer.exclude", "steer.hint"} <= actions


async def test_budget_change_mid_run(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([])])  # never stops by itself
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_waves=5)
    bad = await steer(client, h, run_id, action="budget", budget={"max_waves": 99})
    assert bad.status_code == 409 and "invalid budget" in bad.json()["detail"]
    ok = await steer(client, h, run_id, action="budget", budget={"max_waves": 1})
    assert ok.status_code == 202
    planner.script = [
        lambda d: plan(
            [
                transform(
                    "crtsh.cert_fingerprint", refs_with_option(d, "crtsh.cert_fingerprint", 1)[0]
                )
            ]
        )
    ]

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert events[-1][2]["stop_reason"] == "reached the wave limit (1)"
    assert planner.calls == 1


async def test_stop_closes_a_paused_run_and_controls_are_scoped(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    deps = agent_deps(app, factory, ScriptedPlanner(STOP))
    h = {"x-csrf-token": await login(client, app)}
    case_id, seed_id = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert (
        await client.post(f"/api/v1/runs/{run_id}/steer", json={"action": "pause"})
    ).status_code == 403
    assert (await steer(client, h, run_id, action="pause")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.PAUSED

    other_case, other_seed = await seed(client, h, "other.example")
    foreign = await steer(client, h, run_id, action="pin", entity_id=other_seed)
    assert foreign.status_code == 409 and "not found in this case" in foreign.json()["detail"]

    stopped = await client.post(f"/api/v1/runs/{run_id}/stop", headers=h)
    assert stopped.status_code == 202 and stopped.json()["status"] == "completed"
    events = await events_of(client, run_id)
    assert events[-1][1] == "run_completed" and events[-1][2]["stopped"] is True
    assert (await steer(client, h, run_id, action="resume")).status_code == 409  # terminal

    manual = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": seed_id, "transform_id": "rdap.domain_registration"},
        headers=h,
    )
    refused = await steer(client, h, uuid.UUID(manual.json()["id"]), action="pause")
    assert refused.status_code == 409 and "agent and playbook runs" in refused.json()["detail"]
    assert (await steer(client, h, uuid.uuid4(), action="pause")).status_code == 404
    assert other_case != case_id


async def test_interrupted_run_pauses_with_its_state_and_resumes(
    client: AsyncClient, memory_app: Any
) -> None:
    """A worker timeout or shutdown cancels the job (live 2026-10-31: during a stalled planner
    call): the run pauses where it was instead of staying `running` forever, and Resume
    picks it up."""
    import asyncio

    app, factory = memory_app

    class CancelledPlanner(ScriptedPlanner):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            if self.calls == 0:
                self.calls += 1
                raise asyncio.CancelledError  # arq's job timeout lands here
            return await super().complete(req)

    planner = CancelledPlanner(STOP)
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    with pytest.raises(asyncio.CancelledError):
        await execute_run(run_id, deps)
    run = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert run["status"] == "paused" and run["checkpoints"]["agent_state"]["wave"] == 1
    events = await events_of(client, run_id)
    assert events[-1][1] == "run_paused" and "interrupted" in events[-1][2]["reason"]

    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert [e[2]["wave"] for e in events if e[1] == "wave_started"].count(0) == 1


async def test_cancelling_the_job_task_pauses_the_run(client: AsyncClient, memory_app: Any) -> None:
    """The real shape of arq's timeout: the job's task is cancelled from outside while the
    engine waits on the planner, not a CancelledError raised inside it."""
    import asyncio

    app, factory = memory_app
    waiting = asyncio.Event()

    class SlowPlanner(ScriptedPlanner):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            if self.calls == 0:
                self.calls += 1
                waiting.set()
                await asyncio.sleep(60)
            return await super().complete(req)

    deps = agent_deps(app, factory, SlowPlanner(STOP))
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    job = asyncio.create_task(execute_run(run_id, deps))
    await asyncio.wait_for(waiting.wait(), timeout=10)
    job.cancel()
    with pytest.raises(asyncio.CancelledError):
        await job
    run = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert run["status"] == "paused" and run["checkpoints"]["agent_state"]["wave"] == 1

    assert (await steer(client, h, run_id, action="resume")).status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED


async def test_orphaned_running_runs_are_closed_at_worker_start(
    client: AsyncClient, memory_app: Any
) -> None:
    from tia.db.models import Run
    from tia.engine.runs import recover_orphaned_runs

    app, factory = memory_app
    deps = agent_deps(app, factory, ScriptedPlanner(STOP))
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    async with factory() as session:
        dead = Run(case_id=uuid.UUID(case_id), workflow="pivot", mode="manual", status="running")
        session.add(dead)
        await session.commit()
        dead_id = dead.id
    assert await recover_orphaned_runs(deps) == 1
    run = (await client.get(f"/api/v1/runs/{dead_id}")).json()
    assert run["status"] == "failed"
    assert (await events_of(client, dead_id))[-1][2]["message"].startswith(
        "Run failed: interrupted"
    )
