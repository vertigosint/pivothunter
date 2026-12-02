"""Playbook mode (T2.06): loader fail-closed, deterministic execution, budgets, steering, API.

The repo playbooks are exercised end to end on the in-memory app with fake sources; the budget,
stop and resume paths use a two-step playbook injected via monkeypatch.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml
from httpx import AsyncClient

from tests.test_runs import FakeSource, crtsh_result, parse_sse, seed, wire
from tia.contracts.sources import SourceResult
from tia.engine.playbook import Playbook, PlaybookBudget, load_playbooks, run_playbook
from tia.engine.runs import RunStatus, execute_run
from tia.engine.transforms.catalog import load_transform_specs

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG = REPO_ROOT / "catalog" / "transforms"
PLAYBOOKS = REPO_ROOT / "catalog" / "playbooks"


def _specs() -> dict[str, Any]:
    return load_transform_specs(CATALOG)


# --- loader --------------------------------------------------------------------------------


def test_repo_playbooks_load_and_are_passive() -> None:
    playbooks = load_playbooks(PLAYBOOKS, _specs())
    assert {"infra_standard", "cert_reuse", "phishing_site"} <= set(playbooks)
    specs = _specs()
    for pb in playbooks.values():
        assert 1 <= len(pb.steps) <= 50
        for step in pb.steps:
            assert step.transform in specs
            assert specs[step.transform].opsec == "passive"


def _write(tmp_path: Path, payload: Any) -> Path:
    path = tmp_path / "pb.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


def _pb(step: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    base = {
        "id": "ok_id",
        "title": "A title",
        "description": "long enough text",
        "steps": [step],
    }
    return {"playbooks": [{**base, **overrides}]}


@pytest.mark.parametrize(
    "payload",
    [
        _pb({"transform": "crtsh.domain_to_certs"}, id="bad id!"),
        _pb({"transform": "crtsh.domain_to_certs"}, steps=[]),
        _pb({"transform": "nope.nope"}),  # not in the catalog
        _pb({"transform": "dns.ip_ptr"}),  # active transform
        {  # duplicate transform in one playbook
            "playbooks": [
                {
                    "id": "ok_id",
                    "title": "A title",
                    "description": "long enough text",
                    "steps": [
                        {"transform": "crtsh.domain_to_certs"},
                        {"transform": "crtsh.domain_to_certs"},
                    ],
                }
            ]
        },
        _pb({"transform": "crtsh.domain_to_certs", "surprise": 1}),  # extra field
        _pb({"transform": "crtsh.domain_to_certs", "when": {"source_enabled": "Bad Name!"}}),
        {"nope": []},  # wrong top-level key
    ],
)
def test_loader_rejects_bad_playbooks(tmp_path: Path, payload: Any) -> None:
    _write(tmp_path, payload)
    with pytest.raises(ValueError):
        load_playbooks(tmp_path, _specs())


def test_loader_skips_enrichment_file_and_rejects_duplicates(tmp_path: Path) -> None:
    good = {
        "playbooks": [
            {
                "id": "mini",
                "title": "Mini playbook",
                "description": "one free step for tests",
                "steps": [{"transform": "crtsh.domain_to_certs"}],
            }
        ]
    }
    _write(tmp_path, good)
    (tmp_path / "enrichment.yaml").write_text(
        yaml.safe_dump({"enrichment": {"domain": ["crtsh.domain_to_certs"]}}), encoding="utf-8"
    )
    playbooks = load_playbooks(tmp_path, _specs())
    assert list(playbooks) == ["mini"]
    _write(tmp_path, good)  # same id in a second file
    (tmp_path / "again.yaml").write_text(yaml.safe_dump(good), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_playbooks(tmp_path, _specs())


# --- API -----------------------------------------------------------------------------------


async def test_playbook_api_list_estimate_and_validation(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    wire(app, factory, {})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    listed = (await client.get("/api/v1/playbooks")).json()
    assert {p["id"] for p in listed} >= {"infra_standard", "cert_reuse", "phishing_site"}
    standard = next(p for p in listed if p["id"] == "infra_standard")
    assert standard["steps"][0]["transform"] == "rdap.domain_registration"
    assert all("api_credits" in s and "quota_requests" in s for s in standard["steps"])

    est = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/infra_standard/estimate",
        json={"budget": {"max_api_credits": 2, "max_nodes": 300}},
        headers=h,
    )
    assert est.status_code == 200
    body = est.json()
    assert body["playbook"] == "infra_standard"
    domain_steps = [s for s in body["steps"] if s["input"] == "domain"]
    assert domain_steps and all(s["entities_now"] == 1 for s in domain_steps)  # one seed

    bad = await client.post(f"/api/v1/cases/{case_id}/playbooks/nope/runs", json={}, headers=h)
    assert bad.status_code == 422
    est_bad = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/nope/estimate", json={}, headers=h
    )
    assert est_bad.status_code == 404

    empty_case = (await client.post("/api/v1/cases", json={"title": "empty"}, headers=h)).json()[
        "id"
    ]
    no_seeds = await client.post(
        f"/api/v1/cases/{empty_case}/playbooks/infra_standard/runs", json={}, headers=h
    )
    assert no_seeds.status_code == 422 and "seed" in no_seeds.json()["detail"]


async def login_h(client: AsyncClient, app: Any) -> str:
    from tests.conftest import login

    return await login(client, app)


# --- execution -----------------------------------------------------------------------------


async def test_playbook_run_is_deterministic_and_idempotent(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    crtsh = FakeSource("crtsh", crtsh_result())
    rdap = FakeSource("rdap", SourceResult(entities=[], relationships=[]))
    deps, dispatcher = wire(app, factory, {"crtsh": crtsh, "rdap": rdap})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    created = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/infra_standard/runs",
        json={"budget": {"max_api_credits": 0, "max_nodes": 300}},
        headers=h,
    )
    assert created.status_code == 202
    run = created.json()
    assert run["mode"] == "playbook" and run["status"] == "queued"
    run_id = uuid.UUID(run["id"])
    assert dispatcher.run_ids == [run_id]

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    types = [e[1] for e in events]
    assert "run_completed" in types
    waves = [e[2] for e in events if e[1] == "wave_started"]
    assert waves and all(
        w["mode"] == "playbook" and w["playbook"] == "infra_standard" for w in waves
    )
    # free steps ran (rdap + the three crt.sh steps); paid/unavailable steps skipped, not failed
    results = [e[2] for e in events if e[1] == "pivot_result"]
    assert results and any("crtsh" in r.get("transform_id", "") for r in results)
    skips = [e[2] for e in events if e[1] == "pivot_skipped"]
    # shodan.cert_to_hosts (1 credit) is skipped at budget 0
    assert any("credit budget" in s.get("reason", "") for s in skips)
    done = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert done["status"] == "completed"
    completed = events[-1][2]
    assert completed["status"] == "completed" and "infra_standard" in completed["message"]

    graph = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()
    cert_types = {e["type"] for e in graph["entities"]}
    assert "x509_certificate" in cert_types  # crt.sh steps produced certificates
    assert rdap.calls == 1 and crtsh.calls >= 2  # domain steps + cert_fingerprint per cert


async def test_playbook_rerun_skips_done_pairs(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(transform, entity) pairs already executed in the case are never re-executed."""
    app, factory = memory_app
    rdap = FakeSource("rdap", SourceResult(entities=[], relationships=[]))  # empty: no growth
    deps, _ = wire(app, factory, {"rdap": rdap})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    mini = {
        "mini": Playbook.model_validate(
            {
                "id": "mini",
                "title": "Mini free playbook",
                "description": "one free step, empty source: the graph cannot grow",
                "steps": [{"transform": "rdap.domain_registration"}],
            }
        )
    }
    monkeypatch.setattr("tia.engine.playbook.load_playbooks", lambda *a, **k: mini)
    monkeypatch.setattr("tia.api.routes.playbook_routes.load_playbooks", lambda *a, **k: mini)

    for i in range(2):
        created = await client.post(
            f"/api/v1/cases/{case_id}/playbooks/mini/runs", json={}, headers=h
        )
        assert created.status_code == 202
        run_id = uuid.UUID(created.json()["id"])
        assert await execute_run(run_id, deps) is RunStatus.COMPLETED
        events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
        results = [e for e in events if e[1] == "pivot_result"]
        if i == 0:
            assert rdap.calls == 1 and len(results) == 1  # first run executed the only pair
        else:
            assert rdap.calls == 1 and not results  # pair already done: nothing executed
    assert rdap.calls == 1


async def test_playbook_budget_skips_paid_steps_without_calling_the_source(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, factory = memory_app
    shodan = FakeSource("shodan", SourceResult(entities=[], relationships=[]))
    deps, _ = wire(app, factory, {"shodan": shodan})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    # give the case a certificate so the paid step has an input entity (prefixed seed syntax)
    await client.post(
        f"/api/v1/cases/{case_id}/seeds",
        json={"text": "x509_certificate:e47c6acb33bd038c9df7f773e3422d85f8b9eecd"},
        headers=h,
    )

    mini = {
        "mini": Playbook.model_validate(
            {
                "id": "mini",
                "title": "Mini paid playbook",
                "description": "one paid step, budget zero",
                "steps": [{"transform": "shodan.cert_to_hosts"}],
            }
        )
    }
    monkeypatch.setattr("tia.engine.playbook.load_playbooks", lambda *a, **k: mini)
    monkeypatch.setattr("tia.api.routes.playbook_routes.load_playbooks", lambda *a, **k: mini)

    created = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/mini/runs",
        json={"budget": {"max_api_credits": 0, "max_nodes": 300}},
        headers=h,
    )
    assert created.status_code == 202
    run_id = uuid.UUID(created.json()["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert shodan.calls == 0  # the paid step never reached the source
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    skip = next(e[2] for e in events if e[1] == "pivot_skipped")
    assert skip["transform_id"] == "shodan.cert_to_hosts" and skip["retryable"] is True
    assert "credit budget" in skip["reason"]


async def test_playbook_credit_budget_is_checked_before_every_paid_call(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Code review F-001: one paid step on N entities never spends past max_api_credits."""
    app, factory = memory_app
    ips = [f"8.8.4.{i}" for i in range(1, 6)]
    censys = FakeSource("censys", SourceResult(entities=[], relationships=[]))
    deps, _ = wire(app, factory, {"censys": censys})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    added = await client.post(
        f"/api/v1/cases/{case_id}/seeds", json={"text": " ".join(ips)}, headers=h
    )
    assert added.status_code in (200, 201), added.text

    mini = {
        "mini": Playbook.model_validate(
            {
                "id": "mini",
                "title": "Mini paid playbook",
                "description": "one paid step on five entities, budget two",
                "steps": [{"transform": "censys.ip_host"}],
            }
        )
    }
    monkeypatch.setattr("tia.engine.playbook.load_playbooks", lambda *a, **k: mini)
    monkeypatch.setattr("tia.api.routes.playbook_routes.load_playbooks", lambda *a, **k: mini)

    created = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/mini/runs",
        json={"budget": {"max_api_credits": 2, "max_nodes": 300}},
        headers=h,
    )
    assert created.status_code == 202
    run_id = uuid.UUID(created.json()["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert censys.calls == 2  # 1 credit per lookup, budget 2: the other three never left
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    skip = next(e[2] for e in events if e[1] == "pivot_skipped")
    assert skip["reason"] == "API credit budget" and skip["retryable"] is True
    assert skip["skipped_entities"] == 3
    budget = [e[2] for e in events if e[1] == "budget_update"][-1]
    assert budget["api_credits_used"] == 2


async def test_playbook_stop_and_steering_gate(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    crtsh = FakeSource("crtsh", crtsh_result())
    deps, dispatcher = wire(app, factory, {"crtsh": crtsh})
    h = {"x-csrf-token": await login_h(client, app)}
    case_id, seed_entity_id = await seed(client, h, "example.com")

    # Stop before execution: the run completes without any source call.
    created = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/infra_standard/runs", json={}, headers=h
    )
    run_id = uuid.UUID(created.json()["id"])
    await client.post(f"/api/v1/runs/{run_id}/stop", headers=h)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert crtsh.calls == 0

    # Full run first: every (transform, entity) pair becomes done in this case.
    first = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/infra_standard/runs", json={}, headers=h
    )
    assert await execute_run(uuid.UUID(first.json()["id"]), deps) is RunStatus.COMPLETED
    calls_after_first = crtsh.calls
    assert calls_after_first > 0

    # steering gate: pause/resume allowed on playbook runs, budget/hint rejected (planner-only)
    run2 = uuid.UUID(
        (
            await client.post(
                f"/api/v1/cases/{case_id}/playbooks/infra_standard/runs", json={}, headers=h
            )
        ).json()["id"]
    )
    pause = await client.post(f"/api/v1/runs/{run2}/steer", json={"action": "pause"}, headers=h)
    assert pause.status_code == 202
    budget = await client.post(
        f"/api/v1/runs/{run2}/steer",
        json={"action": "budget", "budget": {"max_api_credits": 5}},
        headers=h,
    )
    assert budget.status_code == 409 and "planner-only" in budget.json()["detail"]
    # the pause flag is honoured at the first step: the run pauses without new calls
    assert await execute_run(run2, deps) is RunStatus.PAUSED
    assert crtsh.calls == calls_after_first
    resume = await client.post(f"/api/v1/runs/{run2}/steer", json={"action": "resume"}, headers=h)
    assert resume.status_code == 202 and resume.json()["status"] == "queued"
    assert dispatcher.run_ids[-1] == run2
    # resumed: the pairs done by the first run are skipped — no pivot runs again on the seed
    assert await execute_run(run2, deps) is RunStatus.COMPLETED
    events2 = parse_sse((await client.get(f"/api/v1/runs/{run2}/stream")).text)
    rerun = [
        e[2] for e in events2 if e[1] == "pivot_result" and e[2].get("entity_id") == seed_entity_id
    ]
    assert not rerun


async def test_run_playbook_unknown_id_raises(memory_app: Any) -> None:
    app, factory = memory_app
    deps, _ = wire(app, factory, {})
    from tia.engine.runs import RunError

    with pytest.raises(RunError, match="unknown playbook"):
        await run_playbook(
            uuid.uuid4(), uuid.uuid4(), {"playbook_id": "nope"}, {}, deps, _events(deps)
        )


def _events(deps: Any) -> Any:
    from tia.engine.runs import EventLog

    return EventLog(deps.session_factory, uuid.uuid4())


def test_playbook_budget_schema() -> None:
    with pytest.raises(ValueError):
        PlaybookBudget.model_validate({"max_api_credits": 21})
    with pytest.raises(ValueError):
        PlaybookBudget.model_validate({"surprise": 1})
    assert PlaybookBudget().max_api_credits == 2
