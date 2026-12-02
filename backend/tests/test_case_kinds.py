"""Case kinds (T1.37, ADR-0012): a pivot case never reads GitHub, a framework case never pivots."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import audit_jsonl, login
from tia.cases.kinds import ALLOWED, CaseAction, CaseKind, CaseKindError, allows
from tia.codeanalysis.service import CodeAnalysisBudget, create_code_analysis_run
from tia.engine.agent import AgentBudget
from tia.engine.playbook import PlaybookBudget
from tia.engine.runs import create_agent_run, create_manual_run, create_playbook_run

REPO = "https://github.com/octo/tool"


async def _new_case(client: AsyncClient, h: dict[str, str], **body: Any) -> dict[str, Any]:
    created = await client.post("/api/v1/cases", json={"title": "k", **body}, headers=h)
    assert created.status_code == 201, created.text
    return dict(created.json())


def test_the_kinds_share_no_restricted_action() -> None:
    # Pivot and framework share only their rules (T2.29) and queries; a trends case shares
    # nothing with either (T1.38, ADR-0013).
    assert ALLOWED[CaseKind.PIVOT] & ALLOWED[CaseKind.FRAMEWORK] == {
        CaseAction.HUNT,
        CaseAction.RULES,
    }
    assert not ALLOWED[CaseKind.TRENDS] & (ALLOWED[CaseKind.PIVOT] | ALLOWED[CaseKind.FRAMEWORK])
    assert set().union(*ALLOWED.values()) == set(CaseAction)
    assert not allows("unknown", CaseAction.SEEDS)  # an unknown kind accepts nothing


@pytest.mark.asyncio
async def test_kind_is_chosen_at_creation_and_never_changes(
    client: AsyncClient, memory_app: Any
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}

    assert (await _new_case(client, h))["kind"] == "pivot"  # older clients: pivot
    framework = await _new_case(client, h, kind="framework")
    assert framework["kind"] == "framework"
    bad = await client.post("/api/v1/cases", json={"title": "k", "kind": "other"}, headers=h)
    assert bad.status_code == 422

    patched = await client.patch(
        f"/api/v1/cases/{framework['id']}", json={"kind": "pivot"}, headers=h
    )
    assert patched.status_code == 422  # not an updatable field
    assert (await client.get(f"/api/v1/cases/{framework['id']}")).json()["kind"] == "framework"

    listed = (await client.get("/api/v1/cases", params={"kind": "framework"})).json()
    assert [c["id"] for c in listed["items"]] == [framework["id"]]
    assert (await client.get("/api/v1/cases", params={"kind": "pivot"})).json()["total"] == 1

    audit = (await audit_jsonl(memory_app)).replace(" ", "")
    assert '"kind":"framework"' in audit


@pytest.mark.asyncio
async def test_a_pivot_case_never_starts_a_code_analysis(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    h = {"x-csrf-token": await login(client, app)}
    pivot = await _new_case(client, h)

    seeded = await client.post(
        f"/api/v1/cases/{pivot['id']}/seeds", json={"text": "203.0.113.7"}, headers=h
    )
    assert seeded.status_code == 200, seeded.text
    refused = await client.post(
        f"/api/v1/cases/{pivot['id']}/code-analysis", json={"url": REPO}, headers=h
    )
    assert refused.status_code == 409
    assert "framework case" in refused.json()["detail"]

    async with factory() as session:  # the service refuses too (CLI, later callers)
        with pytest.raises(CaseKindError):
            await create_code_analysis_run(
                session,
                case_id=uuid.UUID(pivot["id"]),
                url=REPO,
                ref=None,
                budget=CodeAnalysisBudget(),
            )
    runs = (await client.get(f"/api/v1/cases/{pivot['id']}/code-analysis")).json()
    assert runs == []


@pytest.mark.asyncio
async def test_a_framework_case_takes_no_indicator_and_runs_no_pivot(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    h = {"x-csrf-token": await login(client, app)}
    framework = await _new_case(client, h, kind="framework")
    case_id = uuid.UUID(framework["id"])

    seeded = await client.post(
        f"/api/v1/cases/{case_id}/seeds", json={"text": "203.0.113.7\nevil.example"}, headers=h
    )
    assert seeded.status_code == 409
    assert seeded.json()["detail"] == "Indicators can only be added to a pivot case."
    assert (await client.get(f"/api/v1/cases/{case_id}/entities")).json() == []

    async with factory() as session:
        with pytest.raises(CaseKindError):
            await create_manual_run(
                session,
                case_id=case_id,
                entity_id=uuid.uuid4(),
                transform_id="shodan.host_lookup",
                specs={},
                available=lambda _source: True,
                max_api_credits=1,
            )
        with pytest.raises(CaseKindError):
            await create_agent_run(
                session, case_id=case_id, budget=AgentBudget(), llm_available=True
            )
        with pytest.raises(CaseKindError):
            await create_playbook_run(
                session,
                case_id=case_id,
                playbook_id="enrichment",
                budget=PlaybookBudget(),
                playbooks={},
            )


@pytest.mark.asyncio
async def test_a_missing_case_is_still_not_found(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    h = {"x-csrf-token": await login(client, app)}
    missing = uuid.uuid4()
    assert (
        await client.post(f"/api/v1/cases/{missing}/code-analysis", json={"url": REPO}, headers=h)
    ).status_code == 404
    async with factory() as session:
        with pytest.raises(LookupError):
            await create_agent_run(
                session, case_id=missing, budget=AgentBudget(), llm_available=True
            )
