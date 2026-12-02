"""Cases API (T1.24.a): CRUD, TLP, tags, seed import, audit, auth/CSRF."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import audit_jsonl, login


async def _authed(client: AsyncClient, app: Any) -> dict[str, str]:
    return {"x-csrf-token": await login(client, app)}


@pytest.mark.asyncio
async def test_case_lifecycle(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    h = await _authed(client, app)

    created = await client.post(
        "/api/v1/cases",
        json={"title": "  Volt Typhoon KV  ", "tlp": "AMBER+STRICT", "tags": ["apt", "apt", "kv"]},
        headers=h,
    )
    assert created.status_code == 201
    case = created.json()
    assert (case["title"], case["tlp"], case["tags"], case["status"]) == (
        "Volt Typhoon KV",
        "AMBER+STRICT",
        ["apt", "kv"],
        "open",
    )

    listed = (await client.get("/api/v1/cases")).json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == case["id"]

    updated = await client.patch(
        f"/api/v1/cases/{case['id']}", json={"status": "closed", "tlp": "RED"}, headers=h
    )
    assert updated.json()["status"] == "closed" and updated.json()["tlp"] == "RED"
    assert (await client.get("/api/v1/cases", params={"status": "open"})).json()["total"] == 0

    audit = await audit_jsonl(memory_app)
    assert '"action":"create"' in audit.replace(" ", "")
    assert '"action":"update"' in audit.replace(" ", "")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"title": ""},
        {"title": "x" * 501},
        {"title": "bad\x00title"},
        {"title": "ok", "tlp": "WHITE"},  # TLP 1.0 label, not TLP 2.0
        {"title": "ok", "tags": ["<script>"]},
        {"title": "ok", "tags": ["x" * 65]},
        {"title": "ok", "owner": "admin"},  # unknown field
    ],
)
async def test_case_validation(client: AsyncClient, memory_app: Any, body: dict[str, Any]) -> None:
    app, _ = memory_app
    h = await _authed(client, app)
    assert (await client.post("/api/v1/cases", json=body, headers=h)).status_code == 422


@pytest.mark.asyncio
async def test_seed_preview_and_import(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    h = await _authed(client, app)
    case_id = (await client.post("/api/v1/cases", json={"title": "c"}, headers=h)).json()["id"]
    paste = "hxxps://evil[.]example[.]com/a 45.63.60[.]39 10.1.2.3 payload.exe 45.63.60.39"

    preview = (await client.post("/api/v1/iocs/parse", json={"text": paste}, headers=h)).json()
    assert [s["type"] for s in preview["seeds"]] == ["url", "ipv4", "ipv4"]
    assert preview["rejected"] == ["payload.exe"] and preview["duplicates"] == 1
    assert (await client.get(f"/api/v1/cases/{case_id}/entities")).json() == []  # nothing stored

    first = (
        await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": paste}, headers=h)
    ).json()
    # T2.27: the URL brings its host as a seed (url, its host, two IPs).
    assert [s["value"] for s in first["added"]] == [
        "https://evil.example.com/a",
        "evil.example.com",
        "45.63.60.39",
        "10.1.2.3",
    ]
    assert first["already_in_case"] == []
    second = (
        await client.post(
            f"/api/v1/cases/{case_id}/seeds",
            json={"text": "45.63.60.39 evil.example.com"},
            headers=h,
        )
    ).json()
    assert [s["value"] for s in second["already_in_case"]] == ["45.63.60.39", "evil.example.com"]
    assert second["added"] == []

    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    assert len(entities) == 4
    private = next(e for e in entities if e["value"] == "10.1.2.3")
    assert private["attributes"] == {"non_routable": True, "seed": True}
    assert '"action":"seeds_import"' in (await audit_jsonl(memory_app)).replace(" ", "")


@pytest.mark.asyncio
async def test_seeds_are_case_scoped(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    h = await _authed(client, app)
    a = (await client.post("/api/v1/cases", json={"title": "a"}, headers=h)).json()["id"]
    b = (await client.post("/api/v1/cases", json={"title": "b"}, headers=h)).json()["id"]
    await client.post(f"/api/v1/cases/{a}/seeds", json={"text": "evil.example.com"}, headers=h)
    added = (
        await client.post(f"/api/v1/cases/{b}/seeds", json={"text": "evil.example.com"}, headers=h)
    ).json()["added"]
    assert len(added) == 1  # same IOC may live in another case
    assert len((await client.get(f"/api/v1/cases/{b}/entities")).json()) == 1


@pytest.mark.asyncio
async def test_unknown_case_is_404(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    h = await _authed(client, app)
    missing = uuid.uuid4()
    assert (await client.get(f"/api/v1/cases/{missing}")).status_code == 404
    assert (
        await client.post(f"/api/v1/cases/{missing}/seeds", json={"text": "x.com"}, headers=h)
    ).status_code == 404
    assert (await client.get("/api/v1/cases/not-a-uuid")).status_code == 422


@pytest.mark.asyncio
async def test_cases_require_session_and_csrf(client: AsyncClient, memory_app: Any) -> None:
    assert (await client.get("/api/v1/cases")).status_code == 401
    app, _ = memory_app
    await login(client, app)
    no_csrf = await client.post("/api/v1/cases", json={"title": "x"})
    assert no_csrf.status_code == 403


@pytest.mark.asyncio
async def test_delete_case_removes_its_data_and_keeps_the_records(
    client: AsyncClient, memory_app: Any
) -> None:
    from sqlalchemy import func, select

    from tia.db.models import ApiCall, AuditEvent, Entity, LLMCall, Run, RunEvent

    app, factory = memory_app
    h = await _authed(client, app)
    doomed = (await client.post("/api/v1/cases", json={"title": "doomed"}, headers=h)).json()
    kept = (await client.post("/api/v1/cases", json={"title": "kept"}, headers=h)).json()
    for case in (doomed, kept):
        await client.post(
            f"/api/v1/cases/{case['id']}/seeds", json={"text": "evil.example.com"}, headers=h
        )
    doomed_id = uuid.UUID(doomed["id"])
    async with factory() as session:
        run = Run(case_id=doomed_id, workflow="pivot", mode="manual", status="completed")
        session.add(run)
        await session.flush()
        session.add(RunEvent(run_id=run.id, seq=1, event_type="run_started", payload={}))
        session.add(
            LLMCall(
                case_id=doomed_id, run_id=run.id, provider="mistral", model="m", prompt_hash="x"
            )
        )
        session.add(ApiCall(case_id=doomed_id, source="virustotal", transform_id="t"))
        await session.commit()

    assert (await client.delete(f"/api/v1/cases/{doomed['id']}")).status_code == 403  # CSRF
    deleted = await client.delete(f"/api/v1/cases/{doomed['id']}", headers=h)
    assert deleted.status_code == 204
    assert (await client.get(f"/api/v1/cases/{doomed['id']}")).status_code == 404
    assert (await client.delete(f"/api/v1/cases/{doomed['id']}", headers=h)).status_code == 404
    assert len((await client.get(f"/api/v1/cases/{kept['id']}/entities")).json()) == 1

    async with factory() as session:
        count = lambda model: select(func.count()).select_from(model)  # noqa: E731
        assert await session.scalar(count(Run)) == 0
        assert await session.scalar(count(RunEvent)) == 0
        assert await session.scalar(count(Entity)) == 1  # the other case's seed
        # Cost and quota records survive, detached from the deleted case.
        assert await session.scalar(count(LLMCall).where(LLMCall.case_id.is_(None))) == 1
        assert await session.scalar(count(ApiCall).where(ApiCall.case_id.is_(None))) == 1
        # Audit rows are append-only (F-024): the earlier ones keep the deleted case's id, and
        # the deletion is its own row.
        kept = (
            await session.scalars(select(AuditEvent.action).where(AuditEvent.case_id == doomed_id))
        ).all()
        assert "create" in kept
        detached = (
            await session.scalars(select(AuditEvent.action).where(AuditEvent.case_id.is_(None)))
        ).all()
        assert "delete" in detached


@pytest.mark.asyncio
async def test_delete_refuses_a_case_with_an_active_run(
    client: AsyncClient, memory_app: Any
) -> None:
    from tia.db.models import Run

    app, factory = memory_app
    h = await _authed(client, app)
    case = (await client.post("/api/v1/cases", json={"title": "busy"}, headers=h)).json()
    async with factory() as session:
        session.add(
            Run(case_id=uuid.UUID(case["id"]), workflow="pivot", mode="agentic", status="running")
        )
        await session.commit()
    refused = await client.delete(f"/api/v1/cases/{case['id']}", headers=h)
    assert refused.status_code == 409 and "stop them first" in refused.json()["detail"]
    assert (await client.get(f"/api/v1/cases/{case['id']}")).status_code == 200
