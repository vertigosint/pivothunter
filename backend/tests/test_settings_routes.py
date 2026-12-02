"""Settings API (T1.27): keys are never returned, defaults and model preferences are admin-only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import AsyncClient

from tests.conftest import login
from tests.test_memory import admin
from tia.api.routes import settings_routes
from tia.gateway.sources import accounts

FAKE_KEY = "sk-test-0123456789abcdef"  # not a real key  # gitleaks:allow


@pytest.fixture(autouse=True)
def secrets_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("TIA_SECRET_STORE", "file")
    monkeypatch.setenv("TIA_SECRETS_DIR", str(tmp_path))
    (tmp_path / "shodan").write_text(FAKE_KEY)
    (tmp_path / "mistral").write_text(FAKE_KEY)
    settings_routes._last_test.clear()
    return tmp_path


async def test_settings_show_key_status_never_the_key(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    await login(client, app)
    resp = await client.get("/api/v1/settings")
    assert resp.status_code == 200
    assert FAKE_KEY not in resp.text
    body = resp.json()
    rows = {r["name"]: r for r in body["sources"]}
    assert rows["shodan"]["key"] == "set" and rows["shodan"]["testable"]
    assert rows["censys"]["key"] == "missing" and not rows["censys"]["testable"]
    assert rows["crtsh"]["key"] == "not_needed"
    assert rows["urlscan"]["local"] == {"used": 0, "limit": 1000, "window": "day"}
    assert rows["censys"]["local"]["window"] == "month"
    assert body["run_defaults"]["agent"]["max_api_credits"] == 2
    tasks = {t["task"]: t for t in body["llm"]["tasks"]}
    assert tasks["pivot_planning"]["preferred"] is None
    assert {"anthropic/claude-sonnet-5-5", "mistral/mistral-large-4-0"} <= {
        m["ref"] for m in body["llm"]["models"]
    }
    packs = {p["name"]: p for p in body["skills"]["packs"]}
    assert packs["infra-pivoting"]["approval"] in {"approved", "changed", "unapproved"}
    assert len(packs["infra-pivoting"]["hash"]) == 12


async def test_changing_defaults_and_routing_takes_an_admin(
    client: AsyncClient, memory_app: Any
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}  # token session, no admin account behind it
    body = {"agent": {"max_api_credits": 3}, "playbook": {"max_api_credits": 1}}
    resp = await client.put("/api/v1/settings/run-defaults", json=body, headers=h)
    assert resp.status_code == 403
    routing = {"preferred": {"pivot_planning": "mistral/mistral-large-4-0"}}
    resp = await client.put("/api/v1/settings/llm-routing", json=routing, headers=h)
    assert resp.status_code == 403


async def test_admin_sets_defaults_and_a_preferred_model(
    client: AsyncClient, memory_app: Any
) -> None:
    h = await admin(client)
    body = {"agent": {"max_api_credits": 3, "max_waves": 2}, "playbook": {"max_api_credits": 1}}
    no_csrf = await client.put("/api/v1/settings/run-defaults", json=body)
    assert no_csrf.status_code == 403
    saved = await client.put("/api/v1/settings/run-defaults", json=body, headers=h)
    assert saved.status_code == 200 and saved.json()["agent"]["max_waves"] == 2
    read = (await client.get("/api/v1/settings/run-defaults")).json()
    assert read["agent"]["max_api_credits"] == 3 and read["playbook"]["max_api_credits"] == 1
    too_much = {"agent": {"max_api_credits": 999}}
    bad = await client.put("/api/v1/settings/run-defaults", json=too_much, headers=h)
    assert bad.status_code == 422

    # T2.26: the provider choices are defaults too, typed and bounded like the run's.
    providers = {
        "agent": {"preferred_source": "zoomeye", "source_limits": {"zoomeye": 20, "censys": 1}},
        "playbook": {"max_api_credits": 1},
    }
    saved = await client.put("/api/v1/settings/run-defaults", json=providers, headers=h)
    assert saved.status_code == 200, saved.text
    read = (await client.get("/api/v1/settings/run-defaults")).json()["agent"]
    assert read["preferred_source"] == "zoomeye"
    assert read["source_limits"] == {"zoomeye": 20, "censys": 1}
    for wrong in (
        {"preferred_source": "virustotal"},
        {"source_limits": {"shodan": 2}},
        {"source_limits": {"netlas": 1001}},
    ):
        resp = await client.put("/api/v1/settings/run-defaults", json={"agent": wrong}, headers=h)
        assert resp.status_code == 422, wrong

    ok = await client.put(
        "/api/v1/settings/llm-routing",
        json={"preferred": {"pivot_planning": "mistral/mistral-large-4-0"}},
        headers=h,
    )
    assert ok.status_code == 200
    tasks = {t["task"]: t for t in ok.json()["tasks"]}
    assert tasks["pivot_planning"]["preferred"] == "mistral/mistral-large-4-0"
    for wrong in (
        {"pivot_planning": "openai/gpt-x"},
        {"no_such_task": "mistral/mistral-small-2603"},
    ):
        resp = await client.put(
            "/api/v1/settings/llm-routing", json={"preferred": wrong}, headers=h
        )
        assert resp.status_code == 422
    cleared = await client.put(
        "/api/v1/settings/llm-routing", json={"preferred": {"pivot_planning": None}}, headers=h
    )
    assert {t["task"]: t for t in cleared.json()["tasks"]}["pivot_planning"]["preferred"] is None


async def test_connection_test_reports_status_without_the_key(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}

    async def fake_shodan(http: httpx.AsyncClient, key: str) -> accounts.AccountCheck:
        assert key == FAKE_KEY
        return accounts.AccountCheck("ok", "Key accepted.", {"remaining": 97, "window": "month"})

    monkeypatch.setattr(accounts, "check_shodan", fake_shodan)
    resp = await client.post("/api/v1/settings/sources/shodan/test", headers=h)
    assert resp.status_code == 200 and FAKE_KEY not in resp.text
    assert resp.json()["quota"]["remaining"] == 97
    again = await client.post("/api/v1/settings/sources/shodan/test", headers=h)
    assert again.status_code == 429
    unchecked = await client.post("/api/v1/settings/sources/censys/test", headers=h)
    assert unchecked.json()["status"] == "unchecked"
    absent = (await client.post("/api/v1/settings/sources/urlscan/test", headers=h)).json()
    assert absent["status"] == "rejected" and "tia secrets set urlscan" in absent["message"]
    assert (await client.post("/api/v1/settings/sources/nope/test", headers=h)).status_code == 404


def _transport(status: int, body: Any) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler)


async def test_account_checks_read_typed_numbers_only() -> None:
    shodan_body = {"query_credits": 98, "plan": "<script>", "scan_credits": 0}
    async with httpx.AsyncClient(transport=_transport(200, shodan_body)) as http:
        shodan = await accounts.check_shodan(http, FAKE_KEY)
    assert shodan.status == "ok" and shodan.quota["remaining"] == 98
    assert "plan" not in shodan.quota  # provider text that is not a plain plan name stays out

    day = {"limit": 1000, "used": 1, "remaining": 999, "reset": "x"}
    body = {"limits": {"search": {"day": day}}}
    async with httpx.AsyncClient(transport=_transport(200, body)) as http:
        urlscan = await accounts.check_urlscan(http, FAKE_KEY)
    assert urlscan.quota == {
        "remaining": 999,
        "used": 1,
        "limit": 1000,
        "unit": "searches",
        "window": "day",
    }

    # ZoomEye (T2.23): the live answer also holds the account's username, e-mail and phone.
    zoomeye_body = {
        "code": 60000,
        "data": {
            "username": "someone",
            "email": "someone@example.com",
            "phone": "+10000000000",
            "subscription": {"plan": "Community", "points": 20000, "zoomeye_points": 1000000},
        },
    }
    async with httpx.AsyncClient(transport=_transport(200, zoomeye_body)) as http:
        zoomeye = await accounts.check_zoomeye(http, FAKE_KEY)
    assert zoomeye.status == "ok"
    assert zoomeye.quota == {
        "remaining": 1_020_000,
        "unit": "points",
        "window": "month",
        "plan": "Community",
    }
    assert "someone" not in zoomeye.message + json.dumps(zoomeye.quota)

    async with httpx.AsyncClient(transport=_transport(401, {"error": FAKE_KEY})) as http:
        refused = await accounts.check_mistral(http, FAKE_KEY)
    assert refused.status == "rejected" and FAKE_KEY not in refused.message


async def test_a_transport_error_never_carries_the_url() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(boom)) as http:
        with pytest.raises(ConnectionError) as exc:
            await accounts.check_shodan(http, FAKE_KEY)
    assert FAKE_KEY not in str(exc.value)


async def test_settings_show_the_monthly_credits_spent(
    client: AsyncClient, memory_app: Any
) -> None:
    """T1.41 / F-008, F-009: Shodan and Censys show the month's credits from `source_credits`
    (what the shared budget really counts), with their caps."""
    from datetime import UTC, datetime

    from tia.db.models import SourceCredit

    app, factory = memory_app
    async with factory() as session:
        now = datetime.now(UTC)
        session.add_all(
            [
                SourceCredit(source="shodan", units=1, state="spent", created_at=now),
                SourceCredit(source="shodan", units=1, state="reserved", created_at=now),
                SourceCredit(source="censys", units=1, state="spent", created_at=now),
            ]
        )
        await session.commit()
    await login(client, app)
    rows = {r["name"]: r for r in (await client.get("/api/v1/settings")).json()["sources"]}
    assert rows["shodan"]["local"] == {"used": 2, "limit": 100, "window": "month"}
    assert rows["censys"]["local"]["used"] == 1 and rows["censys"]["local"]["window"] == "month"
