import pytest
from httpx import AsyncClient

from tests.conftest import audit_jsonl, login


@pytest.mark.asyncio
async def test_stub_llm_writes_audit_and_jsonl_export(client: AsyncClient, memory_app) -> None:
    app, _ = memory_app
    csrf = await login(client, app)
    resp = await client.post(
        "/internal/stubs/llm/complete",
        json={"messages": [{"role": "user", "content": "hi"}], "task_type": "test"},
        headers={"x-csrf-token": csrf},
    )
    assert resp.status_code == 200
    export = await audit_jsonl(memory_app)
    assert '"category":"llm"' in export or '"category": "llm"' in export


@pytest.mark.asyncio
async def test_stub_hunt_and_export_audit(client: AsyncClient, memory_app) -> None:
    app, _ = memory_app
    csrf = await login(client, app)
    hunt = await client.post(
        "/internal/stubs/hunt/execute",
        json={"cql": "#event_simpleName=ProcessRollup2 | head(1)"},
        headers={"x-csrf-token": csrf},
    )
    assert hunt.status_code == 200
    exp = await client.post(
        "/internal/stubs/export",
        json={
            "case_id": "00000000-0000-0000-0000-000000000001",
            "format": "markdown",
            "options": {},
        },
        headers={"x-csrf-token": csrf},
    )
    assert exp.status_code == 200
    export = await audit_jsonl(memory_app)
    assert "api" in export
    assert "export" in export


@pytest.mark.asyncio
async def test_audit_export_is_admin_only(client: AsyncClient, memory_app) -> None:
    """Code review F-023: the export holds every case's trail, TLP:RED included."""
    from tests.test_auth_users import _login_as

    app, _ = memory_app
    csrf = await login(client, app)  # access-token session: no account, not an admin
    assert (await client.get("/audit/export.jsonl")).status_code == 403
    await client.post("/auth/logout", headers={"x-csrf-token": csrf})

    await _login_as(client, app, memory_app, "ana", role="analyst")
    assert (await client.get("/audit/export.jsonl")).status_code == 403

    await _login_as(client, app, memory_app, "root", role="admin")
    export = await client.get("/audit/export.jsonl")
    assert export.status_code == 200
    assert export.headers["content-type"].startswith("application/x-ndjson")


@pytest.mark.asyncio
async def test_stub_routes_are_not_mounted_outside_debug() -> None:
    """Code review F-039: the contract demos write audit rows, so a deployed stack has none."""
    from httpx import ASGITransport

    from tia.config.settings import Settings
    from tia.db.base import Base
    from tia.db.session import get_engine, init_db, reset_db_for_tests
    from tia.main import create_app

    reset_db_for_tests()
    settings = Settings(database_url="sqlite+aiosqlite:///:memory:", debug=False)
    init_db(settings)
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    app = create_app(settings)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost") as c:
            csrf = await login(c, app)
            stub = await c.post(
                "/internal/stubs/llm/complete",
                json={"messages": [{"role": "user", "content": "hi"}], "task_type": "test"},
                headers={"x-csrf-token": csrf},
            )
            assert stub.status_code == 404
            assert (await c.get("/healthz")).status_code == 200  # the rest of the app is there
    finally:
        await engine.dispose()
        reset_db_for_tests()
