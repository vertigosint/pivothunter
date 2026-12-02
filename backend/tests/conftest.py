from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import tia.db.models  # noqa: F401
from tia.config.settings import Settings
from tia.db.base import Base
from tia.db.session import get_engine, init_db, reset_db_for_tests
from tia.main import create_app


@pytest.fixture(autouse=True)
def _no_os_keychain(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never read the OS keychain: on a dev machine it holds the analyst's real keys, and
    a CI runner has none (NoKeyringError). Secrets come from `TIA_SECRET_<NAME>`, normally unset;
    a test that needs another store sets `TIA_SECRET_STORE` itself."""
    monkeypatch.setenv("TIA_SECRET_STORE", "env")


@pytest.fixture(autouse=True)
def _blobs_in_tmp(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Raw responses a test fetches go to a temporary directory, never `backend/.data`."""
    monkeypatch.setenv("TIA_BLOB_ROOT", str(tmp_path_factory.mktemp("blobs")))
    # The live MISP warning lists (T1.47) are never fetched by a test: no automatic refresh,
    # and an empty cache (a test that needs lists builds its own feed from the fixtures).
    monkeypatch.setenv("TIA_WARNINGLISTS_REFRESH_HOURS", "0")
    monkeypatch.setenv("TIA_WARNINGLIST_CACHE_DIR", str(tmp_path_factory.mktemp("warninglists")))


@pytest.fixture
async def memory_app() -> AsyncGenerator[tuple[object, async_sessionmaker[AsyncSession]], None]:
    reset_db_for_tests()
    settings = Settings(database_url="sqlite+aiosqlite:///:memory:", debug=True)
    init_db(settings)
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    from tia.db import session as db_session

    assert db_session._session_factory is not None
    app = create_app(settings)
    yield app, db_session._session_factory
    # Close pooled aiosqlite connections before the test's event loop closes.
    await engine.dispose()
    reset_db_for_tests()


@pytest.fixture
async def client(memory_app) -> AsyncGenerator[AsyncClient, None]:
    app, _ = memory_app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as ac:
        yield ac


async def login(client: AsyncClient, app: object) -> str:
    # The token is console-only; tests read it from app state like an analyst reads the console.
    token = app.state.auth.access_token  # type: ignore[attr-defined]
    login_resp = await client.post("/auth/login", json={"token": token})
    return login_resp.json()["csrf_token"]


async def audit_jsonl(memory_app: Any) -> str:
    """The audit export, read straight from the database: `/audit/export.jsonl` is admin-only
    (code review F-023) and most tests sign in with the access token, not as an admin."""
    from tia.audit.service import iter_audit_jsonl

    _, factory = memory_app
    async with factory() as session:
        return await iter_audit_jsonl(session)
