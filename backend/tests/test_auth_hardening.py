"""Regression tests for local-access hardening (spec §9.4)."""

from __future__ import annotations

import time

import pytest
from httpx import ASGITransport, AsyncClient

from tests.conftest import login
from tia.api.auth import AuthState, host_allowed
from tia.config.settings import Settings
from tia.main import create_app


def _client(app: object, base_url: str = "http://localhost") -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url=base_url)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_access_token_is_never_served_over_http() -> None:
    app = create_app(Settings(debug=True))
    token = app.state.auth.access_token
    async with _client(app) as client:
        for path in ("/auth/token", "/healthz", "/openapi.json", "/docs"):
            response = await client.get(path)
            assert token not in response.text, path
        assert (await client.get("/auth/token")).status_code in {401, 404, 405}


@pytest.mark.asyncio
async def test_openapi_requires_session_and_debug(memory_app) -> None:
    # memory_app: in-memory DB (/auth/login reads the user store since T2.13); a second app on
    # the same engine shares it because init_db is a no-op once initialized.
    debug_app, _ = memory_app
    async with _client(debug_app) as client:
        assert (await client.get("/openapi.json")).status_code == 401
        await login(client, debug_app)
        assert (await client.get("/openapi.json")).status_code == 200

    prod_app = create_app(Settings(debug=False))
    async with _client(prod_app) as client:
        await login(client, prod_app)
        assert (await client.get("/openapi.json")).status_code == 404


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("localhost", True),
        ("localhost:8000", True),
        ("127.0.0.1:8080", True),
        ("LOCALHOST", True),
        (None, False),
        ("", False),
        ("evil.example", False),
        ("localhost.evil.example", False),
        ("localhost:abc", False),
        ("[::1]:8000", False),
        ("[::1", False),
    ],
)
def test_host_allowed(raw: str | None, expected: bool) -> None:
    assert host_allowed(raw, ("localhost", "127.0.0.1")) is expected


def test_host_allowed_ipv6_when_configured() -> None:
    assert host_allowed("[::1]:8000", ("[::1]",)) is True
    assert host_allowed("[::1]x", ("[::1]",)) is False


@pytest.mark.asyncio
async def test_missing_host_header_rejected() -> None:
    app = create_app(Settings(debug=True))
    async with _client(app) as client:
        request = client.build_request("GET", "/healthz")
        del request.headers["host"]
        response = await client.send(request)
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_security_headers_on_error_responses() -> None:
    app = create_app(Settings(debug=True))
    async with _client(app) as client:
        unauth = await client.get("/api/v1/session")
        bad_host = await client.get("/healthz", headers={"Host": "evil.example"})
    for response in (unauth, bad_host):
        csp = response.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in csp
        assert "object-src 'none'" in csp
        assert response.headers["x-frame-options"] == "DENY"


@pytest.mark.asyncio
async def test_login_rate_limited_after_failures(memory_app) -> None:
    app, _ = memory_app  # in-memory DB (/auth/login reads the user store since T2.13)
    async with _client(app) as client:
        for _ in range(5):
            assert (await client.post("/auth/login", json={"token": "wrong"})).status_code == 401
        # Even the correct token is refused while the window is saturated.
        token = app.state.auth.access_token
        assert (await client.post("/auth/login", json={"token": token})).status_code == 429


@pytest.mark.asyncio
async def test_csrf_mismatch_rejected(client: AsyncClient, memory_app) -> None:
    app, _ = memory_app
    csrf = await login(client, app)
    response = await client.post(
        "/internal/stubs/llm/complete",
        json={"messages": []},
        headers={"x-csrf-token": csrf + "x"},
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_logout_revokes_session(client: AsyncClient, memory_app) -> None:
    app, _ = memory_app
    csrf = await login(client, app)
    assert (await client.get("/api/v1/session")).status_code == 200
    sid = client.cookies.get("tia_session")
    response = await client.post("/auth/logout", headers={"x-csrf-token": csrf})
    assert response.status_code == 200
    # Replaying the old cookie must fail server-side, not just because the browser dropped it.
    client.cookies.set("tia_session", sid or "", domain="localhost")
    assert (await client.get("/api/v1/session")).status_code == 401


def test_session_expires_server_side(monkeypatch: pytest.MonkeyPatch) -> None:
    auth = AuthState.generate(session_ttl_seconds=60)
    sid = auth.create_session()
    assert auth.validate_session(sid)
    real = time.monotonic()
    monkeypatch.setattr("tia.api.auth.time.monotonic", lambda: real + 61)
    assert not auth.validate_session(sid)


def test_session_store_is_bounded() -> None:
    auth = AuthState.generate()
    auth.max_sessions = 3
    sids = [auth.create_session() for _ in range(5)]
    assert len(auth.sessions) == 3
    assert auth.validate_session(sids[-1])
    assert not auth.validate_session(sids[0])
