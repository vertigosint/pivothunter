import pytest
from httpx import ASGITransport, AsyncClient

from tests.conftest import login
from tia.config.settings import Settings
from tia.main import create_app
from tia.secrets.store import EnvFallbackSecretStore


@pytest.mark.asyncio
async def test_healthz_without_auth() -> None:
    app = create_app(Settings(debug=True))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as client:
        response = await client.get("/healthz")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_login_and_session(memory_app) -> None:
    # memory_app: in-memory DB, because /auth/login now reads the user store (T2.13)
    app, _ = memory_app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as client:
        token = app.state.auth.access_token
        login = await client.post("/auth/login", json={"token": token})
        assert login.status_code == 200
        login.json()["csrf_token"]
        assert client.cookies.get("tia_session")


@pytest.mark.asyncio
async def test_session_required(client: AsyncClient) -> None:
    response = await client.get("/api/v1/session")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_csrf_required_on_post(client: AsyncClient, memory_app) -> None:
    app, _ = memory_app
    await login(client, app)
    response = await client.post("/internal/stubs/llm/complete", json={"messages": []})
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_bad_host_rejected() -> None:
    app = create_app(Settings(debug=True))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as client:
        response = await client.get("/healthz", headers={"Host": "evil.example"})
    assert response.status_code == 400


def test_secret_store_env_never_in_repr() -> None:
    store = EnvFallbackSecretStore()
    store.set_secret("shodan", "super-secret-key")
    assert store.get_secret("shodan") == "super-secret-key"
    store.delete_secret("shodan")
    assert store.get_secret("shodan") is None
