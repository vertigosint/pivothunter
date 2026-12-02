"""Stable login token (Docker): loaded from the secret store, never printed, weak values refused."""

from __future__ import annotations

from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from typer.testing import CliRunner

from tia.cli import main as cli
from tia.config.settings import Settings
from tia.main import create_app
from tia.secrets.store import FileSecretStore

STORED = "stable-test-token-0000000000000000000000000"


@pytest.fixture
def secret_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("TIA_SECRET_STORE", "file")
    monkeypatch.setenv("TIA_SECRETS_DIR", str(tmp_path))
    return tmp_path


@pytest.mark.asyncio
async def test_stored_token_is_used_and_not_printed(
    secret_dir: Path, capsys: pytest.CaptureFixture[str], memory_app
) -> None:
    # memory_app: in-memory DB (the login route reads the user store, T2.13); the stored token
    # is reloaded onto the app state from the monkeypatched file store.
    app, _ = memory_app
    FileSecretStore(secret_dir).set_secret("access_token", STORED)
    from tia.main import _auth_state

    app.state.auth, app.state.auth_token_stored = _auth_state(
        Settings(access_token_source="secret")
    )
    assert app.state.auth.access_token == STORED
    transport = ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=transport, base_url="http://localhost") as client,
    ):
        ok = await client.post("/auth/login", json={"token": STORED})
    assert ok.status_code == 200
    assert STORED not in capsys.readouterr().out


@pytest.mark.parametrize("bad", [None, "password123", "short-token"])
def test_missing_or_weak_token_falls_back_to_ephemeral(secret_dir: Path, bad: str | None) -> None:
    if bad is not None:
        (secret_dir / "access_token").write_text(bad, encoding="utf-8")
    app = create_app(Settings(access_token_source="secret"))
    assert app.state.auth.access_token != bad
    assert app.state.auth_token_stored is False


def test_ephemeral_mode_ignores_store(secret_dir: Path) -> None:
    FileSecretStore(secret_dir).set_secret("access_token", STORED)
    assert create_app(Settings()).state.auth.access_token != STORED


def test_cli_token_is_stable_until_rotate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_secret_store", lambda store: FileSecretStore(tmp_path))
    runner = CliRunner()
    first = runner.invoke(cli.app, ["auth", "token"]).stdout.strip().splitlines()[-1]
    again = runner.invoke(cli.app, ["auth", "token"]).stdout.strip().splitlines()[-1]
    rotated = runner.invoke(cli.app, ["auth", "rotate"]).stdout.strip().splitlines()[-1]
    assert first == again and len(first) >= 32
    assert rotated != first
    assert FileSecretStore(tmp_path).get_secret("access_token") == rotated
