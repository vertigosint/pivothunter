"""Keys set from Settings (T1.36, ADR-0011): write-only, admin + CSRF + password re-entry.

The value must show up in no response, log line or audit row; a replaced or removed key must
reach the clients of an already built `EngineDeps` (the worker's) with no restart.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import login
from tests.test_auth_users import PASSWORD, _login_as
from tia.api.routes import keys_routes
from tia.config.settings import Settings
from tia.db.models import AuditEvent
from tia.gateway.sources.github.client import GitHubClient
from tia.gateway.sources.registry import build_source_clients
from tia.logging import redact_text, register_secret
from tia.secrets.reload import SecretReloader
from tia.secrets.store import (
    UI_SETTABLE,
    FileSecretStore,
    SecretError,
    check_format,
    get_secret_store,
)
from tia.users.totp import totp_at
from tia.worker import settings as worker

# Obviously fake values (gitleaks): the GitHub one only has the documented prefix shape.
GITHUB_KEY = "github_pat_FAKEFAKEFAKEFAKEFAKE_notarealtoken0000"
SHODAN_KEY = "fake-shodan-key-for-tests-0000"
NEW_SHODAN_KEY = "fake-shodan-key-for-tests-1111"


@pytest.fixture(autouse=True)
def secrets_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "secrets"
    root.mkdir()
    monkeypatch.setenv("TIA_SECRET_STORE", "file")
    monkeypatch.setenv("TIA_SECRETS_DIR", str(root))
    keys_routes._writes.clear()
    return root


async def _admin(client: AsyncClient, memory_app: Any, username: str = "root") -> dict[str, str]:
    app, _ = memory_app
    csrf, _store = await _login_as(client, app, memory_app, username, role="admin")
    return {"x-csrf-token": csrf}


def _put(value: str, password: str = PASSWORD, **extra: Any) -> dict[str, Any]:
    return {"value": value, "password": password, **extra}


async def _audit_rows(memory_app: Any) -> list[AuditEvent]:
    _, factory = memory_app
    async with factory() as session:
        return list(
            await session.scalars(select(AuditEvent).where(AuditEvent.category == "secrets"))
        )


async def test_set_replace_remove_and_the_value_is_never_shown(
    client: AsyncClient,
    memory_app: Any,
    secrets_dir: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    h = await _admin(client, memory_app)
    listed = await client.get("/api/v1/settings/keys")
    assert listed.status_code == 200 and listed.json()["writable"] is True
    rows = {r["name"]: r for r in listed.json()["keys"]}
    assert "access_token" not in rows and rows["github"]["status"] == "missing"

    put = await client.put("/api/v1/settings/keys/github", json=_put(GITHUB_KEY), headers=h)
    assert put.status_code == 200, put.text
    github = {r["name"]: r for r in put.json()["keys"]}["github"]
    assert github["status"] == "set" and github["changed_by"] == "root"
    assert github["changed_in"] == "app" and github["last_action"] == "key_set"
    assert (secrets_dir / "github").read_text(encoding="utf-8") == GITHUB_KEY + "\n"
    assert not [p for p in secrets_dir.iterdir() if p.name.endswith(".tmp")]
    if os.name == "posix":
        assert stat.S_IMODE((secrets_dir / "github").stat().st_mode) == 0o600

    again = await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers=h)
    replaced = await client.put(
        "/api/v1/settings/keys/shodan", json=_put(NEW_SHODAN_KEY), headers=h
    )
    assert again.status_code == replaced.status_code == 200
    shodan = {r["name"]: r for r in replaced.json()["keys"]}["shodan"]
    assert shodan["last_action"] == "key_replaced"

    removed = await client.post(
        "/api/v1/settings/keys/shodan/remove", json={"password": PASSWORD}, headers=h
    )
    assert removed.status_code == 200
    shodan = {r["name"]: r for r in removed.json()["keys"]}["shodan"]
    assert shodan["status"] == "missing" and shodan["last_action"] == "key_removed"
    assert not (secrets_dir / "shodan").exists()
    gone = await client.post(
        "/api/v1/settings/keys/shodan/remove", json={"password": PASSWORD}, headers=h
    )
    assert gone.status_code == 404

    # Nowhere to be read back: responses (incl. the general Settings page), audit, logs.
    texts = [put.text, again.text, replaced.text, removed.text, listed.text]
    texts.append((await client.get("/api/v1/settings")).text)
    texts.append((await client.get("/api/v1/settings/keys")).text)
    audit = await _audit_rows(memory_app)
    assert [a.action for a in audit] == ["key_set", "key_set", "key_replaced", "key_removed"]
    assert all(set(a.payload) == {"name"} for a in audit)
    texts.append(json.dumps([a.payload for a in audit]))
    texts.append(caplog.text)
    texts.append(capsys.readouterr().out)
    for text in texts:
        for value in (GITHUB_KEY, SHODAN_KEY, NEW_SHODAN_KEY):
            assert value not in text


async def test_only_an_admin_with_csrf_and_the_password_writes(
    client: AsyncClient, memory_app: Any, secrets_dir: Path
) -> None:
    app, _ = memory_app
    # Token session (no account behind it): not an admin.
    token_csrf = await login(client, app)
    resp = await client.put(
        "/api/v1/settings/keys/shodan",
        json=_put(SHODAN_KEY),
        headers={"x-csrf-token": token_csrf},
    )
    assert resp.status_code == 403
    assert (await client.get("/api/v1/settings/keys")).status_code == 403

    # An analyst account: 403.
    client.cookies.clear()
    csrf, store = await _login_as(client, app, memory_app, "ana", role="analyst")
    resp = await client.put(
        "/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers={"x-csrf-token": csrf}
    )
    assert resp.status_code == 403

    # An admin without the CSRF header, then with a wrong password: refused, nothing written.
    client.cookies.clear()
    await store.create("root", PASSWORD, role="admin")
    login_resp = await client.post("/auth/login", json={"username": "root", "password": PASSWORD})
    h = {"x-csrf-token": login_resp.json()["csrf_token"]}
    no_csrf = await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY))
    assert no_csrf.status_code == 403
    wrong = await client.put(
        "/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY, "not my password"), headers=h
    )
    assert wrong.status_code == 403 and SHODAN_KEY not in wrong.text
    missing = await client.put(
        "/api/v1/settings/keys/shodan", json={"value": SHODAN_KEY}, headers=h
    )
    assert missing.status_code == 422 and SHODAN_KEY not in missing.text
    assert not (secrets_dir / "shodan").exists()
    refused = await _audit_rows(memory_app)
    assert [(a.action, a.payload) for a in refused] == [
        ("key_write_refused", {"name": "shodan", "reason": "bad_password"})
    ]
    # Wrong passwords count toward the account lockout (fast_store: 3 failures).
    for _ in range(2):
        await client.put(
            "/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY, "still wrong"), headers=h
        )
    locked = await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers=h)
    assert locked.status_code == 429


async def test_names_formats_and_bodies_are_checked_without_echo(
    client: AsyncClient, memory_app: Any, secrets_dir: Path
) -> None:
    h = await _admin(client, memory_app)
    unknown = await client.put("/api/v1/settings/keys/nope", json=_put(SHODAN_KEY), headers=h)
    assert unknown.status_code == 422
    token = await client.put("/api/v1/settings/keys/access_token", json=_put("x" * 40), headers=h)
    assert token.status_code == 422 and "tia auth token" in token.json()["detail"]

    not_github = "ghx_" + "A" * 30
    bad = await client.put("/api/v1/settings/keys/github", json=_put(not_github), headers=h)
    assert bad.status_code == 422 and not_github not in bad.text
    too_long = "k" * 5000
    long_resp = await client.put("/api/v1/settings/keys/shodan", json=_put(too_long), headers=h)
    assert long_resp.status_code == 422 and too_long not in long_resp.text
    for body in (
        {"value": 12345678901, "password": PASSWORD},
        [SHODAN_KEY],
        {"value": SHODAN_KEY, "password": PASSWORD, "extra": SHODAN_KEY},
    ):
        resp = await client.put("/api/v1/settings/keys/shodan", json=body, headers=h)
        assert resp.status_code == 422
        assert SHODAN_KEY not in resp.text and "12345678901" not in resp.text
    assert not any(secrets_dir.iterdir())


async def test_totp_is_required_when_enrolled(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    csrf, store = await _login_as(client, app, memory_app, "root", role="admin")
    _, secret = await store.set_totp("root", enable=True)
    assert secret is not None
    h = {"x-csrf-token": csrf}
    no_code = await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers=h)
    assert no_code.status_code == 403 and "code" in no_code.json()["detail"]
    ok = await client.put(
        "/api/v1/settings/keys/shodan",
        json=_put(SHODAN_KEY, totp=totp_at(secret, time.time())),
        headers=h,
    )
    assert ok.status_code == 200


async def test_writes_are_rate_limited(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(keys_routes, "WRITE_LIMIT", 2)
    h = await _admin(client, memory_app)
    codes = [
        (
            await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers=h)
        ).status_code
        for _ in range(3)
    ]
    assert codes == [200, 200, 429]


async def test_read_only_storage_refuses_writes(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = await _admin(client, memory_app)
    monkeypatch.setattr(FileSecretStore, "writable", property(lambda self: False))
    resp = await client.put("/api/v1/settings/keys/shodan", json=_put(SHODAN_KEY), headers=h)
    assert resp.status_code == 409 and "tia secrets set shodan" in resp.json()["detail"]
    assert (await client.get("/api/v1/settings/keys")).json()["writable"] is False


async def test_a_key_set_outside_the_app_says_so(
    client: AsyncClient, memory_app: Any, secrets_dir: Path
) -> None:
    await _admin(client, memory_app)
    (secrets_dir / "censys").write_text("fake-censys-pat-000000\n", encoding="utf-8")
    rows = {r["name"]: r for r in (await client.get("/api/v1/settings/keys")).json()["keys"]}
    assert rows["censys"]["status"] == "set" and rows["censys"]["changed_in"] == "outside"
    assert rows["censys"]["changed_by"] is None and rows["censys"]["changed_at"]


# --- the worker picks the change up -------------------------------------------------------


class _Deps:
    def __init__(self, secrets_dir: Path) -> None:
        store = FileSecretStore(secrets_dir)
        self.sources = build_source_clients(Settings(), store)
        self.github = GitHubClient(store.get_secret("github"))


async def test_replace_and_remove_take_effect_in_built_clients(secrets_dir: Path) -> None:
    store = FileSecretStore(secrets_dir)
    store.set_secret("shodan", SHODAN_KEY)
    deps = _Deps(secrets_dir)
    reloader = SecretReloader(lambda: store)
    reloader.prime(deps)
    shodan = deps.sources["shodan"]
    assert shodan.enabled and not deps.github.authenticated and not deps.sources["censys"].enabled
    assert reloader.refresh(deps) == []

    store.set_secret("shodan", NEW_SHODAN_KEY)
    store.set_secret("github", GITHUB_KEY)
    store.set_secret("censys", "fake-censys-pat-000000")
    assert sorted(reloader.refresh(deps)) == ["censys", "github", "shodan"]
    assert shodan._key == NEW_SHODAN_KEY  # type: ignore[attr-defined]
    assert deps.github.authenticated and deps.sources["censys"].enabled

    store.delete_secret("shodan")
    store.delete_secret("github")
    assert sorted(reloader.refresh(deps)) == ["github", "shodan"]
    assert not shodan.enabled and not deps.github.authenticated
    for client in deps.sources.values():
        close = getattr(client, "aclose", None)
        if close is not None:
            await close()
    await deps.github.aclose()


async def test_worker_rekeys_before_each_job(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    deps = _Deps(secrets_dir)
    seen: list[bool] = []

    async def fake_engine(run_id: Any, used: Any) -> Any:
        seen.append(used.github.authenticated)

        class _Status:
            value = "completed"

        return _Status()

    monkeypatch.setattr(worker, "run_engine", fake_engine)
    reloader = SecretReloader()
    reloader.prime(deps)
    ctx: dict[str, Any] = {"deps": deps, "secret_reloader": reloader}
    await worker.execute_run(ctx, "00000000-0000-0000-0000-000000000001")
    get_secret_store().set_secret("github", GITHUB_KEY)  # as the API does
    await worker.execute_run(ctx, "00000000-0000-0000-0000-000000000002")
    assert seen == [False, True]
    await deps.github.aclose()
    for client in deps.sources.values():
        close = getattr(client, "aclose", None)
        if close is not None:
            await close()


# --- unit checks ----------------------------------------------------------------------------


def test_github_format_is_checked() -> None:
    assert check_format("github", f"  {GITHUB_KEY} ") == GITHUB_KEY
    assert check_format("github", "ghp_" + "a1B2" * 9) == "ghp_" + "a1B2" * 9
    for bad in ("gho_" + "a" * 36, "github_pat_short", "not a token at all"):
        with pytest.raises(SecretError) as exc:
            check_format("github", bad)
        assert bad not in str(exc.value)
    assert check_format("shodan", SHODAN_KEY) == SHODAN_KEY  # no documented format


def test_registered_values_are_redacted_from_logs() -> None:
    value = "zz-unformatted-provider-key-9876"
    assert redact_text(f"boom {value}") == f"boom {value}"
    register_secret(value)
    assert value not in redact_text(f"boom {value} end")
    register_secret("short")  # below the minimum: never registered (would redact words)
    assert redact_text("a short line") == "a short line"
    anthropic = "sk-ant-api03-" + "x" * 30
    assert anthropic not in redact_text(f"key {anthropic}")


def test_store_registers_what_it_reads(secrets_dir: Path) -> None:
    value = "read-back-provider-key-5555"
    (secrets_dir / "validin").write_text(value + "\n", encoding="utf-8")
    assert FileSecretStore(secrets_dir).get_secret("validin") == value
    assert value not in redact_text(f"error near {value}")


def test_every_settable_key_is_listed_once() -> None:
    """Settings › API keys shows `ORDER` only: a key added to `KNOWN_SECRETS` but not to `ORDER`
    could not be set from the UI (Modat and Netlas were missing, 2026-11-21)."""
    assert len(keys_routes.ORDER) == len(set(keys_routes.ORDER))
    assert set(keys_routes.ORDER) == set(UI_SETTABLE)
