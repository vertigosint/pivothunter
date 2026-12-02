"""Local user accounts (T2.13): Argon2id passwords, RFC 6238 TOTP, per-user lockout, login API
(username/password + TOTP, token mode bootstrap), per-user audit attribution.

The API tests swap the app's UserStore for a low-cost argon2 hasher so the suite stays fast.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from argon2 import PasswordHasher
from httpx import AsyncClient
from sqlalchemy import select

from tia.db.models import AuditEvent
from tia.users.passwords import (
    PasswordPolicyError,
    dummy_hash,
    hash_password,
    validate_password,
    verify_dummy,
    verify_password,
)
from tia.users.store import DuplicateUserError, UsernameError, UserStore
from tia.users.totp import generate_secret, otpauth_url, totp_at, verify_totp

FAST_HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
PASSWORD = "correct horse battery staple"  # >= 12 chars


def fast_store(
    memory_app: Any, *, max_failures: int = 3, lockout_seconds: float = 60.0
) -> UserStore:
    """A UserStore on the test DB with a low-cost hasher (the app store uses production params)."""
    _, factory = memory_app
    return UserStore(
        factory, max_failures=max_failures, lockout_seconds=lockout_seconds, hasher=FAST_HASHER
    )


# --- passwords -----------------------------------------------------------------------------


def test_argon2id_hash_and_verify() -> None:
    pw_hash = hash_password(PASSWORD, hasher=FAST_HASHER)
    assert pw_hash.startswith("$argon2id$")
    assert verify_password(pw_hash, PASSWORD, hasher=FAST_HASHER)
    assert not verify_password(pw_hash, "wrong password", hasher=FAST_HASHER)
    assert not verify_password("not-a-phc-string", PASSWORD, hasher=FAST_HASHER)
    verify_dummy("whatever", hasher=FAST_HASHER)  # timing equalizer: never raises


def test_password_policy() -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password("short")
    with pytest.raises(PasswordPolicyError):
        validate_password("x" * 300)
    with pytest.raises(PasswordPolicyError):
        validate_password("has\nnewline ok?")
    assert validate_password(PASSWORD) == PASSWORD


# --- TOTP (RFC 6238) -----------------------------------------------------------------------


def test_totp_rfc6238_vector() -> None:
    # RFC 6238 appendix B: secret ASCII "12345678901234567890", T=59s -> 8-digit 94287082
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # gitleaks:allow (published RFC test vector)
    assert totp_at(secret, 59) == "287082"  # 6-digit truncation
    assert verify_totp(secret, "287082", at=59)
    assert verify_totp(secret, totp_at(secret, 59 + 30), at=59)  # +1 step window
    assert not verify_totp(secret, "000000", at=59 + 300)
    assert not verify_totp(secret, "28708", at=59)  # wrong length
    assert not verify_totp(secret, "abcdef", at=59)


def test_totp_secret_and_url() -> None:
    secret = generate_secret()
    assert len(secret) == 32 and secret.isupper() and secret.isalpha() or secret.isalnum()
    code = totp_at(secret, 1_700_000_000)
    assert verify_totp(secret, code, at=1_700_000_000)
    url = otpauth_url("alice", secret)
    assert url.startswith("otpauth://totp/TIA:alice?secret=") and "digits=6" in url


# --- user store ----------------------------------------------------------------------------


async def test_store_create_verify_lockout(memory_app: Any) -> None:
    store = fast_store(memory_app, max_failures=3, lockout_seconds=60.0)
    assert await store.count() == 0
    user = await store.create("alice", PASSWORD)
    assert await store.count() == 1
    assert user.password_hash.startswith("$argon2id$")
    with pytest.raises(DuplicateUserError):
        await store.create("alice", PASSWORD)
    with pytest.raises(UsernameError):
        await store.create("bad name!", PASSWORD)

    ok, reason = await store.authenticate("alice", PASSWORD)
    assert ok is not None and reason == ""
    assert ok.last_login_at is not None and ok.failed_logins == 0

    for expected_failures in (1, 2, 3):
        user, reason = await store.authenticate("alice", "wrong password")
        assert user is None and reason == "bad_password"
        assert (await store.get("alice")).failed_logins == expected_failures  # type: ignore[union-attr]
    user, reason = await store.authenticate("alice", PASSWORD)
    assert user is None and reason == "locked"  # the 3rd failure locked the account
    # after the lock expires, a good password logs in again and resets the counter
    import datetime as dt

    async with store._factory() as session:  # noqa: SLF001
        from tia.db.models import User

        row = await session.scalar(select(User).where(User.username == "alice"))
        row.locked_until = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)  # type: ignore[union-attr]
        await session.commit()
    user, reason = await store.authenticate("alice", PASSWORD)
    assert user is not None and reason == "" and user.failed_logins == 0

    user, reason = await store.authenticate("mallory", PASSWORD)
    assert user is None and reason == "unknown_user"

    await store.set_password("alice", "new password 456")
    user, reason = await store.authenticate("alice", "new password 456")
    assert user is not None
    disabled = await store.set_disabled("alice", True)
    assert disabled.disabled
    user, reason = await store.authenticate("alice", "new password 456")
    assert user is None and reason == "disabled"


async def test_store_totp(memory_app: Any) -> None:
    store = fast_store(memory_app)
    await store.create("bob", PASSWORD)
    import time

    user, secret = await store.set_totp("bob", enable=True)
    assert secret and user.totp_enabled
    assert await store.authenticate("bob", PASSWORD) == (None, "totp_required")
    wrong = "000000" if totp_at(secret, time.time()) != "000000" else "111111"
    assert (await store.authenticate("bob", PASSWORD, totp=wrong))[1] == "bad_totp"
    ok, reason = await store.authenticate("bob", PASSWORD, totp=totp_at(secret, time.time()))
    assert ok is not None and reason == ""
    user, _ = await store.set_totp("bob", enable=False)
    assert not user.totp_enabled and user.totp_secret is None
    ok, reason = await store.authenticate("bob", PASSWORD)  # TOTP off: nothing to check
    assert ok is not None and reason == ""


# --- login API -----------------------------------------------------------------------------


async def _make_user(app: Any, memory_app: Any, username: str = "alice") -> uuid.UUID:
    """Create a user through the app's store (swapped for the fast hasher) and return its id."""
    store = fast_store(memory_app)
    app.state.user_store = store
    user = await store.create(username, PASSWORD)
    return user.id


async def test_auth_status_and_token_mode_bootstrap(client: AsyncClient, memory_app: Any) -> None:
    app, _ = memory_app
    # zero users -> "setup" (first account via /auth/setup); the legacy token still works then
    assert (await client.get("/auth/status")).json() == {"mode": "setup"}
    # legacy token login still works while no user exists
    token = app.state.auth.access_token
    resp = await client.post("/auth/login", json={"token": token})
    assert resp.status_code == 200 and "csrf_token" in resp.json()
    # mixed bodies are rejected
    assert (
        await client.post("/auth/login", json={"token": token, "username": "x", "password": "y"})
    ).status_code == 422
    assert (await client.post("/auth/login", json={"username": "x"})).status_code == 422


async def test_user_login_token_refused_and_audit_attribution(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    user_id = await _make_user(app, memory_app)
    assert (await client.get("/auth/status")).json() == {"mode": "users"}

    # the shared token no longer works once a user exists
    token = app.state.auth.access_token
    resp = await client.post("/auth/login", json={"token": token})
    assert resp.status_code == 403

    # wrong password -> 401, counted, audited without the password
    resp = await client.post(
        "/auth/login", json={"username": "alice", "password": "nope nope nope"}
    )
    assert resp.status_code == 401
    async with factory() as session:
        rows = (
            await session.scalars(select(AuditEvent).where(AuditEvent.action == "login_failed"))
        ).all()
    assert rows and rows[0].payload == {"username": "alice", "reason": "bad_password"}
    assert rows[0].user_id is None  # failed logins have no session yet

    # good password -> 200, session bound to the user, audit attributed
    resp = await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    assert resp.status_code == 200
    sid = client.cookies.get("tia_session")
    session_obj = app.state.auth.sessions[sid]
    assert session_obj.user_id == user_id
    async with factory() as session:
        rows = (
            await session.scalars(select(AuditEvent).where(AuditEvent.action == "login_ok"))
        ).all()
    assert rows and rows[0].user_id == user_id

    # an authenticated call writes audit rows attributed to the user (contextvar)
    h = {"x-csrf-token": resp.json()["csrf_token"]}
    resp = await client.post("/api/v1/cases", json={"title": "audit me"}, headers=h)
    assert resp.status_code in (200, 201)
    async with factory() as session:
        rows = (
            await session.scalars(select(AuditEvent).where(AuditEvent.user_id == user_id))
        ).all()
    assert rows  # the case-creation audit row carries the user id


async def test_a_locked_account_refuses_even_the_right_password(
    client: AsyncClient, memory_app: Any
) -> None:
    """Locked: even the right password is refused, with the same 401 as an unknown user (code
    review F-027: it used to be a 429 that told the account existed)."""
    app, factory = memory_app
    await _make_user(app, memory_app)
    for _ in range(3):  # max_failures=3 in the fast store
        resp = await client.post(
            "/auth/login", json={"username": "alice", "password": "wrong wrong wrong"}
        )
        assert resp.status_code == 401
    app.state.auth.login_limiter.reset()  # the global window is another test
    resp = await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    unknown = await client.post("/auth/login", json={"username": "nobody", "password": PASSWORD})
    assert resp.status_code == 401 and resp.json() == unknown.json()
    async with factory() as session:
        locked = await session.scalar(select(AuditEvent).where(AuditEvent.action == "login_locked"))
    assert locked is not None and locked.payload["reason"] == "locked"


async def test_setup_creates_first_admin_and_signs_in(client: AsyncClient, memory_app: Any) -> None:
    """T2.13.e first-run: POST /auth/setup only while zero users exist, with the access
    token (F-026)."""
    app, _ = memory_app
    token = app.state.auth.access_token
    assert (await client.get("/auth/status")).json() == {"mode": "setup"}
    # weak password refused before anything is created
    assert (
        await client.post(
            "/auth/setup", json={"username": "root", "password": "short", "token": token}
        )
    ).status_code == 422
    assert (await client.get("/auth/status")).json() == {"mode": "setup"}
    resp = await client.post(
        "/auth/setup", json={"username": "root", "password": PASSWORD, "token": token}
    )
    assert resp.status_code == 200 and "csrf_token" in resp.json()
    sid = client.cookies.get("tia_session")
    assert app.state.auth.sessions[sid].user_id is not None
    store = fast_store(memory_app)
    user = await store.get("root")
    assert user is not None and user.role == "admin"
    assert (await client.get("/auth/status")).json() == {"mode": "users"}
    # setup is now closed: the route no longer exists for anyone (F-026)
    assert (
        await client.post(
            "/auth/setup", json={"username": "other", "password": PASSWORD, "token": token}
        )
    ).status_code == 404
    # the session endpoint reports who is signed in (drives the admin-only Users page)
    me = await client.get("/api/v1/session")
    assert me.json() == {"status": "authenticated", "username": "root", "role": "admin"}


async def _login_as(
    client: AsyncClient, app: Any, memory_app: Any, username: str, role: str = "admin"
) -> tuple[str, UserStore]:
    store = fast_store(memory_app)
    app.state.user_store = store
    await store.create(username, PASSWORD, role=role)
    resp = await client.post("/auth/login", json={"username": username, "password": PASSWORD})
    assert resp.status_code == 200
    return resp.json()["csrf_token"], store


async def test_admin_user_management_api(client: AsyncClient, memory_app: Any) -> None:
    """T2.13.e: admins manage accounts over the API; analysts get 403; secrets never serialize."""
    app, factory = memory_app
    csrf, store = await _login_as(client, app, memory_app, "root", role="admin")
    h = {"x-csrf-token": csrf}

    users = (await client.get("/api/v1/users", headers=h)).json()["items"]
    assert [u["username"] for u in users] == ["root"]
    assert all("password_hash" not in u and "totp_secret" not in u for u in users)

    resp = await client.post(
        "/api/v1/users",
        json={"username": "ana", "password": PASSWORD, "role": "analyst"},
        headers=h,
    )
    assert resp.status_code in (200, 201) and resp.json()["role"] == "analyst"
    assert (
        await client.post(
            "/api/v1/users", json={"username": "ana", "password": PASSWORD}, headers=h
        )
    ).status_code == 422  # duplicate
    assert (
        await client.post("/api/v1/users", json={"username": "x", "password": "short"}, headers=h)
    ).status_code == 422  # policy

    ana = await store.get("ana")
    assert ana is not None
    resp = await client.post(f"/api/v1/users/{ana.id}/reset-password", headers=h)
    assert resp.status_code == 200
    new_pw = resp.json()["password"]
    # a second client for ana: logging in on `client` would replace root's session cookie
    from httpx import ASGITransport

    app_obj, _ = memory_app
    async with AsyncClient(
        transport=ASGITransport(app=app_obj), base_url="http://localhost"
    ) as client2:
        r2 = await client2.post("/auth/login", json={"username": "ana", "password": new_pw})
        assert r2.status_code == 200
        ana_h = {"x-csrf-token": r2.json()["csrf_token"]}
        # analyst sessions cannot manage users
        assert (await client2.get("/api/v1/users", headers=ana_h)).status_code == 403
        assert (
            await client2.post(
                "/api/v1/users", json={"username": "x2", "password": PASSWORD}, headers=ana_h
            )
        ).status_code == 403
        # root disables ana -> ana's live session is revoked
        assert (await client.post(f"/api/v1/users/{ana.id}/disable", headers=h)).status_code == 200
        assert (await client2.get("/api/v1/session", headers=ana_h)).status_code == 401
    assert (await client.post(f"/api/v1/users/{ana.id}/enable", headers=h)).status_code == 200

    resp = await client.post(f"/api/v1/users/{ana.id}/totp/enable", headers=h)
    assert (
        resp.status_code == 200
        and resp.json()["secret"]
        and "otpauth://" in resp.json()["otpauth_url"]
    )
    assert (await store.get("ana")).totp_enabled  # type: ignore[union-attr]

    root = await store.get("root")
    assert root is not None
    assert (await client.post(f"/api/v1/users/{root.id}/disable", headers=h)).status_code == 409
    assert (await client.delete(f"/api/v1/users/{root.id}", headers=h)).status_code == 409
    assert (await client.delete(f"/api/v1/users/{ana.id}", headers=h)).status_code == 200
    assert await store.get("ana") is None

    async with factory() as session:
        rows = (
            await session.scalars(select(AuditEvent).where(AuditEvent.category == "auth"))
        ).all()
    admin_actions = {
        "user_created",
        "password_reset",
        "totp_enabled",
        "user_disabled",
        "user_enabled",
        "user_deleted",
    }
    admin_rows = [r for r in rows if r.action in admin_actions]
    assert admin_rows and all(r.user_id == root.id for r in admin_rows)  # attributed to the admin


async def test_totp_login_flow(client: AsyncClient, memory_app: Any) -> None:
    from tia.users.totp import totp_at

    app, _ = memory_app
    store = fast_store(memory_app)
    app.state.user_store = store
    await store.create("carol", PASSWORD)
    _, secret = await store.set_totp("carol", enable=True)
    assert secret

    resp = await client.post("/auth/login", json={"username": "carol", "password": PASSWORD})
    assert resp.status_code == 401 and resp.json()["detail"] == "TOTP code required"
    resp = await client.post(
        "/auth/login", json={"username": "carol", "password": PASSWORD, "totp": "000000"}
    )
    assert resp.status_code == 401 and resp.json()["detail"] == "Invalid TOTP code"
    import time

    code = totp_at(secret, time.time())
    resp = await client.post(
        "/auth/login", json={"username": "carol", "password": PASSWORD, "totp": code}
    )
    assert resp.status_code == 200


# --- code review F-025 / F-027 -------------------------------------------------------------


def _phc_params(phc: str) -> str:
    return phc.split("$")[3]  # "m=...,t=...,p=..."


def test_the_dummy_hash_costs_what_a_real_hash_costs() -> None:
    """argon2 verifies with the parameters stored in the hash: the dummy must carry the real
    hasher's, or an unknown username answers faster (F-027)."""
    assert _phc_params(dummy_hash()) == _phc_params(PasswordHasher().hash(PASSWORD))
    assert _phc_params(dummy_hash(FAST_HASHER)) == _phc_params(FAST_HASHER.hash(PASSWORD))


async def test_unknown_wrong_disabled_and_locked_answer_alike(
    client: AsyncClient, memory_app: Any
) -> None:
    app, _ = memory_app
    store = fast_store(memory_app)
    app.state.user_store = store
    await store.create("dora", PASSWORD)
    await store.create("eve", PASSWORD)
    await store.set_disabled("eve", True)
    bad = "wrong password here"
    answers = []
    for username in ("nobody", "dora", "eve"):
        app.state.auth.login_limiter.reset()
        answers.append(
            await client.post("/auth/login", json={"username": username, "password": bad})
        )
    for _ in range(3):
        await store.authenticate("dora", bad)  # locks dora
    app.state.auth.login_limiter.reset()
    answers.append(await client.post("/auth/login", json={"username": "dora", "password": bad}))
    assert {a.status_code for a in answers} == {401}
    assert len({a.text for a in answers}) == 1, [a.text for a in answers]


async def _totp_user(memory_app: Any, app: Any, name: str) -> str:
    store = fast_store(memory_app, max_failures=5)
    app.state.user_store = store
    await store.create(name, PASSWORD)
    _, secret = await store.set_totp(name, enable=True)
    assert secret
    return secret


async def test_five_bad_totp_codes_lock_the_account(client: AsyncClient, memory_app: Any) -> None:
    """F-025: a bad code counts toward the per-account lockout, like a bad password; the right
    password no longer resets the count before the code is checked."""
    import time

    app, _ = memory_app
    secret = await _totp_user(memory_app, app, "frank")
    good = totp_at(secret, time.time())
    wrong = "000000" if good != "000000" else "111111"
    for _ in range(5):
        app.state.auth.login_limiter.reset()
        resp = await client.post(
            "/auth/login", json={"username": "frank", "password": PASSWORD, "totp": wrong}
        )
        assert resp.status_code == 401
    store: UserStore = app.state.user_store
    user = await store.get("frank")
    assert user is not None and user.failed_logins == 5 and user.locked_until is not None
    app.state.auth.login_limiter.reset()
    resp = await client.post(
        "/auth/login", json={"username": "frank", "password": PASSWORD, "totp": good}
    )
    assert resp.status_code == 401, "locked: the right password and code are refused"


async def test_an_accepted_code_cannot_be_replayed(client: AsyncClient, memory_app: Any) -> None:
    import time

    app, _ = memory_app
    secret = await _totp_user(memory_app, app, "grace")
    body = {"username": "grace", "password": PASSWORD, "totp": totp_at(secret, time.time())}
    assert (await client.post("/auth/login", json=body)).status_code == 200
    replay = await client.post("/auth/login", json=body)
    assert replay.status_code == 401 and replay.json()["detail"] == "Invalid TOTP code"
    earlier = {**body, "totp": totp_at(secret, time.time() - 30)}
    if earlier["totp"] != body["totp"]:
        assert (await client.post("/auth/login", json=earlier)).status_code == 401


async def test_another_users_success_does_not_clear_the_failures(
    client: AsyncClient, memory_app: Any
) -> None:
    """F-025: a successful sign-in no longer resets the global failure window."""
    app, _ = memory_app
    store = fast_store(memory_app, max_failures=50)
    app.state.user_store = store
    await store.create("henry", PASSWORD)
    await store.create("ivan", PASSWORD)
    limiter = app.state.auth.login_limiter
    limiter.reset()
    for _ in range(limiter.max_failures - 1):
        await client.post("/auth/login", json={"username": "henry", "password": "nope nope nope"})
    ok = await client.post("/auth/login", json={"username": "ivan", "password": PASSWORD})
    assert ok.status_code == 200
    await client.post("/auth/login", json={"username": "henry", "password": "nope nope nope"})
    assert limiter.is_blocked()
    blocked = await client.post("/auth/login", json={"username": "henry", "password": PASSWORD})
    assert blocked.status_code == 429


async def test_setup_without_the_access_token_creates_no_user(
    client: AsyncClient, memory_app: Any
) -> None:
    """F-026: reaching the loopback port is not enough to claim the first admin account."""
    app, _ = memory_app
    missing = await client.post("/auth/setup", json={"username": "root", "password": PASSWORD})
    assert missing.status_code == 422
    wrong = await client.post(
        "/auth/setup", json={"username": "root", "password": PASSWORD, "token": "x" * 43}
    )
    assert wrong.status_code == 401
    assert (await client.get("/auth/status")).json() == {"mode": "setup"}
    assert await fast_store(memory_app).count() == 0
    assert len(app.state.auth.login_limiter._failures) == 1  # a wrong token counts as a failure
