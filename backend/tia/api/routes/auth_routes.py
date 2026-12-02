from __future__ import annotations

import secrets
import uuid

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.auth import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    AuthState,
    get_auth_state,
)
from tia.audit.writer import record_audit
from tia.db.session import get_db_session
from tia.users.passwords import PasswordPolicyError, hash_password
from tia.users.store import (
    DuplicateUserError,
    UsernameError,
    UserStore,
    validate_username,
)

router = APIRouter(prefix="/auth", tags=["auth"])
log = structlog.get_logger(__name__)


class LoginBody(BaseModel):
    """Either the legacy shared `token` (bootstrap, refused once a local user exists — T2.13)
    or `username` + `password` (+ `totp` when the account has TOTP enabled)."""

    token: str | None = Field(default=None, max_length=256)
    username: str | None = Field(default=None, max_length=64)
    password: str | None = Field(default=None, max_length=256)
    totp: str | None = Field(default=None, max_length=8)

    @model_validator(mode="after")
    def _one_method(self) -> LoginBody:
        if self.token is not None and not self.token.strip():
            self.token = None
        if self.token is not None and (self.username or self.password or self.totp):
            raise ValueError("send either token or username/password, not both")
        if self.token is None and not (self.username and self.password):
            raise ValueError("send token or username+password")
        return self


def _user_store(request: Request) -> UserStore:
    store: UserStore = request.app.state.user_store
    return store


def _issue_session(
    request: Request, response: Response, auth: AuthState, *, user_id: uuid.UUID | None
) -> str:
    """Rotate any pre-existing session, create one bound to `user_id`, set both cookies."""
    auth.revoke_session(request.cookies.get(SESSION_COOKIE))
    session_id = auth.create_session(user_id=user_id)
    csrf = secrets.token_urlsafe(32)
    secure = bool(request.app.state.settings.cookie_secure)
    response.set_cookie(
        SESSION_COOKIE,
        session_id,
        httponly=True,
        samesite="strict",
        secure=secure,
        max_age=auth.session_ttl_seconds,
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf,
        httponly=False,
        samesite="strict",
        secure=secure,
        max_age=auth.session_ttl_seconds,
    )
    return csrf


@router.get("/status")
async def auth_status(request: Request) -> dict[str, str]:
    """Public: "setup" while zero users exist (first account via /auth/setup, classic first-run;
    the legacy token still works in that window), "users" afterwards (T2.13)."""
    mode = "users" if await _user_store(request).count() > 0 else "setup"
    return {"mode": mode}


class SetupBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    # The startup access token (printed at boot or `tia auth token`): proves the caller can
    # read the console or the secret store, not merely reach the loopback port (F-026).
    token: str = Field(min_length=1, max_length=256)


@router.post("/setup")
async def setup(
    body: SetupBody,
    request: Request,
    response: Response,
    auth: AuthState = Depends(get_auth_state),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    """First-run account creation (T2.13.e): only while zero users exist, and only with the
    startup access token (code review F-026: without it, any local process could create the
    admin first). The first account is admin and the caller is signed in immediately.
    Race-safe: the unique username constraint plus the count check inside one transaction.
    Once an account exists the route answers 404."""
    if auth.login_limiter.is_blocked():
        raise HTTPException(status_code=429, detail="Too many attempts; retry later")
    store = _user_store(request)
    if await store.count() > 0:
        raise HTTPException(status_code=404, detail="Not found")
    if not auth.check_token(body.token):
        auth.login_limiter.record_failure()
        log.warning("auth.setup_bad_token")
        raise HTTPException(status_code=401, detail="Invalid access token")
    async with store._factory() as session:  # noqa: SLF001 — transaction with the count check
        from sqlalchemy import func as sa_func

        from tia.db.models import User

        n = int(await session.scalar(select(sa_func.count()).select_from(User)) or 0)
        if n > 0:
            raise HTTPException(status_code=404, detail="Not found")
        try:
            user = User(
                username=validate_username(body.username),
                password_hash=hash_password(body.password),
                role="admin",
                disabled=False,
                totp_secret=None,
                totp_enabled=False,
                failed_logins=0,
                locked_until=None,
                last_login_at=None,
            )
            session.add(user)
            await session.flush()
            await record_audit(
                session,
                category="auth",
                action="user_created",
                payload={"username": user.username, "role": "admin", "by": "setup"},
                user_id=user.id,
            )
            await session.commit()
        except (UsernameError, PasswordPolicyError, DuplicateUserError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except IntegrityError:
            raise HTTPException(status_code=409, detail="An account already exists") from None
        user_id = user.id
        username = user.username
    auth.login_limiter.reset()
    csrf = _issue_session(request, response, auth, user_id=user_id)
    log.info("auth.setup_ok", username=username)
    return {"status": "ok", "csrf_token": csrf}


LOGIN_FAILED = (
    "Sign-in failed: wrong username, password or code, or the account is locked or disabled"
)


@router.post("/login")
async def login(
    body: LoginBody,
    request: Request,
    response: Response,
    auth: AuthState = Depends(get_auth_state),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    if auth.login_limiter.is_blocked():
        log.warning("auth.login_rate_limited")
        raise HTTPException(status_code=429, detail="Too many failed login attempts; retry later")

    store = _user_store(request)
    user_id: uuid.UUID | None = None
    username = (body.username or "").strip()

    if body.token is not None:
        # Legacy shared-token login: only while no local user exists (T2.13).
        if await store.count() > 0:
            await record_audit(
                db,
                category="auth",
                action="login_refused",
                payload={"reason": "token_mode_disabled_local_users_exist"},
            )
            await db.commit()
            raise HTTPException(
                status_code=403,
                detail="Local user accounts exist; sign in with username and password",
            )
        if not auth.check_token(body.token):
            auth.login_limiter.record_failure()
            await record_audit(
                db, category="auth", action="login_failed", payload={"reason": "bad_token"}
            )
            await db.commit()
            log.warning("auth.login_failed")
            raise HTTPException(status_code=401, detail="Invalid access token")
        # No reset of the global limiter on a success: failures age out (code review F-025).
    else:
        user, reason = await store.authenticate(
            username, body.password or "", totp=body.totp or None
        )
        if user is None:
            if reason != "totp_required":
                auth.login_limiter.record_failure()
            # Locked and disabled keep their own audit action; the reason stays in the audit row.
            action = {"locked": "login_locked", "disabled": "login_refused"}.get(
                reason, "login_failed"
            )
            await record_audit(
                db,
                category="auth",
                action=action,
                payload={"username": username, "reason": reason},
            )
            await db.commit()
            log.warning("auth.login_failed", username=username, reason=reason)
            # Past the password: "TOTP code required" already tells the password was right, so
            # a wrong code may say so too (the UI asks for the code again).
            if reason == "totp_required":
                raise HTTPException(status_code=401, detail="TOTP code required")
            if reason == "bad_totp":
                raise HTTPException(status_code=401, detail="Invalid TOTP code")
            # One answer for an unknown user, a wrong password or code, and a disabled or
            # locked account: the status never tells which (code review F-027).
            raise HTTPException(status_code=401, detail=LOGIN_FAILED)
        user_id = user.id
        await record_audit(
            db, category="auth", action="login_ok", payload={"username": username}, user_id=user.id
        )
        await db.commit()

    csrf = _issue_session(request, response, auth, user_id=user_id)
    log.info("auth.login_ok", username=username or None)
    return {"status": "ok", "csrf_token": csrf}


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    auth: AuthState = Depends(get_auth_state),
) -> dict[str, str]:
    auth.revoke_session(request.cookies.get(SESSION_COOKIE))
    response.delete_cookie(SESSION_COOKIE)
    response.delete_cookie(CSRF_COOKIE)
    return {"status": "ok"}
