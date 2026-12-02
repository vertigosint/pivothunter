"""Admin user management API (T2.13.e): classic account administration from the app.

Every route requires a signed-in **admin** (`require_admin`): session user loaded from the DB,
role == "admin", not disabled. Mutating routes are CSRF-protected by the global middleware and
audited (the request contextvar attributes them to the admin). Password hashes and TOTP secrets
are never serialized — the response models below exclude them by construction.
"""

from __future__ import annotations

import secrets as pysecrets
import uuid
from typing import Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.auth import AuthState
from tia.audit.writer import record_audit
from tia.db.models import User
from tia.db.session import get_db_session
from tia.users.passwords import PasswordPolicyError
from tia.users.store import DuplicateUserError, UsernameError, UserStore, validate_role
from tia.users.totp import otpauth_url

router = APIRouter(prefix="/api/v1/users", tags=["users"])
log = structlog.get_logger(__name__)


def _user_store(request: Request) -> UserStore:
    store: UserStore = request.app.state.user_store
    return store


async def require_admin(request: Request, db: AsyncSession = Depends(get_db_session)) -> User:
    """The signed-in user, if admin. 403 otherwise (401 is handled by the session middleware)."""
    raw = getattr(request.state, "user_id", None)
    if raw is None:
        raise HTTPException(status_code=403, detail="Admin account required")
    user = await db.get(User, uuid.UUID(str(raw)))
    if user is None or user.disabled or user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin account required")
    return user


def _public(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "username": user.username,
        "role": user.role,
        "disabled": user.disabled,
        "totp_enabled": user.totp_enabled,
        "locked": user.locked_until is not None,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


@router.get("")
async def list_users(
    admin: User = Depends(require_admin), db: AsyncSession = Depends(get_db_session)
) -> dict[str, Any]:
    rows = await db.scalars(select(User).order_by(User.username))
    return {"items": [_public(u) for u in rows]}


class CreateUserBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    role: str = Field(default="analyst", max_length=16)


@router.post("")
async def create_user(
    body: CreateUserBody,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    store = _user_store(request)
    try:
        user = await store.create(body.username, body.password, role=validate_role(body.role))
    except (UsernameError, PasswordPolicyError, DuplicateUserError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await record_audit(
        db,
        category="auth",
        action="user_created",
        payload={
            "username": user.username,
            "role": user.role,
            "by": "api",
            "by_user": admin.username,
        },
    )
    await db.commit()
    log.info("admin.user_created", username=user.username, by=admin.username)
    return _public(user)


@router.post("/{user_id}/disable")
async def disable_user(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    return await _set_disabled(user_id, True, request, admin, db)


@router.post("/{user_id}/enable")
async def enable_user(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    return await _set_disabled(user_id, False, request, admin, db)


async def _set_disabled(
    user_id: uuid.UUID, disabled: bool, request: Request, admin: User, db: AsyncSession
) -> dict[str, Any]:
    store = _user_store(request)
    auth: AuthState = request.app.state.auth
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Unknown user")
    if user.id == admin.id and disabled:
        raise HTTPException(status_code=409, detail="Cannot disable your own account")
    updated = await store.set_disabled(user.username, disabled)
    if disabled:
        auth.revoke_user_sessions(user.id)  # a disabled account loses its live sessions
    await record_audit(
        db,
        category="auth",
        action="user_disabled" if disabled else "user_enabled",
        payload={"username": user.username, "by_user": admin.username},
    )
    await db.commit()
    log.info("admin.user_toggle", username=user.username, disabled=disabled, by=admin.username)
    return _public(updated)


@router.post("/{user_id}/reset-password")
async def reset_password(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    """Set a fresh random password; returned ONCE here, never stored in plain text anywhere."""
    store = _user_store(request)
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Unknown user")
    new_password = pysecrets.token_urlsafe(24)
    await store.set_password(user.username, new_password)
    request.app.state.auth.revoke_user_sessions(user.id)  # force re-login with the new password
    await record_audit(
        db,
        category="auth",
        action="password_reset",
        payload={"username": user.username, "by_user": admin.username},
    )
    await db.commit()
    log.info("admin.password_reset", username=user.username, by=admin.username)
    return {"password": new_password}  # shown once, to hand to the user out of band


@router.post("/{user_id}/totp/enable")
async def totp_enable(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    """Enroll TOTP for a user; the otpauth URL + base32 secret are returned ONCE here."""
    store = _user_store(request)
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Unknown user")
    _user, secret = await store.set_totp(user.username, enable=True)
    assert secret is not None
    await record_audit(
        db,
        category="auth",
        action="totp_enabled",
        payload={"username": user.username, "by_user": admin.username},
    )
    await db.commit()
    log.info("admin.totp_enabled", username=user.username, by=admin.username)
    return {"otpauth_url": otpauth_url(user.username, secret), "secret": secret}


@router.post("/{user_id}/totp/disable")
async def totp_disable(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    store = _user_store(request)
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Unknown user")
    updated, _ = await store.set_totp(user.username, enable=False)
    await record_audit(
        db,
        category="auth",
        action="totp_disabled",
        payload={"username": user.username, "by_user": admin.username},
    )
    await db.commit()
    log.info("admin.totp_disabled", username=user.username, by=admin.username)
    return _public(updated)


@router.delete("/{user_id}")
async def delete_user(
    user_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    store = _user_store(request)
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Unknown user")
    if user.id == admin.id:
        raise HTTPException(status_code=409, detail="Cannot delete your own account")
    username = user.username
    request.app.state.auth.revoke_user_sessions(user.id)
    await store.delete_by_id(user.id)  # audit rows keep the id (no FK, append-only, F-024)
    await record_audit(
        db,
        category="auth",
        action="user_deleted",
        payload={"username": username, "by_user": admin.username},
    )
    await db.commit()
    log.info("admin.user_deleted", username=username, by=admin.username)
    return {"status": "deleted", "username": username}
