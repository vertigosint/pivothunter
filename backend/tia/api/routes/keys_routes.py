"""Set API keys from Settings (T1.36, ADR-0011, HR-43 option (a)).

Write-only: a value is sent once and never read back. No route returns it, not even masked;
the list shows only whether each key is set, when, and by whom. Every write takes an admin
account, the CSRF token (global middleware), the account's password (plus its TOTP code when
enrolled) re-entered, and fits a per-account rate limit. Audit rows carry the key name and the
action only.

The body is parsed by hand: a FastAPI validation error would echo the submitted value back in
its `input` field. Errors here never repeat what was sent.
"""

from __future__ import annotations

import time
import uuid
from collections import deque
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.users_routes import require_admin
from tia.audit.writer import record_audit
from tia.db.models import AuditEvent, User
from tia.db.session import get_db_session
from tia.secrets.store import (
    KNOWN_SECRETS,
    UI_SETTABLE,
    FileSecretStore,
    SecretError,
    check_format,
    get_secret_store,
    store_writable,
)
from tia.users.store import UserStore

router = APIRouter(prefix="/api/v1/settings/keys", tags=["settings"])
log = structlog.get_logger(__name__)
Session = Annotated[AsyncSession, Depends(get_db_session)]
Admin = Annotated[User, Depends(require_admin)]

AUDIT_CATEGORY = "secrets"
WRITE_ACTIONS = ("key_set", "key_replaced", "key_removed")
# Attempts (good or bad) per admin account. Wrong passwords also count toward the account's
# lockout (`UserStore.authenticate`), so guessing through this route locks the account.
WRITE_LIMIT = 10
WRITE_WINDOW_S = 600.0
_writes: dict[uuid.UUID, deque[float]] = {}
MAX_PASSWORD_CHARS = 1024
# The file's mtime and the audit row are written a moment apart.
AUDIT_SLACK = timedelta(seconds=10)

# Display order follows the Settings source list; names only from `KNOWN_SECRETS`.
ORDER = (
    "mistral",
    "anthropic",
    "shodan",
    "censys",
    "urlscan",
    "virustotal",
    "ipdb",
    "modat",
    "netlas",
    "zoomeye",
    "validin",
    "github",
    "opencti",
)


_last_stamp: datetime | None = None


def _stamp() -> datetime:
    """Strictly increasing in the process, so the latest write per key is well defined (the
    DB default rounds to the second on SQLite and the Windows clock may repeat)."""
    global _last_stamp
    now = datetime.now(UTC)
    if _last_stamp is not None and now <= _last_stamp:
        now = _last_stamp + timedelta(microseconds=1)
    _last_stamp = now
    return now


def _rate_limited(user_id: uuid.UUID) -> bool:
    now = time.monotonic()
    window = _writes.setdefault(user_id, deque())
    while window and now - window[0] > WRITE_WINDOW_S:
        window.popleft()
    if len(window) >= WRITE_LIMIT:
        return True
    window.append(now)
    return False


def _name(name: str) -> str:
    if name not in KNOWN_SECRETS:
        raise HTTPException(status_code=422, detail="Unknown key name.")
    if name not in UI_SETTABLE:
        raise HTTPException(
            status_code=422,
            detail="The login token is not set from the UI: use `tia auth token` or `rotate`.",
        )
    return name


async def _body(request: Request, *, with_value: bool) -> dict[str, str | None]:
    try:
        raw = await request.json()
    except ValueError:
        raw = None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="Send a JSON object.")
    allowed = {"password", "totp", *({"value"} if with_value else set())}
    if set(raw) - allowed:
        raise HTTPException(status_code=422, detail="Unexpected field in the request.")
    password, totp = raw.get("password"), raw.get("totp")
    if not isinstance(password, str) or not 0 < len(password) <= MAX_PASSWORD_CHARS:
        raise HTTPException(status_code=422, detail="Re-enter your password to change a key.")
    if totp is not None and not (isinstance(totp, str) and totp.isdigit() and len(totp) <= 8):
        raise HTTPException(status_code=422, detail="The code must be the 6 digits of your app.")
    out: dict[str, str | None] = {"password": password, "totp": totp or None}
    if with_value:
        value = raw.get("value")
        if not isinstance(value, str):
            raise HTTPException(status_code=422, detail="The key must be text.")
        out["value"] = value
    return out


async def _reauthenticate(
    request: Request, session: AsyncSession, admin: User, body: dict[str, str | None], name: str
) -> None:
    store: UserStore = request.app.state.user_store
    user, reason = await store.authenticate(
        admin.username, body["password"] or "", totp=body["totp"], record_login=False
    )
    if user is not None:
        return
    await record_audit(
        session,
        created_at=_stamp(),
        category=AUDIT_CATEGORY,
        action="key_write_refused",
        payload={"name": name, "reason": reason},
    )
    await session.commit()
    log.warning("secrets.write_refused", name=name, reason=reason, by=admin.username)
    if reason == "locked":
        raise HTTPException(status_code=429, detail="Account locked after failed attempts.")
    if reason == "totp_required":
        raise HTTPException(status_code=403, detail="Enter the code from your authenticator app.")
    raise HTTPException(status_code=403, detail="Password or code incorrect.")


def _guard(admin: User, name: str) -> None:
    if _rate_limited(admin.id):
        raise HTTPException(status_code=429, detail="Too many key changes; wait a few minutes.")
    if not store_writable(get_secret_store()):
        raise HTTPException(
            status_code=409,
            detail=(
                "Key storage is read-only here: run `tia secrets set "
                f"{name}` on the host (see secrets/README.md)."
            ),
        )


def _reload(request: Request) -> None:
    reload = getattr(request.app.state, "reload_secrets", None)
    if reload is not None:
        reload()


async def _latest_writes(session: AsyncSession) -> dict[str, tuple[AuditEvent, str | None]]:
    rows = await session.execute(
        select(AuditEvent, User.username)
        .outerjoin(User, User.id == AuditEvent.user_id)
        .where(AuditEvent.category == AUDIT_CATEGORY, AuditEvent.action.in_(WRITE_ACTIONS))
        .order_by(AuditEvent.created_at.desc())
        .limit(500)
    )
    latest: dict[str, tuple[AuditEvent, str | None]] = {}
    for event, username in rows.all():
        name = (event.payload or {}).get("name")  # JSONB filtered in Python (SQLite tests)
        if isinstance(name, str) and name not in latest:
            latest[name] = (event, username)
    return latest


def _aware(moment: datetime) -> datetime:  # SQLite returns naive datetimes
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


async def _rows(session: AsyncSession) -> list[dict[str, Any]]:
    store = get_secret_store()
    latest = await _latest_writes(session)
    rows = []
    for name in ORDER:
        if name not in UI_SETTABLE:
            continue
        present, modified = False, None
        if isinstance(store, FileSecretStore):
            info = store.info(name)
            present, modified = info.present, info.modified_at
        else:
            present = store.get_secret(name) is not None
        row: dict[str, Any] = {
            "name": name,
            "label": KNOWN_SECRETS[name],
            "status": "set" if present else "missing",
            "changed_at": modified.isoformat() if modified else None,
            "changed_by": None,
            "changed_in": "outside" if present else None,
            "last_action": None,
        }
        write = latest.get(name)
        if write is not None:
            event, username = write
            at = _aware(event.created_at)
            # The file is the truth: an app write counts only if nothing changed it since.
            if (present and modified is not None and modified <= at + AUDIT_SLACK) or (
                not present and event.action == "key_removed"
            ):
                row.update(
                    changed_at=at.isoformat(),
                    changed_by=username,
                    changed_in="app",
                    last_action=event.action,
                )
        rows.append(row)
    return rows


@router.get("")
async def list_keys(session: Session, _: Admin) -> dict[str, Any]:
    return {"keys": await _rows(session), "writable": store_writable(get_secret_store())}


@router.put("/{name}")
async def set_key(name: str, request: Request, session: Session, admin: Admin) -> dict[str, Any]:
    name = _name(name)
    _guard(admin, name)
    body = await _body(request, with_value=True)
    try:
        value = check_format(name, body["value"] or "")
    except SecretError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await _reauthenticate(request, session, admin, body, name)
    store = get_secret_store()
    replacing = store.get_secret(name) is not None
    try:
        store.set_secret(name, value)
    except OSError:
        log.error("secrets.write_failed", name=name)
        raise HTTPException(status_code=500, detail="The key could not be saved.") from None
    action = "key_replaced" if replacing else "key_set"
    await record_audit(
        session, created_at=_stamp(), category=AUDIT_CATEGORY, action=action, payload={"name": name}
    )
    await session.commit()
    log.info("secrets." + action, name=name, by=admin.username)
    _reload(request)
    return {"keys": await _rows(session), "writable": True}


@router.post("/{name}/remove")
async def remove_key(name: str, request: Request, session: Session, admin: Admin) -> dict[str, Any]:
    name = _name(name)
    _guard(admin, name)
    body = await _body(request, with_value=False)
    await _reauthenticate(request, session, admin, body, name)
    store = get_secret_store()
    if store.get_secret(name) is None:
        raise HTTPException(status_code=404, detail="No key is stored under this name.")
    try:
        store.delete_secret(name)
    except OSError:
        log.error("secrets.remove_failed", name=name)
        raise HTTPException(status_code=500, detail="The key could not be removed.") from None
    await record_audit(
        session,
        created_at=_stamp(),
        category=AUDIT_CATEGORY,
        action="key_removed",
        payload={"name": name},
    )
    await session.commit()
    log.info("secrets.key_removed", name=name, by=admin.username)
    _reload(request)
    return {"keys": await _rows(session), "writable": True}
