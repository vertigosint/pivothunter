"""SQLAlchemy-backed user store (T2.13): create/verify users, per-user lockout.

Login attempts are verified against Argon2id hashes. After `max_failures` consecutive failures
(bad passwords and bad TOTP codes alike) the account is locked for `lockout_seconds`; only a
complete sign-in (password, then the code when TOTP is on) resets the counter. A TOTP code is
accepted once: its time step must be later than the last accepted one (code review F-025).

The password is always checked first, against a dummy of the same cost for an unknown username,
so neither the latency nor the order of checks tells whether an account exists, is disabled or
is locked (F-027). Reasons are returned as plain strings ("unknown_user", "bad_password",
"locked", "disabled", "totp_required", "bad_totp"); the API maps them to status codes (the first
four to one identical answer) and never logs the password or the code.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tia.db.models import User
from tia.users.passwords import hash_password, validate_password, verify_dummy, verify_password
from tia.users.totp import generate_secret, match_totp

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
ROLES = ("admin", "analyst")


class RoleError(ValueError):
    pass


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise RoleError(f"role must be one of {ROLES}")
    return role


class UsernameError(ValueError):
    pass


def validate_username(username: str) -> str:
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise UsernameError("username must be 1-64 chars of [A-Za-z0-9_.-], starting alphanumeric")
    return username


class DuplicateUserError(ValueError):
    pass


class UserStore:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        max_failures: int = 5,
        lockout_seconds: float = 900.0,
        hasher: PasswordHasher | None = None,
    ) -> None:
        self._factory = session_factory
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        # Tests can inject a low-cost argon2 hasher.
        self._hasher = hasher

    async def count(self) -> int:
        async with self._factory() as session:
            return int(await session.scalar(select(func.count()).select_from(User)) or 0)

    async def get(self, username: str) -> User | None:
        async with self._factory() as session:
            return await session.scalar(select(User).where(User.username == username))

    async def list(self) -> list[User]:
        async with self._factory() as session:
            rows = await session.scalars(select(User).order_by(User.username))
            return list(rows)

    async def create(
        self, username: str, password: str, *, role: str = "analyst", disabled: bool = False
    ) -> User:
        username = validate_username(username)
        validate_role(role)
        pw_hash = hash_password(password, hasher=self._hasher)
        async with self._factory() as session:
            if await session.scalar(select(User).where(User.username == username)) is not None:
                raise DuplicateUserError(f"user {username!r} already exists")
            user = User(
                username=username,
                password_hash=pw_hash,
                role=role,
                disabled=disabled,
                totp_secret=None,
                totp_enabled=False,
                failed_logins=0,
                locked_until=None,
                last_login_at=None,
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
            return user

    async def delete_by_id(self, user_id: uuid.UUID) -> bool:
        async with self._factory() as session:
            user = await session.get(User, user_id)
            if user is None:
                return False
            await session.delete(user)
            await session.commit()
            return True

    async def set_password(self, username: str, new_password: str) -> User:
        validate_password(new_password)
        async with self._factory() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                raise UsernameError(f"unknown user {username!r}")
            user.password_hash = hash_password(new_password, hasher=self._hasher)
            user.failed_logins = 0
            user.locked_until = None
            await session.commit()
            await session.refresh(user)
            return user

    async def set_totp(self, username: str, *, enable: bool) -> tuple[User, str | None]:
        """Enable (generates and returns the base32 secret, shown once) or disable TOTP."""
        async with self._factory() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                raise UsernameError(f"unknown user {username!r}")
            if enable:
                user.totp_secret = generate_secret()
                user.totp_enabled = True
            else:
                user.totp_secret = None
                user.totp_enabled = False
            user.totp_last_step = None  # a new secret has no used codes
            await session.commit()
            await session.refresh(user)
            return user, user.totp_secret

    async def set_disabled(self, username: str, disabled: bool) -> User:
        async with self._factory() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                raise UsernameError(f"unknown user {username!r}")
            user.disabled = disabled
            await session.commit()
            await session.refresh(user)
            return user

    async def authenticate(
        self,
        username: str,
        password: str,
        *,
        totp: str | None = None,
        record_login: bool = True,
    ) -> tuple[User | None, str]:
        """Returns (user, "") on success or (None, reason) with reason in
        {"unknown_user", "bad_password", "locked", "disabled", "totp_required", "bad_totp"}.

        For an account with TOTP on, `totp` is checked here too: "totp_required" (right
        password, no code) counts nothing and resets nothing; "bad_totp" (a wrong, or already
        used, code) counts toward the lockout like a bad password.

        `record_login=False` re-checks the credentials of a signed-in user before a sensitive
        write (T1.36): failures still count toward the lockout, a success leaves
        `last_login_at` alone."""
        username = username.strip()
        async with self._factory() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                verify_dummy(password, hasher=self._hasher)
                return None, "unknown_user"
            # The hash first, whatever the account's state (code review F-027).
            password_ok = verify_password(user.password_hash, password, hasher=self._hasher)
            if user.disabled:
                return None, "disabled"
            now = datetime.now(UTC)
            locked_until = user.locked_until
            if locked_until is not None and locked_until.tzinfo is None:
                locked_until = locked_until.replace(tzinfo=UTC)  # SQLite returns naive datetimes
            if locked_until is not None and locked_until > now:
                return None, "locked"
            if not password_ok:
                await self._count_failure(session, user, now)
                return None, "bad_password"
            if user.totp_enabled and user.totp_secret:
                if not totp:
                    return None, "totp_required"
                step = match_totp(user.totp_secret, totp)
                last = user.totp_last_step
                if step is None or (last is not None and step <= last):
                    await self._count_failure(session, user, now)
                    return None, "bad_totp"
                user.totp_last_step = step
            user.failed_logins = 0
            user.locked_until = None
            if record_login:
                user.last_login_at = now
            await session.commit()
            await session.refresh(user)
            return user, ""

    async def _count_failure(self, session: AsyncSession, user: User, now: datetime) -> None:
        user.failed_logins = (user.failed_logins or 0) + 1
        if user.failed_logins >= self.max_failures:
            user.locked_until = now + timedelta(seconds=self.lockout_seconds)
        await session.commit()
