"""Local access token + session cookie auth (spec §9.4)."""

from __future__ import annotations

import hmac
import re
import secrets
import time
import uuid
from collections import deque
from dataclasses import dataclass, field

from fastapi import HTTPException, Request, status

from tia.audit.context import current_user_id

SESSION_COOKIE = "tia_session"
CSRF_COOKIE = "tia_csrf"
CSRF_HEADER = "x-csrf-token"

# The access token is only ever shown on the server console; it is never served over HTTP.
# /auth/setup is public but self-disabling: it only works while zero users exist (T2.13.e).
PUBLIC_PATHS = frozenset({"/healthz", "/auth/login", "/auth/status", "/auth/setup"})

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class LoginRateLimiter:
    """Sliding-window limiter on *failed* logins (single-user app: one global window)."""

    def __init__(self, max_failures: int, window_seconds: float) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: deque[float] = deque()

    def _prune(self, now: float) -> None:
        while self._failures and now - self._failures[0] > self.window_seconds:
            self._failures.popleft()

    def is_blocked(self) -> bool:
        self._prune(time.monotonic())
        return len(self._failures) >= self.max_failures

    def record_failure(self) -> None:
        now = time.monotonic()
        self._prune(now)
        self._failures.append(now)

    def reset(self) -> None:
        self._failures.clear()


MIN_TOKEN_CHARS = 32
_TOKEN_RE = re.compile(rf"^[A-Za-z0-9_-]{{{MIN_TOKEN_CHARS},256}}$")


def new_access_token() -> str:
    return secrets.token_urlsafe(32)


def valid_access_token(token: str | None) -> bool:
    """A stored token must look generated (>= 32 url-safe chars), never a hand-picked password."""
    return token is not None and _TOKEN_RE.match(token) is not None


@dataclass
class Session:
    """A signed-in session: monotonic expiry plus the owning user (None in legacy token mode)."""

    expiry: float
    user_id: uuid.UUID | None = None


@dataclass
class AuthState:
    access_token: str
    session_ttl_seconds: int = 12 * 3600
    max_sessions: int = 32
    login_limiter: LoginRateLimiter = field(default_factory=lambda: LoginRateLimiter(5, 60.0))
    # session id -> Session
    sessions: dict[str, Session] = field(default_factory=dict)

    @classmethod
    def generate(cls, session_ttl_seconds: int = 12 * 3600) -> AuthState:
        return cls(access_token=new_access_token(), session_ttl_seconds=session_ttl_seconds)

    def check_token(self, candidate: str) -> bool:
        return hmac.compare_digest(candidate.encode(), self.access_token.encode())

    def _prune_expired(self) -> None:
        now = time.monotonic()
        for sid in [sid for sid, sess in self.sessions.items() if sess.expiry <= now]:
            del self.sessions[sid]

    def create_session(self, *, user_id: uuid.UUID | None = None) -> str:
        self._prune_expired()
        if len(self.sessions) >= self.max_sessions:
            # Evict the session closest to expiry rather than growing unbounded.
            oldest = min(self.sessions, key=lambda sid: self.sessions[sid].expiry)
            del self.sessions[oldest]
        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = Session(
            expiry=time.monotonic() + self.session_ttl_seconds, user_id=user_id
        )
        return sid

    def validate_session(self, sid: str | None) -> Session | None:
        """The live Session, or None. Token-mode sessions are valid with user_id None."""
        if not sid:
            return None
        session = self.sessions.get(sid)
        if session is None:
            return None
        if session.expiry <= time.monotonic():
            del self.sessions[sid]
            return None
        return session

    def revoke_session(self, sid: str | None) -> None:
        if sid:
            self.sessions.pop(sid, None)

    def revoke_user_sessions(self, user_id: uuid.UUID) -> int:
        """Drop every session of a user (account disabled/reset/deleted — T2.13.e)."""
        doomed = [sid for sid, sess in self.sessions.items() if sess.user_id == user_id]
        for sid in doomed:
            del self.sessions[sid]
        return len(doomed)


def get_auth_state(request: Request) -> AuthState:
    auth: AuthState = request.app.state.auth
    return auth


def host_allowed(raw_host: str | None, allowed_hosts: tuple[str, ...]) -> bool:
    """Validate the Host header against the allowlist (DNS-rebinding defence). Fail closed."""
    if not raw_host:
        return False
    host = raw_host.strip().lower()
    if host.startswith("["):  # IPv6 literal: [::1]:8000
        end = host.find("]")
        if end == -1:
            return False
        hostname = host[: end + 1]
        rest = host[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return False
    else:
        hostname, _, port = host.partition(":")
        if port and not port.isdigit():
            return False
    return hostname in allowed_hosts


def is_public_path(path: str) -> bool:
    return path in PUBLIC_PATHS


def enforce_session(request: Request) -> None:
    if is_public_path(request.url.path):
        return
    auth: AuthState = request.app.state.auth
    session = auth.validate_session(request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    # Per-user attribution (T2.13): routes read request.state.user_id; the audit writer reads
    # the contextvar (each request runs in its own task context). None in legacy token mode.
    request.state.user_id = session.user_id
    current_user_id.set(session.user_id)


def enforce_csrf(request: Request) -> None:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    if is_public_path(request.url.path):
        return
    cookie = request.cookies.get(CSRF_COOKIE)
    header = request.headers.get(CSRF_HEADER)
    if not cookie or not header or not hmac.compare_digest(cookie.encode(), header.encode()):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed")
