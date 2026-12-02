"""Request-scoped current user id (T2.13), read by the audit writer.

The security middleware sets the contextvar from the session cookie before the route runs, so
every `record_audit` in that request is attributed to the signed-in user without touching each
call site. Worker/CLI context leaves it None.
"""

from __future__ import annotations

import contextvars
import uuid

current_user_id: contextvars.ContextVar[uuid.UUID | None] = contextvars.ContextVar(
    "tia_current_user_id", default=None
)
