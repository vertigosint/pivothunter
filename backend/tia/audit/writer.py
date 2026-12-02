"""Append-only audit writer."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.context import current_user_id
from tia.db.models import AuditEvent


async def record_audit(
    session: AsyncSession,
    *,
    category: str,
    action: str,
    payload: dict[str, Any],
    case_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    # `user_id` defaults to the request-scoped signed-in user (T2.13); explicit None (worker,
    # CLI) stays None.
    event = AuditEvent(
        case_id=case_id,
        user_id=user_id if user_id is not None else current_user_id.get(),
        category=category,
        action=action,
        payload=payload,
    )
    if created_at is not None:  # callers that order rows need more than the DB default
        event.created_at = created_at
    session.add(event)
    await session.flush()
    return event
