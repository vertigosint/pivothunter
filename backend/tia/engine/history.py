"""What a case has already been through: the pivots executed or skipped for good.

Shared by the agent (it never plans a pivot twice) and the assessment (its next steps never
recommend one already run, HR-17 review 2026-11-28). Transform ids and entity ids only.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.contracts.events import RunEventType
from tia.db.models import Run, RunEvent


async def done_pairs(session: AsyncSession, case_id: uuid.UUID) -> set[tuple[str, str]]:
    """(transform_id, entity_id) already executed or skipped anywhere in this case. A skip the
    engine may retry (a quota, an analyst stop) does not count."""
    rows = await session.execute(
        select(RunEvent.payload)
        .join(Run, Run.id == RunEvent.run_id)
        .where(
            Run.case_id == case_id,
            RunEvent.event_type.in_(
                [RunEventType.PIVOT_RESULT.value, RunEventType.PIVOT_SKIPPED.value]
            ),
        )
    )
    return {
        (str(p.get("transform_id")), str(p.get("entity_id")))
        for (p,) in rows
        if p.get("transform_id") and p.get("entity_id") and not p.get("retryable")
    }
