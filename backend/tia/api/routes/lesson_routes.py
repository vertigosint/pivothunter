"""Lessons review (T2.17.f, ADR-0005 decision 7): the human gate of the agents' memory.

Runs write drafts; only these routes change a status, and no agent tool reaches them. A lesson
steers the agent on every case, so reviewing one takes an admin account (`require_admin`).
Rejecting an approved lesson withdraws it: the next agent turn no longer sees it. The text is
LLM output: the UI shows it as plain text.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.users_routes import require_admin
from tia.audit.writer import record_audit
from tia.db.models import Lesson, User
from tia.db.session import get_db_session

router = APIRouter(prefix="/api/v1/lessons", tags=["lessons"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Admin = Annotated[User, Depends(require_admin)]
MAX_LISTED = 200


class LessonOut(BaseModel):
    id: uuid.UUID
    status: str
    kind: str
    title: str
    text: str
    transforms: list[str]
    stats: dict[str, str]  # the rows of the run the lesson cites
    model: str | None
    reviewed_by: str | None
    # T1.35: library entries (`example`, `correction`) carry the analyst's own note.
    note: str | None = None
    created_at: datetime


class LessonList(BaseModel):
    items: list[LessonOut]


def _out(row: Lesson) -> LessonOut:
    attrs: dict[str, Any] = row.attributes or {}
    return LessonOut(
        id=row.id,
        status=row.status,
        kind=row.kind,
        title=row.title,
        text=row.text,
        transforms=list(attrs.get("transforms") or []),
        stats=dict(attrs.get("stats") or {}),
        model=attrs.get("model"),
        reviewed_by=attrs.get("reviewed_by"),
        note=attrs["note"] if isinstance(attrs.get("note"), str) and attrs["note"] else None,
        created_at=row.created_at,
    )


@router.get("", response_model=LessonList)
async def list_lessons(
    session: Session,
    _: Admin,
    status: Annotated[Literal["draft", "approved", "rejected"] | None, Query()] = None,
) -> LessonList:
    query = select(Lesson).order_by(Lesson.created_at.desc(), Lesson.id).limit(MAX_LISTED)
    if status is not None:
        query = query.where(Lesson.status == status)
    return LessonList(items=[_out(row) for row in await session.scalars(query)])


async def _review(
    session: AsyncSession, admin: User, lesson_id: uuid.UUID, status: str, allowed: tuple[str, ...]
) -> LessonOut:
    row = await session.get(Lesson, lesson_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Lesson not found")
    if row.status not in allowed:
        raise HTTPException(status_code=409, detail=f"This lesson is already {row.status}")
    before = row.status
    row.status = status
    row.attributes = {
        **(row.attributes or {}),
        "reviewed_by": admin.username,
        "reviewed_at": datetime.now(UTC).isoformat(),
    }
    await session.flush()
    await record_audit(
        session,
        category="lesson",
        action=status,
        payload={"lesson_id": str(row.id), "from": before},
    )
    await session.commit()
    await session.refresh(row)
    return _out(row)


@router.post("/{lesson_id}/approve", response_model=LessonOut)
async def approve_lesson(lesson_id: uuid.UUID, session: Session, admin: Admin) -> LessonOut:
    return await _review(session, admin, lesson_id, "approved", ("draft",))


@router.post("/{lesson_id}/reject", response_model=LessonOut)
async def reject_lesson(lesson_id: uuid.UUID, session: Session, admin: Admin) -> LessonOut:
    return await _review(session, admin, lesson_id, "rejected", ("draft", "approved"))
