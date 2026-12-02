"""Analyst feedback and the reference library (T1.35, ADR-0010).

Any signed-in user can review a run: the reviews and feedback items are the analyst's own
judgment, typed and append-only. A bad verdict with a reason becomes a library correction at
once; a validated run becomes an example when the analyst saves it to the library. Library
entries are `lessons` rows: an admin withdraws one from the Lessons page like any lesson.
Nothing here is reachable by an agent tool.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import engine_deps
from tia.db.models import Case, Feedback, Lesson, Run, RunReview, User
from tia.db.session import get_db_session
from tia.engine.runs import EngineDeps
from tia.feedback.service import (
    FeedbackError,
    case_rules,
    record_entity_feedback,
    record_missing,
    record_review,
    record_rule_feedback,
)
from tia.feedback.vocab import MAX_NOTE_CHARS, EntityLabel, Reason, RuleRating, Verdict

router = APIRouter(prefix="/api/v1", tags=["feedback"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]
MAX_LISTED = 500


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: Literal["rule", "entity", "missing"]
    run_id: uuid.UUID | None = None
    # rule
    tool: str | None = Field(default=None, max_length=20)
    query: str | None = Field(default=None, max_length=2000)
    field: str | None = Field(default=None, max_length=80)
    rating: RuleRating | EntityLabel | None = None
    reason: Reason | None = None
    # entity
    entity_id: uuid.UUID | None = None
    # missing
    value: str | None = Field(default=None, max_length=500)
    note: str | None = Field(default=None, max_length=MAX_NOTE_CHARS)


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    reason: Reason | None = None
    decisive_entity_id: uuid.UUID | None = None
    note: str | None = Field(default=None, max_length=MAX_NOTE_CHARS)
    save_to_library: bool = False


class FeedbackOut(BaseModel):
    id: uuid.UUID
    target: str
    run_id: uuid.UUID | None
    rating: str
    reason: str | None
    entity_id: uuid.UUID | None
    tool: str | None
    query: str | None
    value_type: str | None
    value: str | None
    field: str | None
    note: str
    created_at: datetime


class ReviewOut(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    verdict: str
    reason: str | None
    decisive_entity_id: uuid.UUID | None
    note: str
    library_id: uuid.UUID | None
    created_at: datetime


class LibraryEntryOut(BaseModel):
    id: uuid.UUID
    kind: str
    title: str
    status: str


class FeedbackResult(BaseModel):
    feedback: FeedbackOut
    library: LibraryEntryOut | None


class ReviewResult(BaseModel):
    review: ReviewOut
    library: list[LibraryEntryOut]


class CaseFeedback(BaseModel):
    reviews: list[ReviewOut]
    items: list[FeedbackOut]


def _feedback_out(row: Feedback) -> FeedbackOut:
    attrs: dict[str, Any] = row.attributes or {}
    field = attrs.get("field")
    return FeedbackOut(
        id=row.id,
        target=row.target,
        run_id=row.run_id,
        rating=row.rating,
        reason=row.reason,
        entity_id=row.entity_id,
        tool=row.tool,
        query=row.query,
        value_type=row.value_type,
        value=row.value,
        field=field if isinstance(field, str) else None,
        note=row.note,
        created_at=row.created_at,
    )


def _review_out(row: RunReview) -> ReviewOut:
    return ReviewOut(
        id=row.id,
        run_id=row.run_id,
        verdict=row.verdict,
        reason=row.reason,
        decisive_entity_id=row.decisive_entity_id,
        note=row.note,
        library_id=row.library_id,
        created_at=row.created_at,
    )


def _entry_out(row: Lesson) -> LibraryEntryOut:
    return LibraryEntryOut(id=row.id, kind=row.kind, title=row.title, status=row.status)


async def _author(request: Request, session: AsyncSession) -> tuple[uuid.UUID | None, str | None]:
    raw = getattr(request.state, "user_id", None)
    if raw is None:
        return None, None
    user = await session.get(User, uuid.UUID(str(raw)))
    return (user.id, user.username) if user is not None else (None, None)


async def _run_of(session: AsyncSession, case_id: uuid.UUID, run_id: uuid.UUID | None) -> None:
    if run_id is None:
        return
    run = await session.get(Run, run_id)
    if run is None or run.case_id != case_id:
        raise HTTPException(status_code=404, detail="Run not found")


@router.get("/cases/{case_id}/feedback", response_model=CaseFeedback)
async def list_feedback(case_id: uuid.UUID, session: Session) -> CaseFeedback:
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    reviews = await session.scalars(
        select(RunReview)
        .where(RunReview.case_id == case_id)
        .order_by(RunReview.created_at.desc(), RunReview.id)
        .limit(MAX_LISTED)
    )
    items = await session.scalars(
        select(Feedback)
        .where(Feedback.case_id == case_id)
        .order_by(Feedback.created_at.desc(), Feedback.id)
        .limit(MAX_LISTED)
    )
    return CaseFeedback(
        reviews=[_review_out(r) for r in reviews], items=[_feedback_out(f) for f in items]
    )


@router.post("/cases/{case_id}/feedback", response_model=FeedbackResult, status_code=201)
async def add_feedback(
    case_id: uuid.UUID, body: FeedbackIn, request: Request, session: Session, deps: Deps
) -> FeedbackResult:
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    await _run_of(session, case_id, body.run_id)
    user_id, author = await _author(request, session)
    try:
        if body.target == "rule":
            if body.tool is None or body.query is None or body.rating not in ("good", "bad"):
                raise FeedbackError("a rule needs its tool, its query and good or bad")
            row, entry = await record_rule_feedback(
                session,
                case_id=case_id,
                run_id=body.run_id,
                user_id=user_id,
                author=author,
                tool=body.tool,
                query=body.query,
                rating=body.rating,
                reason=body.reason,
                field=body.field,
                note=body.note,
                rules=await case_rules(session, case_id, deps.specs(), deps.scoring),
            )
        elif body.target == "entity":
            if body.entity_id is None or body.rating not in ("confirmed", "unrelated"):
                raise FeedbackError("an entity needs its id and confirmed or unrelated")
            row, entry = await record_entity_feedback(
                session,
                case_id=case_id,
                run_id=body.run_id,
                user_id=user_id,
                author=author,
                entity_id=body.entity_id,
                rating=body.rating,
                reason=body.reason,
                note=body.note,
            )
        else:
            if not body.value:
                raise FeedbackError("paste the indicator the run missed")
            row, entry = await record_missing(
                session,
                case_id=case_id,
                run_id=body.run_id,
                user_id=user_id,
                author=author,
                value=body.value,
                note=body.note,
            )
    except FeedbackError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await session.commit()
    return FeedbackResult(
        feedback=_feedback_out(row), library=_entry_out(entry) if entry is not None else None
    )


@router.post("/runs/{run_id}/review", response_model=ReviewResult, status_code=201)
async def review_run(
    run_id: uuid.UUID, body: ReviewIn, request: Request, session: Session
) -> ReviewResult:
    run = await session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    user_id, author = await _author(request, session)
    try:
        review, entries = await record_review(
            session,
            run=run,
            user_id=user_id,
            author=author,
            verdict=body.verdict,
            reason=body.reason,
            decisive_entity_id=body.decisive_entity_id,
            note=body.note,
            save_to_library=body.save_to_library,
        )
    except FeedbackError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await session.commit()
    return ReviewResult(review=_review_out(review), library=[_entry_out(e) for e in entries])
