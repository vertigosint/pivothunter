"""Case rules API (T2.29, ADR-0017): TIA's proposals and the analyst's validated rules.

No route runs a rule: TIA proposes and the analyst validates; hunting happens elsewhere
(analyst, 2026-11-30). The only network call is a count: Shodan's free one by default, or the
count of the engine the analyst names (T2.33, `tia.rules.counting`: Netlas, ZoomEye, Modat,
Censys; the last two behind `confirm_credits`). Only totals come back.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import engine_deps
from tia.audit.context import current_user_id
from tia.cases.kinds import CaseKindError
from tia.db.models import Case
from tia.db.session import get_db_session
from tia.engine.runs import EngineDeps
from tia.rules import service
from tia.rules.athar import MAX_RULE_CHARS

router = APIRouter(prefix="/api/v1", tags=["rules"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]

_KEY = r"^(code|cluster):[A-Za-z0-9:_.\-]{1,190}$"
# The engines of `tia.rules.counting.ENGINES` (a test keeps the two lists equal).
CountEngine = Literal["shodan", "netlas", "zoomeye", "modat", "censys"]


class ValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_key: str | None = Field(default=None, pattern=_KEY)
    yaml: str | None = Field(default=None, min_length=1, max_length=MAX_RULE_CHARS)
    name: str | None = Field(default=None, min_length=1, max_length=200)


class UpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml: str | None = Field(default=None, min_length=1, max_length=MAX_RULE_CHARS)
    name: str | None = Field(default=None, min_length=1, max_length=200)


class DismissRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_key: str = Field(pattern=_KEY)


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml: str = Field(min_length=1, max_length=MAX_RULE_CHARS)
    count: bool = False
    # T2.33: where to count; anything but Shodan is asked for by name, never a default.
    engine: CountEngine = "shodan"
    confirm_credits: bool = False


class CountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine: CountEngine = "shodan"
    # Modat and Censys spend a monthly quota: the analyst confirms each count.
    confirm_credits: bool = False


def _refused(exc: Exception) -> HTTPException:
    if isinstance(exc, LookupError):
        return HTTPException(status_code=404, detail="Not found")
    if isinstance(exc, CaseKindError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    return HTTPException(status_code=422, detail=str(exc))


async def _case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/cases/{case_id}/rules")
async def list_rules(case_id: uuid.UUID, session: Session, deps: Deps) -> dict[str, Any]:
    return await service.list_rules(session, await _case(session, case_id), deps)


@router.post("/cases/{case_id}/rules", status_code=status.HTTP_201_CREATED)
async def validate_rule(
    case_id: uuid.UUID, body: ValidateRequest, session: Session, deps: Deps
) -> dict[str, Any]:
    try:
        row = await service.validate(
            session,
            case_id,
            deps,
            proposal_key=body.proposal_key,
            yaml=body.yaml,
            name=body.name,
            user_id=current_user_id.get(),
        )
    except (LookupError, CaseKindError, service.RuleError) as exc:
        raise _refused(exc) from None
    return service.rule_out(row)


@router.post("/cases/{case_id}/rules/dismiss", status_code=status.HTTP_201_CREATED)
async def dismiss_rule(
    case_id: uuid.UUID, body: DismissRequest, session: Session, deps: Deps
) -> dict[str, str]:
    try:
        row = await service.dismiss(session, case_id, deps, proposal_key=body.proposal_key)
    except (LookupError, CaseKindError, service.RuleError) as exc:
        raise _refused(exc) from None
    return {"id": str(row.id), "status": row.status}


@router.post("/cases/{case_id}/rules/preview")
async def preview_rule(
    case_id: uuid.UUID, body: PreviewRequest, session: Session, deps: Deps
) -> dict[str, Any]:
    case = await _case(session, case_id)
    try:
        return await service.preview(
            session,
            case,
            body.yaml,
            deps,
            count=body.count,
            engine=body.engine,
            confirmed=body.confirm_credits,
        )
    except service.RuleError as exc:
        raise _refused(exc) from None


@router.put("/rules/{rule_id}")
async def update_rule(rule_id: uuid.UUID, body: UpdateRequest, session: Session) -> dict[str, Any]:
    try:
        row = await service.update(
            session, rule_id, yaml=body.yaml, name=body.name, user_id=current_user_id.get()
        )
    except (LookupError, CaseKindError, service.RuleError) as exc:
        raise _refused(exc) from None
    return service.rule_out(row)


@router.post("/rules/{rule_id}/count")
async def count_rule(
    rule_id: uuid.UUID, session: Session, deps: Deps, body: CountRequest | None = None
) -> dict[str, Any]:
    asked = body or CountRequest()
    try:
        row = await service.count(
            session, rule_id, deps, engine=asked.engine, confirmed=asked.confirm_credits
        )
    except (LookupError, service.RuleError) as exc:
        raise _refused(exc) from None
    return service.rule_out(row)


@router.delete("/rules/{rule_id}")
async def withdraw_rule(rule_id: uuid.UUID, session: Session) -> dict[str, str]:
    try:
        case_id = await service.withdraw(session, rule_id)
    except (LookupError, CaseKindError) as exc:
        raise _refused(exc) from None
    return {"status": "withdrawn", "case_id": str(case_id)}
