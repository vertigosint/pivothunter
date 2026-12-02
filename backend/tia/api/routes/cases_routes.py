from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from tia.cases import service
from tia.cases.iocs import IOCError
from tia.cases.kinds import CaseKind, CaseKindError
from tia.cases.schemas import (
    CaseCreate,
    CaseList,
    CaseOut,
    CaseStatus,
    CaseUpdate,
    EntityOut,
    SeedImportResult,
    SeedOut,
    SeedPreview,
    SeedText,
    WarninglistLift,
)
from tia.db.session import get_db_session

router = APIRouter(prefix="/api/v1", tags=["cases"])
Session = Annotated[AsyncSession, Depends(get_db_session)]


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")


@router.post("/cases", status_code=status.HTTP_201_CREATED)
async def create_case(body: CaseCreate, session: Session) -> CaseOut:
    return CaseOut.model_validate(await service.create_case(session, body))


@router.get("/cases")
async def list_cases(
    session: Session,
    case_status: Annotated[CaseStatus | None, Query(alias="status")] = None,
    kind: CaseKind | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CaseList:
    rows, total = await service.list_cases(
        session, status=case_status, limit=limit, offset=offset, kind=kind
    )
    return CaseList(items=[CaseOut.model_validate(r) for r in rows], total=total)


@router.get("/cases/{case_id}")
async def get_case(case_id: uuid.UUID, session: Session) -> CaseOut:
    try:
        return CaseOut.model_validate(await service.get_case(session, case_id))
    except service.CaseNotFoundError:
        raise _not_found() from None


@router.patch("/cases/{case_id}")
async def update_case(case_id: uuid.UUID, body: CaseUpdate, session: Session) -> CaseOut:
    try:
        return CaseOut.model_validate(await service.update_case(session, case_id, body))
    except service.CaseNotFoundError:
        raise _not_found() from None


@router.delete("/cases/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_case(case_id: uuid.UUID, session: Session) -> None:
    """Irreversible: the case, its graph, runs and reports. Audit and cost records are kept."""
    try:
        await service.delete_case(session, case_id)
    except service.CaseNotFoundError:
        raise _not_found() from None
    except service.CaseBusyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None


@router.post("/iocs/parse")
async def preview_seeds(body: SeedText) -> SeedPreview:
    """Parse pasted text without storing anything (UI preview before import)."""
    try:
        parsed = service.preview_seeds(body.text)
    except IOCError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return SeedPreview(
        seeds=[
            SeedOut(type=s.type, value=s.normalised_value, attributes=service.seed_attributes(s))
            for s in parsed.seeds
        ],
        rejected=parsed.rejected,
        duplicates=parsed.duplicates,
        truncated=parsed.truncated,
    )


@router.post("/cases/{case_id}/seeds")
async def import_seeds(case_id: uuid.UUID, body: SeedText, session: Session) -> SeedImportResult:
    try:
        return await service.import_seeds(session, case_id, body.text)
    except service.CaseNotFoundError:
        raise _not_found() from None
    except CaseKindError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except IOCError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.get("/cases/{case_id}/entities")
async def list_entities(case_id: uuid.UUID, session: Session) -> list[EntityOut]:
    try:
        return [EntityOut.model_validate(e) for e in await service.list_entities(session, case_id)]
    except service.CaseNotFoundError:
        raise _not_found() from None


@router.put("/cases/{case_id}/entities/{entity_id}/warninglist-override")
async def lift_warninglist_block(
    case_id: uuid.UUID, entity_id: uuid.UUID, body: WarninglistLift, session: Session
) -> EntityOut:
    """Lift the MISP warning-list block on one entity, with a reason (T1.46, audited)."""
    try:
        entity = await service.lift_warninglist_block(session, case_id, entity_id, body.reason)
    except (service.CaseNotFoundError, service.EntityNotFoundError):
        raise HTTPException(status_code=404, detail="Case or entity not found") from None
    except service.NotBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    return EntityOut.model_validate(entity)


@router.delete("/cases/{case_id}/entities/{entity_id}/warninglist-override")
async def restore_warninglist_block(
    case_id: uuid.UUID, entity_id: uuid.UUID, session: Session
) -> EntityOut:
    """Put the MISP warning-list block back on one entity (T1.46, audited)."""
    try:
        entity = await service.restore_warninglist_block(session, case_id, entity_id)
    except (service.CaseNotFoundError, service.EntityNotFoundError):
        raise HTTPException(status_code=404, detail="Case or entity not found") from None
    except service.NotBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    return EntityOut.model_validate(entity)
