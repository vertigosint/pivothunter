"""Case exports (T2.08): POST /cases/{id}/exports {format: stix|csv} -> file download + audit.

STIX 2.1 bundles are validated with the official OASIS validator before being returned
(tia/export/stix_export.py). HUMAN-REVIEW(HR-21) covers the mapping; HUMAN-REVIEW(HR-23) the
live OpenCTI import test needed to close T2.08/T2.09.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.session import get_db_session
from tia.export.service import ExportError, export_case

router = APIRouter(prefix="/api/v1", tags=["exports"])
Session = Annotated[AsyncSession, Depends(get_db_session)]


class ExportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: Literal["stix", "csv"]


@router.post("/cases/{case_id}/exports")
async def export(case_id: uuid.UUID, body: ExportBody, session: Session) -> Response:
    try:
        content, media_type, filename = await export_case(session, case_id, body.format)
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except ExportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
