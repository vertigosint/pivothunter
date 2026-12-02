from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.users_routes import require_admin
from tia.audit.service import iter_audit_jsonl
from tia.db.models import User
from tia.db.session import get_db_session

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("/export.jsonl")
async def export_audit_jsonl(
    session: Annotated[AsyncSession, Depends(get_db_session)],
    _admin: Annotated[User, Depends(require_admin)],
) -> PlainTextResponse:
    """The whole audit trail, every case included: admins only (code review F-023)."""
    body = await iter_audit_jsonl(session)
    return PlainTextResponse(body, media_type="application/x-ndjson")
