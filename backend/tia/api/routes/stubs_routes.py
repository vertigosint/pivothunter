"""Stub contract demos — each call writes an audit row."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.service import log_api_call, log_export, log_llm_call
from tia.contracts.exporter import ExportRequest
from tia.contracts.hunt import HuntQueryRequest
from tia.contracts.llm import LLMRequest
from tia.contracts.stubs import StubExporter, StubHuntExecutor, StubLLMProvider
from tia.db.session import get_db_session

router = APIRouter(prefix="/internal/stubs", tags=["internal"])

_llm = StubLLMProvider()
_hunt = StubHuntExecutor()
_exporter = StubExporter()


@router.post("/llm/complete")
async def stub_llm_complete(
    req: LLMRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, str]:
    await log_llm_call(
        session,
        provider=_llm.name,
        model="stub",
        task_type=req.task_type,
        data_classes=["public_osint"],
    )
    await session.commit()
    resp = await _llm.complete(req)
    return {"content": resp.content or ""}


@router.post("/hunt/execute")
async def stub_hunt_execute(
    req: HuntQueryRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, str | int]:
    await log_api_call(session, source="falcon-mcp-stub", query=req.cql[:200])
    await session.commit()
    result = await _hunt.execute(req)
    return {"status": result.status, "row_count": result.row_count}


@router.post("/export")
async def stub_export(
    req: ExportRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, str]:
    await log_export(session, exporter=_exporter.name, format=req.format)
    await session.commit()
    out = await _exporter.export(req)
    return {"content_ref": out.content_ref}
