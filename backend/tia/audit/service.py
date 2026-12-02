"""High-level audit API (append-only)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.db.models import AuditEvent


async def log_llm_call(
    session: AsyncSession,
    *,
    provider: str,
    model: str,
    task_type: str,
    data_classes: list[str],
    case_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """`details`: routing outcome, tokens, cost, prompt ref. Never prompts or model output."""
    return await record_audit(
        session,
        category="llm",
        action="complete",
        case_id=case_id,
        payload={
            "provider": provider,
            "model": model,
            "task_type": task_type,
            "data_classes": data_classes,
            **(details or {}),
        },
    )


async def log_api_call(
    session: AsyncSession,
    *,
    source: str,
    transform_id: str | None = None,
    query: str | None = None,
    case_id: uuid.UUID | None = None,
) -> AuditEvent:
    return await record_audit(
        session,
        category="api",
        action="fetch",
        case_id=case_id,
        payload={"source": source, "transform_id": transform_id, "query": query},
    )


async def log_export(
    session: AsyncSession,
    *,
    exporter: str,
    format: str,
    case_id: uuid.UUID | None = None,
) -> AuditEvent:
    return await record_audit(
        session,
        category="export",
        action="run",
        case_id=case_id,
        payload={"exporter": exporter, "format": format},
    )


async def log_policy_decision(
    session: AsyncSession,
    *,
    decision: str,
    reason: str,
    case_id: uuid.UUID | None = None,
) -> AuditEvent:
    return await record_audit(
        session,
        category="policy",
        action=decision,
        case_id=case_id,
        payload={"reason": reason},
    )


async def iter_audit_jsonl(session: AsyncSession) -> str:
    result = await session.execute(select(AuditEvent).order_by(AuditEvent.created_at))
    lines: list[str] = []
    for event in result.scalars():
        row: dict[str, Any] = {
            "id": str(event.id),
            "case_id": str(event.case_id) if event.case_id else None,
            "category": event.category,
            "action": event.action,
            "payload": event.payload,
            "created_at": event.created_at.isoformat(),
        }
        lines.append(json.dumps(row, separators=(",", ":")))
    return "\n".join(lines) + ("\n" if lines else "")
