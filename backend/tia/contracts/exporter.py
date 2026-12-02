from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel


class ExportRequest(BaseModel):
    case_id: str
    format: str
    options: dict[str, Any]


class ExportResult(BaseModel):
    content_ref: str
    metadata: dict[str, Any]


class Exporter(Protocol):
    name: str

    async def export(self, req: ExportRequest) -> ExportResult: ...
