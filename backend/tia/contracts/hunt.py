from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel


class HuntQueryRequest(BaseModel):
    cql: str
    dry_run: bool = False
    limit: int = 100


class HuntQueryResult(BaseModel):
    status: str
    row_count: int
    result_ref: str | None = None
    error: str | None = None


class HuntExecutor(Protocol):
    """NG-SIEM execution via falcon-mcp (stub in M0)."""

    async def execute(self, req: HuntQueryRequest) -> HuntQueryResult: ...

    async def check_scopes(self) -> dict[str, Any]: ...
