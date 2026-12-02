from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel


class SourceQuery(BaseModel):
    source: str
    normalised_key: str
    params: dict[str, Any]


class SourceResult(BaseModel):
    entities: list[dict[str, Any]]
    relationships: list[dict[str, Any]]
    raw_blob_ref: str | None = None


class SourceClient(Protocol):
    """OSINT / telemetry REST client (spec §6.2)."""

    name: str
    enabled: bool

    async def fetch(self, query: SourceQuery) -> SourceResult: ...
