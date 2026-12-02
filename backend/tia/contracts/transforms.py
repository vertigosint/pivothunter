from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel


class TransformInput(BaseModel):
    entity_type: str
    entity_id: str
    value: str


class TransformOutput(BaseModel):
    entities: list[dict[str, Any]]
    relationships: list[dict[str, Any]]


class Transform(Protocol):
    """Catalog transform: typed input → typed outputs (spec §6.3)."""

    id: str
    input_type: str
    output_types: list[str]
    source: str

    async def run(self, inp: TransformInput) -> TransformOutput: ...
