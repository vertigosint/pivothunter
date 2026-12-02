from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, Field


class ClauseOp(StrEnum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    CONTAINS = "contains"


class QueryClause(BaseModel):
    field: str
    op: ClauseOp
    value_ref: str | None = None
    values: list[str | int] | None = None
    literal: str | int | None = None


class CompositeQuery(BaseModel):
    """Structured query — values are facts or literals, never raw LLM strings."""

    source: str
    clauses: list[QueryClause] = Field(default_factory=list)


class QueryRenderer(Protocol):
    source: str

    def render(self, query: CompositeQuery, facts: dict[str, str]) -> str: ...
