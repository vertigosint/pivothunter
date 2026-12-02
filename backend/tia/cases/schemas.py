"""Case API schemas (spec §8.1). Strings are validated; nothing here is rendered as HTML."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tia.cases.kinds import CaseKind

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TAG_RE = re.compile(r"^[\w .:/+-]{1,64}$", re.UNICODE)


class TLP(StrEnum):
    """Traffic Light Protocol 2.0 (FIRST)."""

    CLEAR = "CLEAR"
    GREEN = "GREEN"
    AMBER = "AMBER"
    AMBER_STRICT = "AMBER+STRICT"
    RED = "RED"


class CaseStatus(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    ARCHIVED = "archived"


def _clean_title(value: str) -> str:
    value = value.strip()
    if not value or _CONTROL_RE.search(value):
        raise ValueError("title must be non-empty and contain no control characters")
    return value


def _clean_tags(tags: list[str]) -> list[str]:
    out: list[str] = []
    for tag in tags:
        tag = tag.strip()
        if not _TAG_RE.match(tag):
            raise ValueError("tags: 1-64 chars, letters, digits, space and . : / + - _")
        if tag not in out:
            out.append(tag)
    return out


class CaseCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    tlp: TLP = TLP.AMBER
    tags: list[str] = Field(default_factory=list, max_length=50)
    analyst: str | None = Field(default=None, max_length=200)
    # T1.37: the UI always sends it; the default keeps older API clients working.
    kind: CaseKind = CaseKind.PIVOT

    _title = field_validator("title")(_clean_title)
    _tags = field_validator("tags")(_clean_tags)


class CaseUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=500)
    tlp: TLP | None = None
    tags: list[str] | None = Field(default=None, max_length=50)
    status: CaseStatus | None = None

    @field_validator("title")
    @classmethod
    def _title(cls, value: str | None) -> str | None:
        return None if value is None else _clean_title(value)

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _clean_tags(value)


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    tlp: str
    tags: list[str]
    analyst: str | None
    status: str
    kind: str
    created_at: datetime
    updated_at: datetime


class CaseList(BaseModel):
    items: list[CaseOut]
    total: int


class SeedText(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=1_000_000)


class WarninglistLift(BaseModel):
    """Why the analyst lifts a MISP warning-list block on one entity (T1.46). Analyst text, kept
    on the entity and in the audit log; shown as plain text only."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 3 or _CONTROL_RE.search(value):
            raise ValueError("reason: at least 3 characters, no control characters")
        return value


class SeedOut(BaseModel):
    type: str
    value: str
    attributes: dict[str, Any]


class SeedPreview(BaseModel):
    seeds: list[SeedOut]
    rejected: list[str]
    duplicates: int
    truncated: bool


class SeedImportResult(BaseModel):
    added: list[SeedOut]
    already_in_case: list[SeedOut]
    rejected: list[str]
    duplicates: int
    truncated: bool


class EntityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    type: str
    value: str
    normalised_value: str
    attributes: dict[str, Any]
    created_at: datetime
