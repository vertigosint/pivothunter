from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class StrRef(BaseModel):
    """Reference to untrusted string stored out-of-band from the planner."""

    ref: str = Field(pattern=r"^\$STR_\d+$")


class UntrustedText(BaseModel):
    """Attacker-controlled free text (quarantine LLM only)."""

    text: str
    origin: str


class TypedFact(BaseModel):
    """Validated fact safe for the privileged planner."""

    fact_id: str
    kind: Literal[
        "ipv4",
        "ipv6",
        "domain",
        "url",
        "hash",
        "asn",
        "date",
        "count",
        "score",
        "entity_id",
    ]
    value: str | int | float
