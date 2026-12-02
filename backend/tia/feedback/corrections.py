"""What code enforces from the analyst's feedback (T1.35, ADR-0010 decision 4).

Code first, prompt second: a correction that code can apply never depends on the model reading
it. Built from the `feedback` rows on every read (append-only, the latest item per target wins):

- **generic**: a (type, value) the analyst called a generic trait. In every case: never offered
  as a pivot (the digest tags it `generic-by-analyst`) and never used in a hunting rule.
- **blocked_fields**: (tool, field, entity type) the analyst called the wrong field. In every
  case: that tool's rules skip the field for that type.
- **unrelated**: entities of *this* case the analyst marked unrelated: no pivot from them.

Typed values only: types, catalog field names and validated entity values from our own graph.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Feedback

MAX_ROWS = 5000


@dataclass(frozen=True)
class Corrections:
    generic: frozenset[tuple[str, str]] = frozenset()
    blocked_fields: frozenset[tuple[str, str, str]] = frozenset()
    unrelated: frozenset[str] = frozenset()

    def is_generic(self, entity_type: str, value: str) -> bool:
        return (entity_type, value.strip().casefold()) in self.generic

    def blocks(self, tool: str, field: str, entity_type: str) -> bool:
        return (tool, field, entity_type) in self.blocked_fields

    def excluded(self, entity_id: str, entity_type: str, value: str) -> str | None:
        """Why the planner may not pivot from this entity, or None."""
        if self.is_generic(entity_type, value):
            return "generic-by-analyst"
        if entity_id in self.unrelated:
            return "unrelated-by-analyst"
        return None


NO_CORRECTIONS = Corrections()


async def load_corrections(session: AsyncSession, case_id: uuid.UUID | None = None) -> Corrections:
    rows = await session.scalars(
        select(Feedback).order_by(Feedback.created_at, Feedback.id).limit(MAX_ROWS)
    )
    generic: dict[tuple[str, str], bool] = {}
    blocked: dict[tuple[str, str, str], bool] = {}
    unrelated: dict[str, bool] = {}
    for row in rows:
        attrs = row.attributes or {}
        value_key = (
            (row.value_type, row.value.strip().casefold()) if row.value_type and row.value else None
        )
        if row.target == "entity" and value_key is not None:
            # An entity label settles its value: generic when unrelated for that reason,
            # cleared when the analyst later confirms it.
            if row.rating == "unrelated" and row.reason == "generic_trait":
                generic[value_key] = True
            elif row.rating == "confirmed":
                generic[value_key] = False
        if row.target == "rule" and row.rating == "bad" and value_key is not None:
            if row.reason == "generic_trait":
                generic[value_key] = True
            field = attrs.get("field")
            if row.reason == "wrong_field" and row.tool and isinstance(field, str):
                blocked[(row.tool, field, value_key[0])] = True
        if (
            case_id is not None
            and row.case_id == case_id
            and row.target == "entity"
            and row.entity_id is not None
        ):
            unrelated[str(row.entity_id)] = row.rating == "unrelated"
    return Corrections(
        generic=frozenset(k for k, on in generic.items() if on),
        blocked_fields=frozenset(k for k, on in blocked.items() if on),
        unrelated=frozenset(k for k, on in unrelated.items() if on),
    )
