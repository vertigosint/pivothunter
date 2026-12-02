"""Clear pending pivot tokens before the planner sees them (ADR-0006, T2.18.b).

The normalisers mark a token `llm: pending` when the rules alone cannot clear it (spaces,
non-ASCII, long). Before each planning wave the agent sends those values to the LLM classifier
(`tia.trust.token_classifier`) with the run's ledger, and records the verdict on the entity:

- `llm: clean`: the digest shows the value, JSON-quoted, in the DATA block;
- `llm: suspect`: `kind` becomes `suspect`, the entity gets `injection_flags: ["value"]` and an
  `injection_flagged` event (entity type and id only, never the text): never shown to an LLM;
- classifier unavailable (provider down, budget spent): left `pending`, so still withheld, and
  retried at the next wave.
"""

from __future__ import annotations

from typing import Any

from tia.contracts.events import RunEventType
from tia.db.models import Entity
from tia.engine.digest import TOKEN_VALUE_TYPES
from tia.llm.router import CostLedger
from tia.trust.token_classifier import TokenClassifier

MAX_PER_WAVE = 500  # bounds one wave's classifier spend (10 batches of 50)


def pending_tokens(entities: list[Entity]) -> list[Entity]:
    out = []
    for entity in entities:
        check = (entity.attributes or {}).get("token_check")
        if (
            entity.type in TOKEN_VALUE_TYPES
            and isinstance(check, dict)
            and check.get("llm") == "pending"
        ):
            out.append(entity)
    return out[:MAX_PER_WAVE]


async def screen_pending_tokens(
    session_factory: Any,
    entities: list[Entity],
    classifier: TokenClassifier,
    *,
    ledger: CostLedger,
    events: Any,
) -> dict[str, int]:
    """Classify the pending tokens among `entities`; update the DB rows and the given objects
    (the caller builds its digest from them). Returns counts for the run log."""
    pending = pending_tokens(entities)
    counts = {"checked": 0, "clean": 0, "suspect": 0, "unavailable": 0}
    if not pending:
        return counts
    verdicts = await classifier.screen_all([e.value for e in pending], ledger=ledger)
    flagged: list[Entity] = []
    async with session_factory() as session:
        for entity in pending:
            verdict = verdicts[entity.value]
            if "classifier_unavailable" in verdict.reasons:
                counts["unavailable"] += 1
                continue
            row = await session.get(Entity, entity.id)
            if row is None:
                continue
            attrs = dict(row.attributes or {})
            check = dict(attrs.get("token_check") or {})
            if verdict.kind == "suspect":
                check.update(kind="suspect", llm="suspect")
                attrs["injection_flags"] = sorted({*(attrs.get("injection_flags") or []), "value"})
                flagged.append(entity)
                counts["suspect"] += 1
            else:
                check["llm"] = "clean"
                counts["clean"] += 1
            attrs["token_check"] = check
            row.attributes = attrs  # a new dict: SQLAlchemy sees the JSON change
            entity.attributes = attrs
            counts["checked"] += 1
        await session.commit()
    for entity in flagged:
        await events.emit(
            RunEventType.INJECTION_FLAGGED,
            {
                "entity_type": entity.type,
                "entity_id": str(entity.id),
                "fields": ["value"],
                "message": (
                    f"Possible LLM-targeted content in the value of a {entity.type} entity "
                    "(token classifier; withheld from the planner, shown as text only)"
                ),
            },
        )
    return counts
