"""Record the analyst's feedback and turn it into library entries (T1.35, ADR-0010).

Everything is checked against the case before it is stored: a rated rule must be one the code
rendered for this case (matched by tool and canonical query), an entity must belong to the case,
a missing indicator must parse as a seedable IOC. A bad verdict with a reason becomes a
correction at once (the analyst asked that the next runs take it into account); a validated run
becomes an example when the analyst saves it to the library.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.iocs import IOCError, detect, refang
from tia.contracts.events import RunEventType
from tia.db.models import Entity, Feedback, Lesson, Run, RunEvent, RunReview
from tia.engine.digest import token_roles
from tia.engine.outcome import TOOLS, build_outcome, prevalence_threshold
from tia.engine.transforms.catalog import TransformSpec
from tia.feedback.corrections import load_corrections
from tia.feedback.library import (
    MIN_SITUATION_SCORE,
    correction_text,
    example_text,
    save_entry,
    triggers_of,
)
from tia.feedback.situation import PRESENCE_WEIGHT, case_situation
from tia.feedback.vocab import MAX_NOTE_CHARS, REASON_TEXT
from tia.graph.store import case_graph, edge_provenance
from tia.scoring.config import ScoringSettings
from tia.scoring.service import score_rows

MAX_EXAMPLE_PIVOTS = 8


_last_stamp: datetime | None = None


def _now() -> datetime:
    """Strictly increasing within the process: the latest item per target wins, and a
    database default may round to the second (SQLite) or repeat within one transaction
    (Postgres), and the system clock may return the same value twice (Windows)."""
    global _last_stamp
    now = datetime.now(UTC)
    if _last_stamp is not None and now <= _last_stamp:
        now = _last_stamp + timedelta(microseconds=1)
    _last_stamp = now
    return now


class FeedbackError(ValueError):
    """The feedback does not fit the case (unknown rule, foreign entity, bad indicator)."""


@dataclass(frozen=True)
class RuleRef:
    tool: str
    query: str
    clauses: list[dict[str, Any]]
    uses: list[str]


def _note(text: str | None) -> str:
    return (text or "").strip()[:MAX_NOTE_CHARS]


async def case_rules(
    session: AsyncSession,
    case_id: uuid.UUID,
    specs: Mapping[str, TransformSpec],
    scoring: ScoringSettings,
) -> list[RuleRef]:
    """Every rule the outcome shows for this case today (corrections applied, as the UI)."""
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    scored = score_rows(entities, relationships, provenance, specs, scoring)
    roles = await token_roles(session, case_id)
    corrections = await load_corrections(session, case_id)
    outcome = build_outcome(
        entities,
        relationships,
        scored.clusters,
        roles,
        None,
        corrections,
        prevalence_threshold(scoring),  # the outcome the UI shows (T2.25.j)
    )
    return [
        RuleRef(r["tool"], r["query"], list(r["clauses"]), list(r["uses"]))
        for cluster in outcome["clusters"]
        for r in cluster["rules"]
        if r.get("query")
    ]


async def _entity(session: AsyncSession, case_id: uuid.UUID, entity_id: uuid.UUID) -> Entity:
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case_id:
        raise FeedbackError("entity not found in this case")
    return entity


async def _seeds(session: AsyncSession, case_id: uuid.UUID) -> list[Entity]:
    rows = await session.scalars(select(Entity).where(Entity.case_id == case_id))
    return [e for e in rows if (e.attributes or {}).get("seed") is True]


async def record_rule_feedback(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    run_id: uuid.UUID | None,
    user_id: uuid.UUID | None,
    author: str | None,
    tool: str,
    query: str,
    rating: str,
    reason: str | None,
    field: str | None,
    note: str | None,
    rules: Sequence[RuleRef],
) -> tuple[Feedback, Lesson | None]:
    if tool not in TOOLS:
        raise FeedbackError("unknown tool")
    rule = next((r for r in rules if r.tool == tool and r.query == query), None)
    if rule is None:
        raise FeedbackError("this rule is not one the case's outcome shows")
    if rating == "bad" and reason is None:
        raise FeedbackError("say what was wrong with the rule (a reason)")
    fields = [str(c["field"]) for c in rule.clauses]
    chosen: int | None = None
    if reason in ("generic_trait", "wrong_field"):
        if field is None and len(fields) == 1:
            field = fields[0]
        if field not in fields:
            raise FeedbackError("pick which clause of the rule is wrong (one of its fields)")
        chosen = fields.index(str(field))
    trait = (
        await _entity(session, case_id, uuid.UUID(rule.uses[chosen]))
        if chosen is not None
        else None
    )
    used = [await _entity(session, case_id, uuid.UUID(u)) for u in rule.uses]
    row = Feedback(
        created_at=_now(),
        case_id=case_id,
        run_id=run_id,
        user_id=user_id,
        target="rule",
        rating=rating,
        reason=reason if rating == "bad" else None,
        tool=tool,
        query=rule.query,
        value_type=trait.type if trait else None,
        value=trait.value if trait else None,
        note=_note(note),
        attributes={"fields": fields, "uses": rule.uses, "field": field},
    )
    session.add(row)
    await session.flush()
    entry = None
    if rating == "bad" and reason is not None:
        entry = await _rule_correction(
            session, case_id, run_id, author, tool, reason, fields, field, trait, used, row.note
        )
    await record_audit(
        session,
        category="feedback",
        action=f"rule_{rating}",
        case_id=case_id,
        payload={"feedback_id": str(row.id), "tool": tool, "reason": reason},
    )
    return row, entry


async def _rule_correction(
    session: AsyncSession,
    case_id: uuid.UUID,
    run_id: uuid.UUID | None,
    author: str | None,
    tool: str,
    reason: str,
    fields: list[str],
    field: str | None,
    trait: Entity | None,
    used: list[Entity],
    note: str,
) -> Lesson:
    types = sorted({e.type for e in used})
    # Type-level corrections apply wherever the trait type is (score 0.5); the others need a
    # similar situation (the case's features, default minimum).
    min_score, situation = MIN_SITUATION_SCORE, sorted(await case_situation(session, case_id))
    values = ",".join(sorted(e.value.casefold() for e in used))
    if reason == "generic_trait" and trait is not None:
        subject, advice = (
            f"a {trait.type} used as a hunting trait",
            "Never pivot on that value or build a rule on it; look for a trait the operator chose.",
        )
        triggers, situation = triggers_of([trait]), []  # this value only
        key = f"generic:{trait.type}:{trait.value.casefold()}"
    elif reason == "wrong_field" and trait is not None:
        subject, advice = (
            f"the {tool} field {field} for a {trait.type}",
            f"Do not write {tool} queries on {field} for a {trait.type}.",
        )
        triggers, situation, min_score = {}, [f"has:{trait.type}"], PRESENCE_WEIGHT
        key = f"wrong_field:{tool}:{field}:{trait.type}"
    elif reason == "too_broad":
        subject, advice = (
            f"a {tool} rule on {', '.join(fields)} alone",
            "Add an operator-specific trait before searching.",
        )
        triggers, situation = triggers_of(used), [f"has:{t}" for t in types]
        min_score = PRESENCE_WEIGHT
        key = f"too_broad:{tool}:{','.join(sorted(fields))}:{values}"
    else:
        subject, advice = f"a {tool} hunting rule built on {', '.join(types)}", ""
        triggers = triggers_of(used)
        key = f"rule:{reason}:{tool}:{values}"
    return await save_entry(
        session,
        kind="correction",
        title=f"Correction: {REASON_TEXT[reason].split(' (')[0]} ({tool})",
        text=correction_text(reason, subject, advice),
        note=note,
        case_id=case_id,
        run_id=run_id,
        triggers=triggers,
        situation=situation,
        min_score=min_score,
        key=key,
        author=author,
        extra={"reason": reason},
    )


async def record_entity_feedback(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    run_id: uuid.UUID | None,
    user_id: uuid.UUID | None,
    author: str | None,
    entity_id: uuid.UUID,
    rating: str,
    reason: str | None,
    note: str | None,
) -> tuple[Feedback, Lesson | None]:
    entity = await _entity(session, case_id, entity_id)
    if reason is not None and rating != "unrelated":
        raise FeedbackError("a reason only goes with 'unrelated'")
    row = Feedback(
        created_at=_now(),
        case_id=case_id,
        run_id=run_id,
        user_id=user_id,
        target="entity",
        rating=rating,
        reason=reason,
        entity_id=entity.id,
        value_type=entity.type,
        value=entity.value,
        note=_note(note),
        attributes={},
    )
    session.add(row)
    await session.flush()
    entry = None
    if rating == "unrelated" and reason == "generic_trait":
        entry = await save_entry(
            session,
            kind="correction",
            title=f"Correction: a generic {entity.type}",
            text=correction_text(
                reason,
                f"a {entity.type} found in a case",
                "Never pivot on that value or build a rule on it.",
            ),
            note=row.note,
            case_id=case_id,
            run_id=run_id,
            triggers=triggers_of([entity]),
            situation=[],  # this value only
            key=f"generic:{entity.type}:{entity.value.casefold()}",
            author=author,
            extra={"reason": reason},
        )
    await record_audit(
        session,
        category="feedback",
        action=f"entity_{rating}",
        case_id=case_id,
        payload={"feedback_id": str(row.id), "entity_id": str(entity.id), "reason": reason},
    )
    return row, entry


async def record_missing(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    run_id: uuid.UUID | None,
    user_id: uuid.UUID | None,
    author: str | None,
    value: str,
    note: str | None,
) -> tuple[Feedback, Lesson]:
    """An indicator the analyst found and the run did not: validated like a seed."""
    try:
        ioc = detect(refang(value.strip()))
    except (IOCError, ValueError) as exc:
        raise FeedbackError(f"not a recognised indicator: {exc}") from None
    row = Feedback(
        created_at=_now(),
        case_id=case_id,
        run_id=run_id,
        user_id=user_id,
        target="missing",
        rating="missing",
        reason="missed_pivot",
        value_type=ioc.type,
        value=ioc.normalised_value,
        note=_note(note),
        attributes={},
    )
    session.add(row)
    await session.flush()
    seeds = await _seeds(session, case_id)
    entry = await save_entry(
        session,
        kind="correction",
        title=f"Correction: a missed {ioc.type}",
        text=correction_text(
            "missed_pivot",
            f"the run (it did not reach a {ioc.type} the analyst found)",
            "Read the analyst's note for the pivot that leads there.",
        ),
        note=row.note,
        case_id=case_id,
        run_id=run_id,
        triggers=triggers_of(seeds),
        situation=sorted(await case_situation(session, case_id)),
        key=f"missed:{ioc.type}:{ioc.normalised_value.casefold()}",
        author=author,
        extra={"reason": "missed_pivot", "missing_type": ioc.type},
    )
    await record_audit(
        session,
        category="feedback",
        action="missing",
        case_id=case_id,
        payload={"feedback_id": str(row.id), "type": ioc.type},
    )
    return row, entry


async def _run_pivots(session: AsyncSession, run_id: uuid.UUID) -> list[tuple[str, str]]:
    """(transform id, input entity type) of the run's pivots that added something, in order."""
    out: list[tuple[str, str]] = []
    rows = await session.execute(
        select(RunEvent.payload)
        .where(RunEvent.run_id == run_id, RunEvent.event_type == RunEventType.PIVOT_RESULT.value)
        .order_by(RunEvent.seq)
    )
    for (payload,) in rows:
        data = payload if isinstance(payload, dict) else {}
        if not data.get("new_entities"):
            continue
        try:
            entity = await session.get(Entity, uuid.UUID(str(data.get("entity_id"))))
        except ValueError:
            continue
        transform = data.get("transform_id")
        if entity is None or not isinstance(transform, str):
            continue
        pair = (transform, entity.type)
        if pair not in out:
            out.append(pair)
        if len(out) >= MAX_EXAMPLE_PIVOTS:
            break
    return out


async def _good_rules(
    session: AsyncSession, case_id: uuid.UUID, run_id: uuid.UUID
) -> tuple[list[tuple[str, list[str]]], list[Entity]]:
    """The rules of this run the analyst rated good (latest rating per rule wins)."""
    latest: dict[tuple[str, str], Feedback] = {}
    for row in await session.scalars(
        select(Feedback)
        .where(Feedback.case_id == case_id, Feedback.target == "rule")
        .order_by(Feedback.created_at, Feedback.id)
    ):
        if row.run_id == run_id and row.tool and row.query:
            latest[(row.tool, row.query)] = row
    rules: list[tuple[str, list[str]]] = []
    traits: list[Entity] = []
    for (tool, _), row in latest.items():
        if row.rating != "good":
            continue
        attrs = row.attributes or {}
        rules.append((tool, [str(f) for f in attrs.get("fields") or []]))
        for raw in attrs.get("uses") or []:
            try:
                entity = await session.get(Entity, uuid.UUID(str(raw)))
            except ValueError:
                continue
            if entity is not None and entity.case_id == case_id:
                traits.append(entity)
    return rules, traits


async def record_review(
    session: AsyncSession,
    *,
    run: Run,
    user_id: uuid.UUID | None,
    author: str | None,
    verdict: str,
    reason: str | None,
    decisive_entity_id: uuid.UUID | None,
    note: str | None,
    save_to_library: bool,
) -> tuple[RunReview, list[Lesson]]:
    decisive = (
        await _entity(session, run.case_id, decisive_entity_id) if decisive_entity_id else None
    )
    if verdict == "complete" and reason is not None:
        raise FeedbackError("a complete run has nothing to correct: leave the reason empty")
    review = RunReview(
        created_at=_now(),
        run_id=run.id,
        case_id=run.case_id,
        user_id=user_id,
        verdict=verdict,
        reason=reason,
        decisive_entity_id=decisive.id if decisive else None,
        note=_note(note),
    )
    session.add(review)
    await session.flush()
    entries: list[Lesson] = []
    if save_to_library:
        seeds = await _seeds(session, run.case_id)
        situation = sorted(await case_situation(session, run.case_id))
        if verdict in ("complete", "partial"):
            rules, traits = await _good_rules(session, run.case_id, run.id)
            anchors = ([decisive] if decisive else []) + traits
            entries.append(
                await save_entry(
                    session,
                    kind="example",
                    title=(
                        f"Example: a {decisive.type} led to the operator's hosts"
                        if decisive
                        else f"Example: a validated {run.workflow} run"
                    ),
                    text=example_text(
                        verdict=verdict,
                        seed_types=[s.type for s in seeds],
                        pivots=await _run_pivots(session, run.id),
                        decisive_type=decisive.type if decisive else None,
                        rules=rules,
                    ),
                    note=review.note,
                    case_id=run.case_id,
                    run_id=run.id,
                    triggers=triggers_of(anchors),
                    situation=situation,
                    key=f"example:{run.id}",
                    author=author,
                    extra={"verdict": verdict},
                )
            )
        if reason is not None:
            entries.append(
                await save_entry(
                    session,
                    kind="correction",
                    title=f"Correction: {REASON_TEXT[reason].split(' (')[0]}",
                    text=correction_text(reason, "the run's course"),
                    note=review.note,
                    case_id=run.case_id,
                    run_id=run.id,
                    triggers=triggers_of([*seeds, *([decisive] if decisive else [])]),
                    situation=situation,
                    key=f"run:{run.id}:{reason}",
                    author=author,
                    extra={"reason": reason, "verdict": verdict},
                )
            )
        review.library_id = entries[0].id if entries else None
    await record_audit(
        session,
        category="feedback",
        action="review",
        case_id=run.case_id,
        payload={
            "review_id": str(review.id),
            "run_id": str(run.id),
            "verdict": verdict,
            "reason": reason,
            "library": [str(e.id) for e in entries],
        },
    )
    return review, entries
