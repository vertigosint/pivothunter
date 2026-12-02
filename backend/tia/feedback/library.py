"""The analyst's reference library (T1.35, ADR-0010 decisions 2-3).

An **example** is a run the analyst validated; a **correction** says what went wrong. Both are
`lessons` rows (kinds `example`, `correction`), approved at save because the analyst writes
them, and withdrawn from the Lessons page like any lesson.

What the planner reads is built by code from typed facts (entity types, catalog transform ids,
tool field names, the verdict and reason) plus the analyst's own note (trusted, screened for
injection like any lesson). Case values never enter that text: they are **triggers**, matched by
code against the values of a new case. Selection is code, never the model: a correction about a
value the case holds always applies; other entries apply when the case's situation (typed
features: a private CA issuer, an mkcert CA, CDN hosting…) is close enough to theirs.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Entity, Lesson
from tia.feedback.situation import case_situation, describe, weight
from tia.feedback.vocab import REASON_TEXT, VERDICT_TEXT
from tia.trust.injection import is_injection_suspect

LIBRARY_KINDS = ("example", "correction")
LIBRARY_PACK = "library"
MAX_ENTRIES_SCANNED = 500
# (ANALYST TUNING, analyst 2026-11-15 option 1) A correction about a value the case holds is
# always read (up to MAX_EXACT, a safety bound); other entries need a similar situation and are
# capped at MAX_SERVED. An entry needs MIN_SITUATION_SCORE of shared features by default: one
# specific feature (3), or several context ones (1 each).
MAX_SERVED = 3
MAX_EXACT = 10
MIN_SITUATION_SCORE = 3.0
MAX_TRIGGERS = 40
MAX_TEXT_CHARS = 1500


@dataclass(frozen=True)
class LibraryMatch:
    ref: str
    kind: str
    title: str
    text: str
    why: str
    score: float

    def block(self) -> str:
        return f"## Analyst library: {self.kind} {self.ref} (applies: {self.why})\n{self.text}"


def ref_of(lesson_id: uuid.UUID) -> str:
    return f"lib-{str(lesson_id)[:8]}"


def triggers_of(entities: Iterable[Entity]) -> dict[str, list[str]]:
    """Exact-match triggers: entity type -> casefolded values (bounded)."""
    out: dict[str, set[str]] = {}
    count = 0
    for entity in entities:
        value = entity.value.strip().casefold()
        if not value or count >= MAX_TRIGGERS:
            continue
        if value not in out.setdefault(entity.type, set()):
            out[entity.type].add(value)
            count += 1
    return {t: sorted(v) for t, v in out.items()}


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def example_text(
    *,
    verdict: str,
    seed_types: Sequence[str],
    pivots: Sequence[tuple[str, str]],
    decisive_type: str | None,
    rules: Sequence[tuple[str, Sequence[str]]],
) -> str:
    """Code-built: types, transform ids and field names only."""
    lines = [f"Example validated by the analyst ({_today()}): the run {VERDICT_TEXT[verdict]}."]
    if seed_types:
        lines.append(f"Starting point: {', '.join(sorted(set(seed_types)))}.")
    if pivots:
        chain = "; ".join(f"{t} on a {etype}" for t, etype in pivots)
        lines.append(f"Pivots that brought results, in order: {chain}.")
    if decisive_type:
        lines.append(f"Decisive trait (analyst): a {decisive_type}.")
    if rules:
        ruled = "; ".join(f"{tool} on {', '.join(fields)}" for tool, fields in rules)
        lines.append(f"Hunting rules the analyst validated: {ruled}.")
    return "\n".join(lines)


def correction_text(reason: str, subject: str, advice: str = "") -> str:
    text = f"Correction from the analyst ({_today()}): {subject} was judged {REASON_TEXT[reason]}."
    return f"{text} {advice}".strip()


async def save_entry(
    session: AsyncSession,
    *,
    kind: str,
    title: str,
    text: str,
    note: str,
    case_id: uuid.UUID,
    run_id: uuid.UUID | None,
    triggers: Mapping[str, Sequence[str]],
    situation: Iterable[str],
    key: str,
    author: str | None,
    min_score: float = MIN_SITUATION_SCORE,
    extra: Mapping[str, Any] | None = None,
) -> Lesson:
    """An approved library entry; the same `key` (same lesson about the same thing) is not
    stored twice: the existing approved entry is returned instead.

    `situation`: the case's situation features when the entry was written (`tia.feedback.
    situation`); `min_score`: how much of it a new case must share for the entry to apply."""
    if kind not in LIBRARY_KINDS:
        raise ValueError(f"unknown library kind {kind!r}")
    for row in await session.scalars(
        select(Lesson).where(Lesson.kind == kind, Lesson.status == "approved")
    ):
        if (row.attributes or {}).get("key") == key:
            return row
    row = Lesson(
        status="approved",
        kind=kind,
        title=title[:120],
        text=text[:MAX_TEXT_CHARS],
        run_id=run_id,
        attributes={
            "source": "analyst_review",
            "key": key,
            "case_id": str(case_id),
            "note": note,
            "triggers": {t: list(v)[:MAX_TRIGGERS] for t, v in triggers.items()},
            "situation": sorted(set(situation)),
            "min_score": min_score,
            "reviewed_by": author,
            "reviewed_at": datetime.now(UTC).isoformat(),
            **(extra or {}),
        },
    )
    session.add(row)
    await session.flush()
    return row


def _served_text(row: Lesson) -> str:
    attrs = row.attributes or {}
    note = attrs.get("note")
    text = row.text
    if isinstance(note, str) and note.strip() and not is_injection_suspect(note):
        text = f"{text}\nAnalyst note: {note.strip()}"
    return text[:MAX_TEXT_CHARS]


def _situation(attrs: Mapping[str, Any]) -> set[str]:
    raw = attrs.get("situation")
    features = {str(f) for f in raw} if isinstance(raw, list) else set()
    # Entries written before situations (T1.35 first cut) named trait types only.
    legacy = attrs.get("match_types")
    if isinstance(legacy, list):
        features |= {f"has:{t}" for t in legacy if isinstance(t, str)}
    return features


async def library_for_case(
    session: AsyncSession, case_id: uuid.UUID, limit: int = MAX_SERVED
) -> list[LibraryMatch]:
    """The approved entries that apply to this case (analyst 2026-11-15, option 1):

    - a **correction** about a value the case holds always applies (it is about this very
      infrastructure), up to `MAX_EXACT`;
    - every other entry applies when the case shares enough of its **situation** (weighted
      features, `tia.feedback.situation`; at least its `min_score`), best first, up to `limit`.
    """
    present: dict[str, set[str]] = {}
    for etype, value in await session.execute(
        select(Entity.type, Entity.value).where(Entity.case_id == case_id)
    ):
        present.setdefault(str(etype), set()).add(str(value).strip().casefold())
    if not present:
        return []
    situation = await case_situation(session, case_id)
    rows = await session.scalars(
        select(Lesson)
        .where(Lesson.status == "approved", Lesson.kind.in_(LIBRARY_KINDS))
        .order_by(Lesson.created_at.desc(), Lesson.id)
        .limit(MAX_ENTRIES_SCANNED)
    )
    exact_hits: list[LibraryMatch] = []
    similar: list[LibraryMatch] = []
    for row in rows:
        attrs = row.attributes or {}
        if is_injection_suspect(f"{row.title}\n{row.text}"):
            continue
        raw = attrs.get("triggers")
        triggers: dict[str, Any] = raw if isinstance(raw, dict) else {}
        exact = [
            t
            for t, values in triggers.items()
            if isinstance(values, list) and present.get(t, set()) & {str(v) for v in values}
        ]
        shared = sorted(_situation(attrs) & situation, key=lambda f: (-weight(f), f))
        score = 10.0 * len(exact) + sum(weight(f) for f in shared)
        if exact:
            why = f"the case holds the same {', '.join(sorted(exact))} value"
        else:
            why = f"same situation: {describe(shared)}"
        match = LibraryMatch(
            ref_of(row.id), row.kind, row.title, _served_text(row), why, round(score, 1)
        )
        if exact and row.kind == "correction":
            exact_hits.append(match)
            continue
        min_score = attrs.get("min_score")
        needed = float(min_score) if isinstance(min_score, int | float) else MIN_SITUATION_SCORE
        if exact or (shared and score >= needed):
            similar.append(match)
    exact_hits.sort(key=lambda m: (-m.score, m.ref))
    similar.sort(key=lambda m: (-m.score, m.kind != "correction", m.ref))
    return exact_hits[:MAX_EXACT] + similar[:limit]


async def forget_case_values(session: AsyncSession, case_id: uuid.UUID) -> int:
    """A deleted case leaves its library entries without its values: the triggers go (they
    are the case's data, under its TLP); the code-built lesson and the analyst's note stay."""
    changed = 0
    for row in await session.scalars(select(Lesson).where(Lesson.kind.in_(LIBRARY_KINDS))):
        attrs = dict(row.attributes or {})
        if attrs.get("case_id") == str(case_id) and attrs.get("triggers"):
            attrs["triggers"] = {}
            attrs["case_deleted"] = True
            row.attributes = attrs
            changed += 1
    return changed
