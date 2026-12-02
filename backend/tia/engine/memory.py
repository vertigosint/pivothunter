"""Cross-case memory (T2.17.f, ADR-0005 decision 7): a finished run proposes lessons.

One LLM call at the end of a run (task `run_memory`). A lesson says something a later case can
use ("this pivot was noise for X", "this reflex found the cluster"), so nothing of this case may
travel with it. Two layers keep it that way:

- The model never reads the case. `build_stats` turns the run's events into typed rows: catalog
  ids, vocabulary types, counts, Shodan field names. No value, no hypothesis, no reason text
  (skip reasons are matched to a fixed list, never copied). It has nothing to quote.
- `check_lesson` still refuses anything that looks like an indicator or a value of this case,
  and any injection phrase, like `distill`. A lesson must cite the rows that support it.

Lessons are stored as `draft` rows in Postgres, never in the repo: an agent writes nothing but
drafts. Only the analyst approves one, and only an approved one is ever read back
(`tia.skills.lessons`). A failure here costs a run nothing: the investigation is already over.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError
from sqlalchemy import func, select

from tia.assessment.service import load_scored
from tia.audit.writer import record_audit
from tia.contracts.events import RunEventType
from tia.contracts.llm import LLMRequest
from tia.db.models import Lesson, RunEvent
from tia.engine.query import SHODAN_FIELDS
from tia.engine.steps import QUERY_TRANSFORM_ID
from tia.graph.store import edge_provenance
from tia.llm.egress import DataClass
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.skills.distill import HASH, IPV4, check_text
from tia.skills.lessons import AGENT_LESSON_KINDS
from tia.trust.spotlight import spotlight_untrusted

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps

# (ANALYST TUNING) How much a run may propose, and when it is not worth asking.
MAX_LESSONS = 3  # per run
MAX_PENDING = 20  # drafts waiting for review: past this, runs stop proposing (and paying)
MIN_STEPS = 2  # pivots a run must have tried to have anything to say

TASK = "run_memory"
MAX_CLUSTERS = 5
MAX_KNOWN_TITLES = 30
MIN_CASE_VALUE_CHARS = 4  # below this ("AS1", "443") a value says nothing about a case

# Matched against a skip reason, in order. The reason itself never reaches the model.
SKIP_KINDS = (
    ("noise", "noise"),
    ("above", "too broad"),
    ("fan-out", "too broad"),
    ("no host", "empty"),
    ("credit", "no credit"),
    ("quota", "no quota"),
    ("vetoed", "vetoed"),
    ("not approved", "not approved"),
    ("excluded", "excluded"),
    ("invalid", "refused"),
    ("unavailable", "source down"),
)
_QUERY_FIELD = re.compile(r"(?:^|\s)-?([a-z][a-z0-9._]*):")

# Indicators the distill patterns do not cover. Catalog ids and Shodan fields look like domains
# (`shodan.query`, `ssl.jarm`), so they are taken out of the text first.
_IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,}[0-9a-f:]*")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")
_DEFANGED = re.compile(r"\[\.\]|\(\.\)|\[dot\]|hxxp|://")
_ASN = re.compile(r"\bas\d+\b")
_LONG_NUMBER = re.compile(r"\b\d{5,}\b")  # favicon and header hashes

LESSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "lessons": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["noise", "reflex"]},
                    "title": {"type": "string"},
                    "text": {"type": "string"},
                    "citations": {"type": "array", "items": {"type": "string"}},
                    "transforms": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["kind", "title", "text", "citations", "transforms"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["lessons"],
    "additionalProperties": False,
}


def _clip(limit: int) -> Any:
    def clip(value: object) -> object:
        return value[:limit] if isinstance(value, str) else value

    return BeforeValidator(clip)


class RawLesson(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["noise", "reflex"]
    title: Annotated[str, _clip(200)]
    text: Annotated[str, _clip(2000)]
    citations: list[Annotated[str, _clip(20)]] = Field(default_factory=list, max_length=20)
    transforms: list[Annotated[str, _clip(80)]] = Field(default_factory=list, max_length=10)


class RawAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lessons: list[RawLesson] = Field(default_factory=list, max_length=10)


@dataclass(frozen=True)
class RunStats:
    text: str
    rows: frozenset[str]
    steps: int


@dataclass(frozen=True)
class LessonContext:
    """What a lesson is checked against."""

    known_ids: frozenset[str]  # catalog ids and Shodan fields: allowed in the text
    case_values: frozenset[str]  # lower-cased: never allowed in the text
    known_titles: frozenset[str] = frozenset()


@dataclass
class _Tally:
    runs: int = 0
    new_entities: int = 0
    new_links: int = 0
    aggregated: int = 0
    skipped: Counter[str] = field(default_factory=Counter)

    def line(self) -> str:
        parts = [
            f"ran {self.runs}",
            f"new entities {self.new_entities}",
            f"new links {self.new_links}",
        ]
        if self.aggregated:
            parts.append(f"aggregated {self.aggregated}")
        parts += [f"{kind} {n}" for kind, n in sorted(self.skipped.items())]
        return ", ".join(parts)


def skip_kind(reason: object) -> str:
    text = str(reason).lower()
    return next((kind for key, kind in SKIP_KINDS if key in text), "other")


def query_fields(query: object) -> tuple[str, ...]:
    """Field names of a rendered query. Values stay behind."""
    found = {m for m in _QUERY_FIELD.findall(str(query)) if m in SHODAN_FIELDS}
    return tuple(sorted(found))


def _noise_categories(entities: list[Any]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for entity in entities:
        for tag in (entity.attributes or {}).get("noise") or []:
            if isinstance(tag, dict) and isinstance(tag.get("category"), str):
                counts[tag["category"]] += 1
    return counts


async def build_stats(
    deps: EngineDeps, case_id: uuid.UUID, run_id: uuid.UUID, specs: Collection[str]
) -> RunStats:
    """The run as typed rows. Every row is built from catalog ids, vocabulary and counts."""
    transforms: dict[tuple[str, str], _Tally] = {}
    signatures: dict[tuple[str, ...], _Tally] = {}
    allowed = {*specs, QUERY_TRANSFORM_ID}
    async with deps.session_factory() as session:
        events = list(
            await session.scalars(
                select(RunEvent).where(RunEvent.run_id == run_id).order_by(RunEvent.seq)
            )
        )
        provenance = await edge_provenance(session, case_id)
    entities, relationships, scored = await load_scored(deps, case_id)

    # Steps run one at a time, so a result belongs to the plan event just before it.
    tally: _Tally | None = None
    steps = 0
    for event in events:
        data = event.payload
        kind, transform = event.event_type, data.get("transform_id")
        if kind == RunEventType.PIVOT_PLANNED.value and transform in allowed:
            fields = query_fields(data["query"]) if data.get("query") else None
            if fields is not None:
                tally = signatures.setdefault(fields, _Tally())
            else:
                key = (str(transform), str(data.get("entity_type") or "-"))
                tally = transforms.setdefault(key, _Tally())
            steps += bool(data.get("wave"))  # wave 0 is the free enrichment
        elif tally is None or transform not in allowed:
            continue
        elif kind == RunEventType.PIVOT_RESULT.value:
            tally.runs += 1
            tally.new_entities += int(data.get("new_entities") or 0)
            tally.new_links += int(data.get("new_relationships") or 0)
            tally.aggregated += bool(data.get("aggregated_types"))
            tally = None
        elif kind == RunEventType.PIVOT_SKIPPED.value:
            tally.skipped[skip_kind(data.get("reason"))] += 1
            tally = None

    lines: list[str] = []

    def add(text: str) -> None:
        lines.append(f"S{len(lines) + 1} | {text}")

    for (transform, input_type), row in sorted(transforms.items()):
        add(f"transform {transform} on {input_type} | {row.line()}")
    for names, row in sorted(signatures.items()):
        add(f"signature on {' + '.join(names) or 'full text'} | {row.line()}")

    rel_types = {str(r.id): r.type for r in relationships}
    by_id = {str(k): v for k, v in provenance.items()}
    for cluster in scored.clusters[:MAX_CLUSTERS]:
        links = Counter(rel_types[link] for link in cluster.links if link in rel_types)
        found = sorted(
            {t for link in cluster.links for t in by_id.get(link, {}).get("transforms", [])}
            & allowed
        )
        held = ", ".join(f"{name} {n}" for name, n in sorted(links.items())) or "none"
        add(
            f"cluster at {cluster.confidence} | {len(cluster.members)} members | links {held} "
            f"| found by {', '.join(found) or 'unknown'}"
        )
    noise = _noise_categories(entities)
    if noise:
        add("noise tags | " + ", ".join(f"{name} {n}" for name, n in sorted(noise.items())))
    return RunStats("\n".join(lines), frozenset(s.split(" | ", 1)[0] for s in lines), steps)


def _normal(title: str) -> str:
    return " ".join(title.lower().split())


def _names_an_indicator(text: str, ctx: LessonContext) -> str | None:
    plain = text.lower()
    for known in sorted(ctx.known_ids, key=len, reverse=True):
        plain = plain.replace(known.lower(), " ")
    if any(p.search(plain) for p in (IPV4, HASH, _IPV6, _DOMAIN, _DEFANGED, _ASN, _LONG_NUMBER)):
        return "a lesson must describe a method, not quote an indicator"
    if any(value in plain for value in ctx.case_values):
        return "a lesson must not name a value of this case"
    return None


def check_lesson(raw: RawLesson, stats: RunStats, ctx: LessonContext) -> dict[str, Any] | str:
    """The lesson to store, or why it is refused. The reason is our own text: it goes in the
    run's events, so it never echoes what the model wrote."""
    title, text = " ".join(raw.title.split()), " ".join(raw.text.split())
    citations = list(dict.fromkeys(c.strip() for c in raw.citations))
    transforms = list(dict.fromkeys(t.strip() for t in raw.transforms))
    if not 5 <= len(title) <= 120:
        return "a title is 5 to 120 characters"
    if not 20 <= len(text) <= 600:
        return "a lesson is one paragraph of 20 to 600 characters"
    if not citations:
        return "no citation of the run"
    if any(c not in stats.rows for c in citations):
        return "cites a row that does not exist"
    if any(t not in ctx.known_ids for t in transforms):
        return "names an unknown transform"
    if check_text(title, text):
        return "suspicious text (injection phrase or hidden content)"
    if problem := _names_an_indicator(f"{title}\n{text}", ctx):
        return problem
    if _normal(title) in ctx.known_titles:
        return "already known"
    return {
        "kind": raw.kind,
        "title": title,
        "text": text,
        "citations": citations,
        "transforms": transforms,
    }


async def _known_titles(deps: EngineDeps) -> list[str]:
    async with deps.session_factory() as session:
        rows = await session.scalars(
            select(Lesson.title)
            .where(Lesson.kind.in_(AGENT_LESSON_KINDS))
            .order_by(Lesson.created_at.desc())
            .limit(200)
        )
        return list(rows)


async def worth_asking(deps: EngineDeps, run_id: uuid.UUID, stats: RunStats) -> bool:
    if stats.steps < MIN_STEPS:
        return False
    async with deps.session_factory() as session:
        pending = await session.scalar(
            select(func.count())
            .select_from(Lesson)
            .where(Lesson.status == "draft", Lesson.kind.in_(AGENT_LESSON_KINDS))
        )
        written = await session.scalar(
            select(func.count()).select_from(Lesson).where(Lesson.run_id == run_id)
        )
    return int(pending or 0) < MAX_PENDING and not written


def _context(specs: Collection[str], entities: list[Any], titles: list[str]) -> LessonContext:
    return LessonContext(
        known_ids=frozenset({*specs, QUERY_TRANSFORM_ID, *SHODAN_FIELDS}),
        case_values=frozenset(
            e.value.lower() for e in entities if len(e.value) >= MIN_CASE_VALUE_CHARS
        ),
        known_titles=frozenset(_normal(t) for t in titles),
    )


async def propose_lessons(
    router: LLMRouter,
    prompt: Prompt,
    deps: EngineDeps,
    *,
    case_id: uuid.UUID,
    run_id: uuid.UUID,
    stats: RunStats,
    specs: Mapping[str, Any],
    ledger: CostLedger,
) -> tuple[int, list[str]]:
    """Ask once, keep what passes. Returns (stored, reasons for the rest)."""
    titles = await _known_titles(deps)
    entities, _, _ = await load_scored(deps, case_id)
    ctx = _context(specs, entities, titles)
    system = prompt.render(
        {
            "max_lessons": str(MAX_LESSONS),
            "transforms": ", ".join(sorted(specs)),
            "known_titles": "\n".join(f"- {t}" for t in titles[:MAX_KNOWN_TITLES]) or "(none yet)",
            "stats": spotlight_untrusted(stats.text, max_len=20_000, label="DATA"),
        }
    )
    request = LLMRequest(
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": "Propose your lessons. Answer with the JSON only."},
        ],
        response_schema=LESSON_SCHEMA,
    )
    routed = await router.complete(
        TASK, request, data_classes={DataClass.CASE_METADATA}, ledger=ledger, prompt=prompt
    )
    response = routed.response
    try:
        raw = response.parsed if response.parsed is not None else json.loads(response.content or "")
        answer = RawAnswer.model_validate(raw)
    except (ValidationError, ValueError):
        return 0, ["the answer does not match the schema"]

    kept: list[dict[str, Any]] = []
    refused: list[str] = []
    for lesson in answer.lessons:
        checked = check_lesson(lesson, stats, ctx)
        if isinstance(checked, str):
            refused.append(checked)
        elif len(kept) == MAX_LESSONS:
            refused.append("more lessons than a run may propose")
        elif _normal(checked["title"]) in {_normal(k["title"]) for k in kept}:
            refused.append("already known")
        else:
            kept.append(checked)

    async with deps.session_factory() as session:
        rows = [
            Lesson(
                status="draft",
                kind=k["kind"],
                title=k["title"],
                text=k["text"],
                run_id=run_id,
                attributes={
                    "citations": k["citations"],
                    "transforms": k["transforms"],
                    "stats": {
                        line.split(" | ", 1)[0]: line.split(" | ", 1)[1]
                        for line in stats.text.splitlines()
                        if line.split(" | ", 1)[0] in k["citations"]
                    },
                    "case_id": str(case_id),
                    "prompt": prompt.ref,
                    "model": routed.served_by,
                },
            )
            for k in kept
        ]
        session.add_all(rows)
        await session.flush()
        for row in rows:
            await record_audit(
                session,
                category="lesson",
                action="propose",
                case_id=case_id,
                payload={"run_id": str(run_id), "lesson_id": str(row.id), "kind": row.kind},
            )
        await session.commit()
    return len(kept), refused
