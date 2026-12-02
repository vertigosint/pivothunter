"""Pivot planner (T1.18/T1.19): one LLM call per wave, schema-bound, then strict validation.

The LLM returns a JSON plan (schema below). Nothing it says is executed as is: every step is
re-checked against the digest (the transform must be one of the entity's open options, entity
references must exist, query clauses go through the composite-query validators). Rejected steps
become `pivot_skipped` events with the reason, so the analyst sees what the model tried.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError

from tia.contracts.llm import LLMRequest
from tia.engine.digest import Digest
from tia.engine.query import SHODAN_FIELDS, Clause, CompositeQuery
from tia.engine.query_native import LiteralOrigin, NativeQueryError, parse_native
from tia.llm.egress import DataClass
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter, RoutedResponse
from tia.trust.spotlight import spotlight_untrusted

MAX_TEXT = 600
_STEP_ID = re.compile(r"W\d{1,3}S\d{1,3}")


def _clip(value: object) -> object:
    """Free text is advisory: an over-long sentence is clipped, never a reason to fail the run."""
    return value[:MAX_TEXT] if isinstance(value, str) else value


def _step_ref(value: object) -> object:
    """Models decorate step ids ("W1S1 crtsh.cert_fingerprint"); keep the id itself."""
    if not isinstance(value, str):
        return value
    match = _STEP_ID.search(value)
    return match.group(0) if match else value[:20]


Text = Annotated[str, BeforeValidator(_clip)]

# Strict JSON schema (no optional fields, no oneOf): unused fields are "" or [].
_CLAUSE_SCHEMA = {
    "type": "object",
    "properties": {
        "field": {"type": "string"},
        "op": {"type": "string", "enum": ["eq", "neq"]},
        "entity": {"type": "string"},
        "value": {"type": "string"},
    },
    "required": ["field", "op", "entity", "value"],
    "additionalProperties": False,
}
PLAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "evaluation": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "step": {"type": "string"},
                    "verdict": {"type": "string", "enum": ["strong", "weak", "noisy", "empty"]},
                    "note": {"type": "string"},
                },
                "required": ["step", "verdict", "note"],
                "additionalProperties": False,
            },
        },
        "hypothesis": {"type": "string"},
        "confidence": {"type": "string", "enum": ["low", "moderate", "high"]},
        "stop": {"type": "boolean"},
        "stop_reason": {"type": "string"},
        "steps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["transform", "query"]},
                    "transform_id": {"type": "string"},
                    "entity": {"type": "string"},
                    "clauses": {"type": "array", "items": _CLAUSE_SCHEMA},
                    # T2.18.d (ADR-0006): a `query` step writes Shodan native syntax; the engine
                    # parses, validates and re-renders it (never sent as written).
                    "query": {"type": "string"},
                    "rationale": {"type": "string"},
                    "expected_value": {"type": "string", "enum": ["low", "medium", "high"]},
                },
                "required": [
                    "kind",
                    "transform_id",
                    "entity",
                    "clauses",
                    "query",
                    "rationale",
                    "expected_value",
                ],
                "additionalProperties": False,
            },
        },
    },
    "required": ["evaluation", "hypothesis", "confidence", "stop", "stop_reason", "steps"],
    "additionalProperties": False,
}


class PlanClause(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    op: Literal["eq", "neq"]
    entity: str = ""
    value: str = ""


class PlanStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["transform", "query"]
    transform_id: str = ""
    entity: str = ""
    clauses: list[PlanClause] = Field(default_factory=list, max_length=8)
    # T2.18.d: native Shodan syntax for `query` steps (preferred by pivot_planning@v3);
    # `clauses` stays supported so recorded eval plans (v2) still validate.
    query: str = ""
    rationale: Text = ""
    expected_value: Literal["low", "medium", "high"] = "medium"


class Evaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: Annotated[str, BeforeValidator(_step_ref)] = Field(max_length=20)
    verdict: Literal["strong", "weak", "noisy", "empty"]
    note: Text = ""


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evaluation: list[Evaluation] = Field(default_factory=list, max_length=20)
    hypothesis: Text
    confidence: Literal["low", "moderate", "high"]
    stop: bool
    stop_reason: Text = ""
    steps: list[PlanStep] = Field(default_factory=list, max_length=10)


@dataclass
class ValidStep:
    step_id: str
    kind: Literal["transform", "query"]
    rationale: str
    expected_value: str
    transform_id: str = ""
    entity_id: uuid.UUID | None = None
    query: CompositeQuery | None = None
    # T2.18.d: origin of each query literal (entity_ref / planner), recorded in run events.
    origins: list[dict[str, str]] = field(default_factory=list)
    # T2.17.d: a hunt signature ("count" or "search"); "" for a planner step.
    hunt_mode: Literal["", "count", "search"] = ""
    # T2.25.f (hunt_agent@v3): the same signature on ZoomEye, run by code when this Shodan search
    # adds no new host (the second scanner); None otherwise.
    fallback: CompositeQuery | None = None

    def as_state(self) -> dict[str, Any]:
        """Plain values for the graph checkpoint (T2.17.c)."""
        return {
            "step_id": self.step_id,
            "kind": self.kind,
            "rationale": self.rationale,
            "expected_value": self.expected_value,
            "transform_id": self.transform_id,
            "entity_id": str(self.entity_id) if self.entity_id else None,
            "query": self.query.model_dump(mode="json") if self.query else None,
            "origins": self.origins,
            "hunt_mode": self.hunt_mode,
            "fallback": self.fallback.model_dump(mode="json") if self.fallback else None,
        }

    @classmethod
    def from_state(cls, saved: dict[str, Any]) -> ValidStep:
        return cls(
            saved["step_id"],
            saved["kind"],
            saved["rationale"],
            saved["expected_value"],
            transform_id=saved["transform_id"],
            entity_id=uuid.UUID(saved["entity_id"]) if saved["entity_id"] else None,
            query=CompositeQuery.model_validate(saved["query"]) if saved["query"] else None,
            origins=saved["origins"],
            hunt_mode=saved.get("hunt_mode", ""),  # absent from a T2.17.c thread still paused
            fallback=(
                CompositeQuery.model_validate(saved["fallback"]) if saved.get("fallback") else None
            ),
        )


@dataclass
class ValidatedPlan:
    plan: Plan
    steps: list[ValidStep] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)  # (step_id, reason)
    # T2.18.d: safe parse errors of native query steps, for the one planner repair attempt.
    parse_errors: list[str] = field(default_factory=list)


REPEATED_QUERY = "this query already ran in this run"


def query_key(query: Any) -> str:
    """A query's identity within a run: its clauses only (entity ids and the literals the model
    wrote, never a resolved value), keyed with its source unless Shodan. The hunt's
    `signature_key` is this key (T2.17.d)."""
    key = str(query.model_dump_json(include={"clauses"}))
    source = getattr(query, "source", "shodan")
    return key if source == "shodan" else f"{source}:{key}"


def run_query_key(query: Any) -> str:
    """What a run keeps of a query it sent (`AgentState.queried`): the SHA-256 of its
    `query_key`, so checkpoints and events never carry a literal the planner wrote."""
    return hashlib.sha256(query_key(query).encode("utf-8")).hexdigest()


def validate_plan(
    plan: Plan,
    digest: Digest,
    *,
    wave: int,
    max_steps: int,
    query_available: bool,
    query_sources: Mapping[int, str] | None = None,
    ran_queries: Collection[str] = (),  # `run_query_key` of the queries this run sent
    dedupe_queries: bool = True,
) -> ValidatedPlan:
    """`query_sources`: the grammar of each native query step by its 1-based index (a hunt's
    ZoomEye signatures, T2.23.c); every other query step is Shodan. `ran_queries`: the
    `run_query_key` of every query this run already sent (code review 2026-11-30: the planner only
    sees the last wave's outcomes, so it could plan a query twice and pay for it twice).
    `dedupe_queries`: off for a hunt, where the same clauses are a free count in one signature
    and a search in another, and repeats are judged by its own `searched` list."""
    result = ValidatedPlan(plan=plan)
    seen: set[tuple[str, str]] = set()
    seen_queries: set[str] = set(ran_queries)
    for index, step in enumerate(plan.steps, start=1):
        step_id = f"W{wave}S{index}"
        if len(result.steps) >= max_steps:
            result.rejected.append((step_id, f"more than {max_steps} steps in one wave"))
            continue
        if step.entity in digest.excluded or any(c.entity in digest.excluded for c in step.clauses):
            result.rejected.append((step_id, "uses an entity the analyst excluded"))
            continue
        if step.kind == "transform":
            entity_id = digest.entity_id(step.entity)
            if entity_id is None:
                result.rejected.append((step_id, f"unknown entity reference {step.entity!r}"))
                continue
            if step.transform_id not in digest.options.get(step.entity, []):
                result.rejected.append(
                    (step_id, f"{step.transform_id!r} is not an open option for {step.entity}")
                )
                continue
            key = (step.transform_id, step.entity)
            if key in seen:
                result.rejected.append((step_id, "duplicate step"))
                continue
            seen.add(key)
            result.steps.append(
                ValidStep(
                    step_id,
                    "transform",
                    step.rationale,
                    step.expected_value,
                    transform_id=step.transform_id,
                    entity_id=entity_id,
                )
            )
            continue
        # query step: native Shodan syntax (T2.18.d) or typed clauses; entity refs via the digest
        if not query_available:
            result.rejected.append((step_id, "Shodan is not configured"))
            continue
        origins: list[LiteralOrigin] = []
        native = bool(step.query.strip())
        try:
            if native:
                source = (query_sources or {}).get(index, "shodan")
                parsed = parse_native(step.query, source=source, origin="planner", refs=digest.refs)
                query = parsed.query
                origins = parsed.origins
            elif step.clauses:
                clauses = []
                for c in step.clauses:
                    if c.field not in SHODAN_FIELDS:
                        raise ValueError(f"field {c.field!r} is not allowed")
                    if c.entity:
                        ref = digest.entity_id(c.entity)
                        if ref is None:
                            raise ValueError(f"unknown entity reference {c.entity!r}")
                        clauses.append(Clause(field=c.field, op=c.op, entity_id=ref))
                        origins.append(LiteralOrigin(c.field, c.op, "entity_ref"))
                    else:
                        clauses.append(Clause(field=c.field, op=c.op, value=c.value))
                        origins.append(LiteralOrigin(c.field, c.op, "planner"))
                query = CompositeQuery(clauses=clauses)
            else:
                raise ValueError("a query step needs a `query` string (native syntax) or `clauses`")
        except (NativeQueryError, ValueError, ValidationError) as exc:
            reason = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            message = f"invalid native query: {reason}" if native else f"invalid query: {reason}"
            result.rejected.append((step_id, message[:500]))
            if native:  # only a native-syntax refusal gets the one planner repair attempt
                result.parse_errors.append(message[:400])
            continue
        qkey = run_query_key(query)
        if dedupe_queries and qkey in seen_queries:
            result.rejected.append(
                (step_id, REPEATED_QUERY if qkey in ran_queries else "duplicate step")
            )
            continue
        seen_queries.add(qkey)
        anchor = next(
            (c.entity_id for c in query.clauses if c.entity_id is not None),
            digest.entity_id(step.entity),
        )
        result.steps.append(
            ValidStep(
                step_id,
                "query",
                step.rationale,
                step.expected_value,
                entity_id=anchor,
                query=query,
                origins=[o.as_dict() for o in origins],
            )
        )
    return result


@dataclass
class PlannerCall:
    plan: Plan
    routed: RoutedResponse


async def plan_wave(
    router: LLMRouter,
    prompt: Prompt,
    *,
    digest: Digest,
    skills: str,
    previous_wave: str,
    wave: int,
    max_waves: int,
    max_steps: int,
    credits_left: int,
    ledger: CostLedger,
    analyst_notes: str = "(no analyst guidance)",
    # T2.18.d: the syntax sheets of the sources the planner may query (loaded through the
    # FileSkillStore, never by reading skills/ directly).
    syntax: str = "(no syntax sheet loaded)",
    # T2.18.d: one repair attempt — when set, this call follows a plan whose native query
    # failed to parse; the note carries the safe refusal message only.
    repair_note: str | None = None,
    # T2.19.d: `skills` carries a lesson from `c2-families` (the analyst's methodology):
    # the call then declares `analyst_methodology`, which the egress policy keeps on Mistral.
    methodology: bool = False,
    # T2.31.b: the stop guard's note (`tia.engine.leads.guard_note`): the planner stopped with
    # open leads; built by code from references, types, transform ids and counts.
    guard_note: str | None = None,
    # ADR-0018: the spotlighted DATA block, when the session built it (`planner_data`: the run
    # journal and the previous hypothesis before the digest). None: the digest alone.
    data_block: str | None = None,
) -> PlannerCall:
    system = prompt.render(
        {
            "max_steps": str(max_steps),
            "query_fields": ", ".join(sorted(SHODAN_FIELDS)),
            "credits_left": str(credits_left),
            "skills": skills,
            "syntax": syntax,
            "wave": str(wave),
            "max_waves": str(max_waves),
            "llm_left": f"{ledger.remaining_usd:.4f}",
            "previous_wave": previous_wave or "(first planned wave)",
            # Trusted (the authenticated analyst), so outside the spotlighted DATA block.
            "analyst_notes": analyst_notes,
            # Domain names and hashes are attacker-chosen strings even when validated.
            "digest": data_block or spotlight_untrusted(digest.text, max_len=40_000, label="DATA"),
        }
    )
    user = "Plan the next wave. Answer with the JSON plan only."
    if repair_note:
        user += (
            "\n\nYour previous plan for this wave was rejected: "
            f"{repair_note} Return a corrected full plan."
        )
    if guard_note:
        user += f"\n\n{guard_note}"
    request = LLMRequest(
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        response_schema=PLAN_SCHEMA,
    )
    routed = await router.complete(
        "pivot_planning",
        request,
        data_classes={DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA}
        | ({DataClass.ANALYST_METHODOLOGY} if methodology else set()),
        ledger=ledger,
        prompt=prompt,
    )
    raw = routed.response.parsed
    if raw is None and routed.response.content:
        raw = json.loads(routed.response.content)
    return PlannerCall(plan=Plan.model_validate(raw), routed=routed)
