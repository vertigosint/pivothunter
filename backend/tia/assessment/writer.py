"""Cluster assessment writer (spec §6.5): one schema-bound LLM call, validated, one repair.

The model receives the evidence pack (spotlighted: entity values are third-party strings), the
computed confidence and its rule trace. Its answer is parsed into `AssessmentDraft`, then checked
by the evidence-citation validator. A rejected draft gets one second attempt with the validator's
errors (our own text, so trusted); a second rejection is final and stored as rejected.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError

from tia.assessment.evidence import EvidencePack
from tia.assessment.validator import LIKELIHOOD_TERMS, Validation, validate_assessment
from tia.contracts.llm import LLMRequest
from tia.llm.egress import DataClass
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.trust.spotlight import spotlight_untrusted

MAX_ATTEMPTS = 2
MAX_FIELD = 4000
MAX_ITEM = 400


def _clip(limit: int) -> Any:
    def clip(value: object) -> object:
        return value[:limit] if isinstance(value, str) else value

    return BeforeValidator(clip)


Long = Annotated[str, _clip(MAX_FIELD)]
Short = Annotated[str, _clip(MAX_ITEM)]

_JUDGED: dict[str, Any] = {
    "type": "object",
    "properties": {"id": {"type": "string"}, "why": {"type": "string"}},
    "required": ["id", "why"],
    "additionalProperties": False,
}

ASSESSMENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "narrative": {"type": "string"},
        "likelihood": {"type": "string", "enum": list(LIKELIHOOD_TERMS)},
        "confidence": {"type": "string", "enum": ["low", "moderate", "high"]},
        "confidence_justification": {"type": "string"},
        "gaps": {"type": "array", "items": {"type": "string"}},
        "next_steps": {"type": "array", "items": {"type": "string"}},
        # ADR-0007: the LLM's own reading of which traits tie the cluster and which are generic.
        "decisive": {"type": "array", "items": _JUDGED},
        "generic": {"type": "array", "items": _JUDGED},
    },
    "required": [
        "summary",
        "narrative",
        "likelihood",
        "confidence",
        "confidence_justification",
        "gaps",
        "next_steps",
        "decisive",
        "generic",
    ],
    "additionalProperties": False,
}


# T2.31.k (`cluster_assessment@v7`): the best explanation of the cluster that is not "one
# operator", argued from the evidence, and what would rule it out. Asked only when
# `EngineDeps.assessment_alternative` is on; the answer is then required.
_ALTERNATIVE: dict[str, Any] = {
    "type": "object",
    "properties": {"explanation": {"type": "string"}, "rule_out": {"type": "string"}},
    "required": ["explanation", "rule_out"],
    "additionalProperties": False,
}
ASSESSMENT_SCHEMA_ALTERNATIVE: dict[str, Any] = copy.deepcopy(ASSESSMENT_SCHEMA)
ASSESSMENT_SCHEMA_ALTERNATIVE["properties"]["alternative"] = _ALTERNATIVE
ASSESSMENT_SCHEMA_ALTERNATIVE["required"] = [*ASSESSMENT_SCHEMA["required"], "alternative"]
MAX_ALTERNATIVE = 1200


class Alternative(BaseModel):
    """The competing explanation (T2.31.k): free text citing evidence, checked by the validator
    like the narrative, and the passive observation that would rule it out."""

    model_config = ConfigDict(extra="forbid")

    explanation: Annotated[str, _clip(MAX_ALTERNATIVE)]
    rule_out: Short = ""


class Judged(BaseModel):
    """One trait or link the assessment judges (ADR-0007): an evidence id and a one-line reason."""

    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, _clip(20)]
    why: Annotated[str, _clip(MAX_FIELD // 4)]  # one sentence, citations included


class AssessmentDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: Long
    narrative: Long
    likelihood: Literal[
        "almost no chance",
        "very unlikely",
        "unlikely",
        "roughly even chance",
        "likely",
        "very likely",
        "almost certain",
    ]
    confidence: Literal["low", "moderate", "high"]
    confidence_justification: Long = ""
    gaps: list[Short] = Field(default_factory=list, max_length=5)
    next_steps: list[Short] = Field(default_factory=list, max_length=5)
    decisive: list[Judged] = Field(default_factory=list, max_length=5)
    generic: list[Judged] = Field(default_factory=list, max_length=5)
    alternative: Alternative | None = None


@dataclass
class Attempt:
    served_by: str
    cost_usd: float
    errors: list[str] = field(default_factory=list)


@dataclass
class WrittenAssessment:
    draft: AssessmentDraft | None
    validation: Validation
    attempts: list[Attempt]
    prompt_ref: str

    @property
    def accepted(self) -> bool:
        return self.draft is not None and self.validation.ok

    @property
    def cost_usd(self) -> float:
        return round(sum(a.cost_usd for a in self.attempts), 6)


def _trace_text(trace: list[dict[str, Any]]) -> str:
    lines = []
    for level in trace:
        checks = [*level.get("all", []), *(c for group in level.get("any", []) for c in group)]
        parts = [
            f"{c['condition']}={c['actual']} ({'ok' if c['ok'] else 'not met'})" for c in checks
        ]
        state = "met" if level.get("met") else "not met"
        lines.append(f"- {level['level']}: {state}; " + ", ".join(parts))
    return "\n".join(lines) or "- (no rules)"


def _feedback(errors: list[str]) -> str:
    if not errors:
        return ""
    listed = "\n".join(f"- {e}" for e in errors[:15])
    return (
        "# Your previous answer was rejected by the validator\n\n"
        f"Fix every point and answer again with the full JSON:\n{listed}"
    )


def _parse(raw: Any, content: str | None) -> AssessmentDraft:
    if raw is None and content:
        raw = json.loads(content)
    return AssessmentDraft.model_validate(raw)


async def write_assessment(
    router: LLMRouter,
    prompt: Prompt,
    *,
    pack: EvidencePack,
    skills: str,
    ledger: CostLedger,
    methodology: bool = False,
    alternative: bool = False,
) -> WrittenAssessment:
    """`methodology`: `skills` holds a pack that is the analyst's methodology or derived from it
    (code review F-010); the call then declares `analyst_methodology` (Mistral only).
    `alternative` (T2.31.k): the prompt asks for the competing explanation; the schema requires
    it and the validator checks it. Off: a draft never keeps one, whatever the model sent."""
    cluster = pack.cluster
    attempts: list[Attempt] = []
    errors: list[str] = []
    draft: AssessmentDraft | None = None
    validation = Validation()
    for _ in range(MAX_ATTEMPTS):
        system = prompt.render(
            {
                "cluster_id": cluster.id,
                "computed": cluster.confidence,
                "metrics": json.dumps(cluster.metrics, sort_keys=True),
                "trace": _trace_text(cluster.trace),
                "skills": skills,
                "feedback": _feedback(errors),
                "evidence": spotlight_untrusted(pack.text, max_len=40_000, label="DATA"),
            }
        )
        request = LLMRequest(
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": "Write the assessment. Answer with the JSON only."},
            ],
            response_schema=ASSESSMENT_SCHEMA_ALTERNATIVE if alternative else ASSESSMENT_SCHEMA,
        )
        routed = await router.complete(
            "cluster_assessment",
            request,
            data_classes={DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA}
            | ({DataClass.ANALYST_METHODOLOGY} if methodology else set()),
            ledger=ledger,
            prompt=prompt,
        )
        attempt = Attempt(routed.served_by, routed.response.cost_usd)
        attempts.append(attempt)
        try:
            draft = _parse(routed.response.parsed, routed.response.content)
        except (ValidationError, json.JSONDecodeError) as exc:
            draft = None
            if isinstance(exc, ValidationError):
                first = exc.errors()[0]
                where = ".".join(str(p) for p in first["loc"])
                errors = [f"the JSON does not match the schema ({where}: {first['msg']})"]
            else:
                errors = ["the answer is not valid JSON"]
            validation = Validation(errors=list(errors))
            attempt.errors = errors
            continue
        if not alternative and draft.alternative is not None:
            draft = draft.model_copy(update={"alternative": None})  # never asked, never checked
        if alternative and draft.alternative is None:
            errors = ["the JSON does not match the schema (alternative: field required)"]
            validation = Validation(errors=list(errors))
            attempt.errors = errors
            continue
        validation = validate_assessment(
            summary=draft.summary,
            narrative=draft.narrative,
            justification=draft.confidence_justification,
            gaps=draft.gaps,
            next_steps=draft.next_steps,
            argued=draft.confidence,
            computed=cluster.confidence,
            pack=pack,
            decisive=[(j.id, j.why) for j in draft.decisive],
            generic=[(j.id, j.why) for j in draft.generic],
            likelihood=draft.likelihood,
            alternative=(
                (draft.alternative.explanation, draft.alternative.rule_out)
                if draft.alternative is not None
                else None
            ),
        )
        errors = attempt.errors = list(validation.errors)
        if validation.ok:
            break
    return WrittenAssessment(draft, validation, attempts, prompt.ref)
