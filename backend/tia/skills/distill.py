"""`tia skills distill` (T2.11.b, spec §8.5): the analyst's notes -> reviewable proposals.

One LLM call per note reference (task `skill_distill`, prompt `prompts/skill_distill/vN.md`, egress
class `analyst_methodology`: Mistral only, analyst decision 2026-11-04). The answer is a list of
proposals of three kinds: a rule for an expertise pack, a new catalog transform, or a step added
to a playbook. Every proposal is validated in code before it is written:

- it cites at least one section of the note it came from, and only sections that exist;
- its text carries no injection phrase or hidden content, and a pack rule carries no raw
  indicator (IPv4, hash): rules describe methods, not a campaign;
- a transform is built into the strict `TransformSpec` (vocabulary, id, costs) with `opsec:
  passive` forced, must be new, and its search field must be in that source's allowlist;
- a playbook step names an existing passive transform not already in that playbook.

Rejected proposals are listed with the reason. Nothing is ever merged: the result is one draft
Markdown file under `proposals/skill-distill/` for the analyst (review queue, HR-11). Only the
repo's `skills/analyst-notes/` is read; imported material (`skills-local/`) is never sent.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError

from tia.contracts.llm import LLMRequest
from tia.engine.playbook import Playbook
from tia.engine.transforms.catalog import TransformSpec
from tia.graph.vocabulary import EntityType
from tia.llm.egress import DataClass
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.reports.safety import md
from tia.skills.importers.local import scan
from tia.skills.store import FileSkillStore
from tia.trust.injection import is_injection_suspect
from tia.trust.spotlight import spotlight_untrusted

SOURCE_PACK = "analyst-notes"
# Packs a rule may go to: every repo pack except the analyst's verbatim notes and generated ones.
EXCLUDED_TARGETS = frozenset({SOURCE_PACK, "pivot-atlas"})
MAX_PROPOSALS = 8
MAX_ATTEMPTS = 2
MAX_NOTE_CHARS = 60_000
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH = re.compile(r"\b[0-9a-fA-F]{32,64}\b")


def _clip(limit: int) -> Any:
    def clip(value: object) -> object:
        return value[:limit] if isinstance(value, str) else value

    return BeforeValidator(clip)


Text = Annotated[str, _clip(1500)]
Short = Annotated[str, _clip(200)]

_TRANSFORM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "input": {"type": "string"},
        "output": {"type": "array", "items": {"type": "string"}},
        "source": {"type": "string"},
        "filter": {"type": "string"},
        "api_credits": {"type": "integer"},
        "pivot_strength_prior": {"type": "string"},
        "fanout_threshold": {"type": "integer"},
    },
    "required": [
        "input",
        "output",
        "source",
        "filter",
        "api_credits",
        "pivot_strength_prior",
        "fanout_threshold",
    ],
    "additionalProperties": False,
}
DISTILL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "proposals": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["pack_rule", "transform", "playbook_step"]},
                    "title": {"type": "string"},
                    "rationale": {"type": "string"},
                    "citations": {"type": "array", "items": {"type": "string"}},
                    "target": {"type": "string"},
                    "text": {"type": "string"},
                    "after": {"type": "string"},
                    "transform": _TRANSFORM_SCHEMA,
                },
                "required": [
                    "kind",
                    "title",
                    "rationale",
                    "citations",
                    "target",
                    "text",
                    "after",
                    "transform",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["proposals"],
    "additionalProperties": False,
}


class RawTransform(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: Short = ""
    output: list[Short] = Field(default_factory=list, max_length=12)
    source: Short = ""
    filter: Short = ""
    api_credits: int = 0
    pivot_strength_prior: Short = ""
    fanout_threshold: int = 0


class RawProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["pack_rule", "transform", "playbook_step"]
    title: Short
    rationale: Text
    citations: list[Short] = Field(default_factory=list, max_length=10)
    target: Short
    text: Text
    after: Short = ""
    transform: RawTransform = Field(default_factory=RawTransform)


class RawAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposals: list[RawProposal] = Field(default_factory=list, max_length=50)


@dataclass(frozen=True)
class Proposal:
    reference: str
    kind: str
    title: str
    rationale: str
    citations: tuple[str, ...]
    payload: dict[str, Any]


@dataclass(frozen=True)
class Rejected:
    reference: str
    title: str
    reason: str


@dataclass
class DistillContext:
    """What a proposal may name: the catalog, playbooks, packs and source fields as they are."""

    specs: Mapping[str, TransformSpec]
    playbooks: Mapping[str, Playbook]
    target_packs: Mapping[str, str]  # pack -> its current core rules (SKILL.md body)
    source_fields: Mapping[str, frozenset[str]]  # source -> allowlisted search fields
    # source -> field -> entity types that can fill it (composite-query field maps)
    field_inputs: Mapping[str, Mapping[str, frozenset[str]]] = field(default_factory=dict)

    @property
    def sources(self) -> list[str]:
        # Sources with a passive transform today: a proposal may add a pivot, not a source.
        return sorted({s.source for s in self.specs.values() if s.opsec == "passive"})


@dataclass
class ReferenceResult:
    reference: str
    sha256: str
    accepted: list[Proposal] = field(default_factory=list)
    rejected: list[Rejected] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


def check_text(*texts: str) -> str | None:
    joined = "\n".join(texts)
    if is_injection_suspect(joined) or scan("proposal", joined, max_tokens=10_000):
        return "suspicious text (injection phrase or hidden content)"
    return None


def check_proposal(
    raw: RawProposal, *, reference: str, sections: set[str], ctx: DistillContext
) -> Proposal | Rejected:
    """Validate one proposal against the note and the current catalog; never trust the model."""

    def reject(reason: str) -> Rejected:
        return Rejected(reference, raw.title.strip() or "(untitled)", reason)

    citations = []
    for cite in raw.citations:
        full = cite.strip() if "#" in cite else f"{reference}#{cite.strip()}"
        if full not in sections:
            return reject(f"cites a section that does not exist: {cite.strip()[:80]!r}")
        citations.append(full)
    if not citations:
        return reject("no citation of the note")
    if problem := check_text(raw.title, raw.rationale, raw.text, raw.target, raw.after):
        return reject(problem)
    target = raw.target.strip()

    payload: dict[str, Any]
    if raw.kind == "pack_rule":
        if target not in ctx.target_packs:
            return reject(f"unknown target pack {target!r}")
        text = " ".join(raw.text.split())
        if not 20 <= len(text) <= 1200:
            return reject("a pack rule is one paragraph of 20 to 1200 characters")
        if IPV4.search(text) or HASH.search(text):
            return reject("a pack rule must describe a method, not quote an indicator")
        payload = {"pack": target, "rule": text}
    elif raw.kind == "transform":
        t = raw.transform
        if target in ctx.specs:
            return reject(f"transform {target!r} already exists")
        if t.source not in ctx.sources:
            return reject(f"unknown or non-passive source {t.source!r}")
        if t.filter and t.filter not in ctx.source_fields.get(t.source, frozenset()):
            return reject(f"{t.source} has no search field {t.filter!r}")
        fillers = ctx.field_inputs.get(t.source, {}).get(t.filter)
        if t.filter and fillers is not None and t.input not in fillers:
            # Live 2026-11-04: a proposal searched SSH host keys with `ssh.hassh` (the HASSH
            # algorithm hash, not the key): the input must be a type that fills the field.
            return reject(
                f"a {t.input} cannot fill {t.source} field {t.filter!r} "
                f"(accepted inputs: {', '.join(sorted(fillers)) or 'none'})"
            )
        spec = {
            "id": target,
            "input": t.input,
            "output": list(dict.fromkeys(t.output)),
            "source": t.source,
            **({"filter": t.filter} if t.filter else {}),
            "cost": {"api_credits": t.api_credits},
            "pivot_strength_prior": t.pivot_strength_prior,
            "fanout_threshold": t.fanout_threshold,
            "opsec": "passive",  # the distiller never proposes an active pivot
            "description": " ".join(raw.text.split()),
        }
        try:
            TransformSpec.model_validate(spec)
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first["loc"]) or "spec"
            return reject(f"invalid transform spec ({where}: {first['msg']})"[:200])
        payload = {"transform": spec}
    else:
        playbook = ctx.playbooks.get(target)
        if playbook is None:
            return reject(f"unknown playbook {target!r}")
        step = raw.text.strip()
        steps = [s.transform for s in playbook.steps]
        spec_of = ctx.specs.get(step)
        if spec_of is None or spec_of.opsec != "passive":
            return reject(f"{step!r} is not a passive catalog transform")
        if spec_of.planner_policy == "never":
            # Live 2026-11-04: a proposal put VirusTotal (1 request/day) in a playbook; what the
            # analyst keeps manual-only is never automated.
            return reject(f"{step} is analyst-only (never automated), not a playbook step")
        if step in steps:
            return reject(f"{step} is already in {target}")
        after = raw.after.strip()
        if after and after not in steps:
            return reject(f"{after!r} is not a step of {target}")
        payload = {"playbook": target, "add_step": step, "after": after or "(end)"}
    return Proposal(
        reference=reference,
        kind=raw.kind,
        title=" ".join(raw.title.split())[:120],
        rationale=" ".join(raw.rationale.split()),
        citations=tuple(dict.fromkeys(citations)),
        payload=payload,
    )


def build_context(repo_root: Path, store: FileSkillStore) -> DistillContext:
    """The catalog, playbooks and repo packs as they are now (local packs are never targets)."""
    from tia.engine.playbook import load_playbooks
    from tia.engine.query import FIELD_MAPS
    from tia.engine.transforms.catalog import load_transform_specs
    from tia.gateway.sources.censys.client import FIELDS as CENSYS_FIELDS
    from tia.gateway.sources.shodan.client import FILTERS as SHODAN_FIELDS
    from tia.gateway.sources.urlscan.client import FIELDS as URLSCAN_FIELDS

    specs = load_transform_specs(repo_root / "catalog" / "transforms")
    skills_root = (repo_root / "skills").resolve()
    targets = {
        p["name"]: store.core_text(p["name"])
        for p in store.index()
        if p["name"] not in EXCLUDED_TARGETS
        and store.pack_root(p["name"]).is_relative_to(skills_root)
    }
    return DistillContext(
        specs=specs,
        playbooks=load_playbooks(repo_root / "catalog" / "playbooks", specs),
        target_packs=targets,
        source_fields={
            "shodan": frozenset(SHODAN_FIELDS),
            "censys": frozenset(CENSYS_FIELDS),
            "urlscan": frozenset(URLSCAN_FIELDS),
        },
        # Only Shodan has a curated field -> entity-type map (`SHODAN_FIELDS`); a Shodan field
        # outside it has no known filler and is refused. Censys/urlscan maps accept every type,
        # so they carry no information and are not checked.
        field_inputs={
            "shodan": {
                name: frozenset(FIELD_MAPS["shodan"].get(name, ("", {}))[1])
                for name in SHODAN_FIELDS
            }
        },
    )


def _catalog_text(ctx: DistillContext) -> str:
    return "\n".join(
        f"- {s.id}: {s.input.value} -> {', '.join(o.value for o in s.output)}, {s.source}, "
        f"{s.cost.api_credits}cr"
        for s in sorted(ctx.specs.values(), key=lambda s: s.id)
        if s.opsec == "passive"
    )


def _playbooks_text(ctx: DistillContext) -> str:
    return "\n".join(
        f"- {p.id}: {', '.join(s.transform for s in p.steps)}" for p in ctx.playbooks.values()
    )


def _sources_text(ctx: DistillContext) -> str:
    """Each search field, with the entity types that can fill it where TIA knows them (the
    validator checks those)."""
    lines = []
    for source in ctx.sources:
        inputs = ctx.field_inputs.get(source)
        fields = [
            name
            if inputs is None
            else f"{name} [{', '.join(sorted(inputs.get(name, ()))) or 'no input type'}]"
            for name in sorted(ctx.source_fields.get(source, ()))
        ]
        lines.append(f"- {source}: {'; '.join(fields) or '(lookups only, no search field)'}")
    return "\n".join(lines)


def _feedback(error: str | None) -> str:
    if not error:
        return ""
    return (
        "# Your previous answer could not be read\n\n"
        f"{error}. Answer again with the full JSON matching the schema."
    )


def note_text(store: FileSkillStore, reference: str) -> tuple[str, list[str], str]:
    """(note with section markers, section ids, sha256 of the text sent)."""
    chunks = store.sections(SOURCE_PACK, reference)
    ids = [f"{reference}#{c.chunk_id}" for c in chunks]
    text = "\n\n".join(f"[section {sid}]\n{c.text}" for sid, c in zip(ids, chunks, strict=True))
    return text, ids, hashlib.sha256(text.encode("utf-8")).hexdigest()


async def distill_reference(
    router: LLMRouter,
    prompt: Prompt,
    *,
    store: FileSkillStore,
    reference: str,
    ctx: DistillContext,
    ledger: CostLedger,
) -> ReferenceResult:
    text, ids, sha = note_text(store, reference)
    result = ReferenceResult(reference=reference, sha256=sha)
    if len(text) > MAX_NOTE_CHARS:
        result.error = f"note longer than {MAX_NOTE_CHARS} characters: split it first"
        return result
    sections = {
        sid: chunk.title
        for sid, chunk in zip(ids, store.sections(SOURCE_PACK, reference), strict=True)
    }
    error: str | None = None
    answer: RawAnswer | None = None
    for _ in range(MAX_ATTEMPTS):
        system = prompt.render(
            {
                "targets": ", ".join(sorted(ctx.target_packs)),
                "feedback": _feedback(error),
                "note_ref": reference,
                "sections": "\n".join(f"- {sid}: {title}" for sid, title in sections.items()),
                "pack_rules": "\n\n".join(
                    f"## {name}\n{body.strip()[:4000]}" for name, body in ctx.target_packs.items()
                ),
                "entity_types": ", ".join(e.value for e in EntityType),
                "sources": _sources_text(ctx),
                "catalog": _catalog_text(ctx),
                "playbooks": _playbooks_text(ctx),
                "note": spotlight_untrusted(text, max_len=MAX_NOTE_CHARS, label="NOTE"),
            }
        )
        request = LLMRequest(
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": "Propose. Answer with the JSON only."},
            ],
            response_schema=DISTILL_SCHEMA,
        )
        routed = await router.complete(
            "skill_distill",
            request,
            data_classes={DataClass.ANALYST_METHODOLOGY},
            ledger=ledger,
            prompt=prompt,
        )
        result.calls.append(
            {"served_by": routed.served_by, "cost_usd": round(routed.response.cost_usd, 6)}
        )
        try:
            raw = routed.response.parsed
            if raw is None:
                raw = json.loads(routed.response.content or "")
            answer = RawAnswer.model_validate(raw)
            break
        except (ValidationError, json.JSONDecodeError):
            error = "The answer did not match the JSON schema"
    if answer is None:
        result.error = "unreadable answer after a repair attempt"
        return result
    seen: set[tuple[str, str]] = set()
    for raw_proposal in answer.proposals[: MAX_PROPOSALS * 2]:
        checked = check_proposal(raw_proposal, reference=reference, sections=set(sections), ctx=ctx)
        if isinstance(checked, Rejected):
            result.rejected.append(checked)
            continue
        key = (checked.kind, json.dumps(checked.payload, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        if len(result.accepted) >= MAX_PROPOSALS:
            result.rejected.append(Rejected(reference, checked.title, "over the 8-proposal cap"))
            continue
        result.accepted.append(checked)
    return result


def render_proposals(
    results: list[ReferenceResult],
    *,
    prompt: Prompt,
    generated_at: datetime,
    spent_usd: float,
) -> str:
    """One draft Markdown file. Model text is Markdown-escaped; payloads are YAML in fences."""
    meta = {
        "title": "Proposals distilled from the analyst notes",
        "review_status": "draft",
        "hr": "HR-11",
        "generated_on": generated_at.isoformat(timespec="seconds"),
        "prompt": f"{prompt.ref} sha256:{prompt.sha256}",
        "llm_cost_usd": round(spent_usd, 6),
        "references": {r.reference: f"sha256:{r.sha256}" for r in results},
        "calls": [c | {"reference": r.reference} for r in results for c in r.calls],
    }
    out = [
        "---",
        yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).rstrip(),
        "---",
        "",
        "# Proposals distilled from the analyst notes",
        "",
        "Draft, written by `tia skills distill` (T2.11.b). **Nothing here is applied.** Each "
        "proposal passed the validator (citations exist, catalog names exist, transform specs "
        "parse, no indicator in rules). Copy what you keep into the pack, catalog or playbook "
        "yourself; a new transform also needs a handler test and a `catalog/COVERAGE.md` row.",
        "",
    ]
    n = 0
    for result in results:
        out.append(f"## From `{result.reference}`")
        out.append("")
        if result.error:
            out += [f"Not distilled: {md(result.error)}", ""]
        if not result.accepted and not result.error:
            out += ["No proposal survived the validator.", ""]
        for p in result.accepted:
            n += 1
            payload = yaml.safe_dump(p.payload, sort_keys=False, allow_unicode=True).rstrip()
            fence = "~~~~" if "```" in payload else "```"
            out += [
                f"### P{n}. {md(p.title)} ({p.kind})",
                "",
                f"- Cites: {', '.join(f'`{c}`' for c in p.citations)}",
                f"- Why: {md(p.rationale)}",
                "",
                f"{fence}yaml",
                payload,
                fence,
                "",
            ]
        if result.rejected:
            out.append("Rejected by the validator:")
            out += [f"- {md(r.title)}: {md(r.reason)}" for r in result.rejected]
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def write_proposals(directory: Path, content: str, generated_at: datetime) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{generated_at.strftime('%Y%m%d-%H%M%S')}.md"
    path.write_text(content, encoding="utf-8", newline="\n")
    return path
