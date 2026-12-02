"""Agentic mode (T1.19, spec §6.4): enrichment wave, then planner waves within hard budgets.

Wave 0 runs the deterministic enrichment playbook (free transforms) on every seed. Each later
wave: digest of the case graph (typed facts only) → one planner call through the LLM router →
plan validated against the digest → steps executed through the same code paths as manual pivots
and analyst queries (noise gate, provenance, audit) → a one-line outcome per step fed back to the
next planner call, which evaluates it first.

Stops: the planner says stop or proposes nothing valid, `max_waves` is reached, or the analyst
presses Stop. Budget exhaustion (API credits, LLM cost, node count) pauses the run instead
(spec §6.4 rule 2): `RunPaused` makes the engine emit `run_paused`.
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal, get_args

import structlog
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.contracts.events import RunEventType
from tia.db.models import Entity, Run, RunEvent
from tia.engine.census import run_census
from tia.engine.digest import (
    WITHHELD,
    Digest,
    build_digest,
    pointless_pivot,
    public_value,
    token_cleared,
    token_roles,
)
from tia.engine.history import done_pairs
from tia.engine.hunt import ClauseKeys, clause_keys, typed_facets
from tia.engine.journal import (
    CONFIDENCES,
    JournalEntry,
    clean_hypothesis,
    judge,
    memory_block,
    record,
)
from tia.engine.journal import entry as journal_entry
from tia.engine.journal import restore as restore_journal
from tia.engine.leads import (
    Lead,
    clean_reason,
    guard_note,
    leads_message,
    load_open_leads,
    open_leads,
    plannable,
    public_summary,
)
from tia.engine.planner import (
    REPEATED_QUERY,
    Plan,
    PlannerCall,
    ValidatedPlan,
    ValidStep,
    plan_wave,
    run_query_key,
    validate_plan,
)
from tia.engine.query import CompositeQuery, QueryError
from tia.engine.query import render as render_query
from tia.engine.query import resolve as resolve_query
from tia.engine.steering import SteeringState, hints_block, load_steering
from tia.engine.steps import (
    PROBE_CREDITS,
    PROBE_REQUESTS,
    QUERY_TRANSFORM_ID,
    QUERY_TRANSFORM_IDS,
    Gate,
    StepResult,
    query_step,
    track_requests,
    transform_step,
)
from tia.engine.token_screening import screen_pending_tokens
from tia.feedback.corrections import load_corrections
from tia.feedback.library import LIBRARY_PACK, library_for_case
from tia.graph.store import case_host_counts
from tia.llm.errors import LLMBudgetError, LLMError
from tia.llm.router import CostLedger
from tia.skills.store import SkillNotApprovedError, skill_refused
from tia.trust.internal import internal_reason
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.token_classifier import TokenClassifier

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps, EventLog
    from tia.llm.prompts import Prompt

PLANNER_SKILLS = ("infra-pivoting", "source-shodan")
# T2.18.d (ADR-0006): the syntax sheets of the sources the planner may query, loaded through
# the FileSkillStore like every pack (never by reading skills/ directly).
PLANNER_SYNTAX_REFS = (("source-shodan", "syntax"),)
# T2.19.d (analyst option a, 2026-11-10): lesson packs whose references reach the planner only
# when the case holds a value their `applies_when` names (a family's fingerprint).
LESSON_PACKS = ("c2-families",)
# Rule-chosen decisive pivot (HR-17, 2026-11-11): see `AgentSession.decisive_first`.
DECISIVE_ISSUER_CN = "shodan.cert_issuer_cn_to_hosts"
# The agent never expands a composite query above this many hosts (tighter than one page).
AGENT_QUERY_LIMIT = 50
# A pivot that needs approval waits this long, then is skipped (retryable) if nobody answered.
APPROVAL_TIMEOUT_S = 120
GATE_POLL_SECONDS = 0.5
LIVE_STATE_KEY = "agent_state_live"

log = structlog.get_logger(__name__)


# T2.26 (analyst 2026-11-29): the analyst caps each quota provider per run and may name the
# search provider they hold the most quota on. Censys counts credits (also inside
# `max_api_credits`, the Shodan + Censys pool); the others count requests, inside their daily
# cap (`*_daily_*_budget`), which still applies. A provider absent from `source_limits` has
# only its daily cap, as before.
LimitedSource = Literal["censys", "zoomeye", "netlas", "modat", "urlscan", "ipdb"]
LIMITED_SOURCES: tuple[str, ...] = get_args(LimitedSource)
SearchProvider = Literal["shodan", "censys", "zoomeye", "netlas", "modat", "urlscan"]
SEARCH_PROVIDERS: tuple[str, ...] = get_args(SearchProvider)
CREDIT_SOURCES = frozenset({"censys"})  # counted in credits, not in requests


class AgentBudget(BaseModel):
    """Hard per-run limits (spec §6.4 rule 2). Defaults are deliberately small."""

    model_config = ConfigDict(extra="forbid")

    max_waves: int = Field(default=3, ge=1, le=10)
    max_steps_per_wave: int = Field(default=4, ge=1, le=10)
    max_api_credits: int = Field(default=2, ge=0, le=20)  # analyst in chat 2026-11-12 (was 1, #13)
    max_llm_cost_usd: float = Field(default=0.20, gt=0, le=5.0)
    max_nodes: int = Field(default=300, ge=10, le=5000)
    # Steering (T1.20): seconds the analyst has to veto each planned pivot (0 = no wait), and
    # pivots costing more than this many credits wait for an explicit approval.
    veto_countdown_s: int = Field(default=0, ge=0, le=60)
    approval_above_credits: int | None = Field(default=None, ge=0, le=20)
    # T2.26: per-run cap per provider (credits for Censys, requests for the others).
    source_limits: dict[LimitedSource, Annotated[int, Field(ge=0, le=1000)]] = Field(
        default_factory=dict
    )
    # T2.26: offered first in the digest and named in the planner's analyst guidance. The trait
    # census and the hunt stay on Shodan (analyst 2026-11-29).
    preferred_source: SearchProvider | None = None


class RunPaused(Exception):  # noqa: N818 - a control-flow signal, not an error
    def __init__(self, reason: str, state: dict[str, Any]) -> None:
        super().__init__(reason)
        self.reason = reason
        self.state = state


MAX_QUERIED = 200  # query keys kept in a checkpoint; a run sends far fewer
TIER2_MAX_ENTITIES = 100  # ceiling of the playbook's `tier2.max_entities` (T2.31.a)
TIER2_RATIONALE = "Enrichment playbook, second hop (free)"
MAX_DECLINED = 20  # declined leads a checkpoint keeps (the guard offers 8 at most, once)
# ADR-0018: what the planner reads. 5: the last wave's lines and the flat digest
# (`pivot_planning@v5`, `pivot_agent@v5`). 6: the run journal, its previous hypothesis,
# links and cluster membership in the digest (`@v6`). The prompt version is pinned to it,
# so adding a newer prompt file never changes a run or an eval replay by itself.
PLANNER_CONTEXTS = (5, 6)
PLANNER_CONTEXT_DEFAULT = 5
DATA_BLOCK_CHARS = {5: 40_000, 6: 60_000}  # the DATA block's length limit
MAX_LEAD_KEY = 120  # "<transform id>|<entity uuid>"
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass
class AgentState:
    wave: int = 0
    credits_used: int = 0
    # T2.26: what this run spent per limited provider (credits for Censys, requests otherwise).
    source_used: dict[str, int] = field(default_factory=dict)
    totals: dict[str, int] = field(
        default_factory=lambda: {"new_entities": 0, "new_relationships": 0}
    )
    stop_reason: str = ""
    previous: str = ""  # last wave's outcome lines, fed to the next planner call
    # `run_query_key` (a SHA-256) of every planner query this run sent: `validate_plan` refuses
    # a repeat, which the planner cannot see past the last wave (code review 2026-11-30).
    queried: list[str] = field(default_factory=list)
    # T2.31.a: discovered entities the second hop of the enrichment finished, so a resume keeps
    # the playbook's cap.
    tier2_entities: int = 0
    # T2.31.b: the stop guard asked the planner once about the open leads, and the reason it
    # gave for each one it declined, by `Lead.key` (ids only; the text is clipped and screened).
    guard_fired: bool = False
    declined: dict[str, str] = field(default_factory=dict)
    open_leads: dict[str, Any] = field(default_factory=dict)  # what the run left untried
    # T2.31.d (ADR-0018), planner context 6 only: one code-built entry per planned step of
    # the run, and the planner's last hypothesis as one screened, clipped line.
    journal: list[JournalEntry] = field(default_factory=list)
    hypothesis: str = ""
    hypothesis_confidence: str = ""
    assessment: dict[str, int] = field(default_factory=dict)  # what `assess` wrote (T2.17.e)
    lessons: dict[str, int] = field(default_factory=dict)  # what `memory` proposed (T2.17.f)

    def as_dict(self, ledger: CostLedger) -> dict[str, Any]:
        out: dict[str, Any] = {
            "wave": self.wave,
            "credits_used": self.credits_used,
            "llm_cost_usd": round(ledger.spent_usd, 6),
            **self.totals,
            "previous": self.previous[-4000:],
            "stop_reason": self.stop_reason,  # `assess` runs after it, and can be paused
        }
        if self.source_used:  # only when a provider budget was spent (T2.26)
            out["source_used"] = dict(self.source_used)
        if self.queried:
            out["queried"] = self.queried[-MAX_QUERIED:]
        if self.tier2_entities:  # only when the second hop ran (T2.31.a)
            out["tier2_entities"] = self.tier2_entities
        if self.guard_fired:  # only once the stop guard asked (T2.31.b)
            out["stop_guard"] = {"fired": True, "declined": dict(self.declined)}
        if self.journal:  # planner context 6 only (T2.31.d)
            out["journal"] = [item.as_state() for item in self.journal]
        if self.hypothesis:
            out["hypothesis"] = {"text": self.hypothesis, "confidence": self.hypothesis_confidence}
        return out

    def restore(self, saved: dict[str, Any]) -> None:
        """Continue from the state checkpointed when the run paused."""
        self.wave = max(0, int(saved.get("wave") or 0))  # 0 = enrichment not finished
        self.credits_used = int(saved.get("credits_used") or 0)
        used = saved.get("source_used")
        self.source_used = {
            str(k): max(0, int(v))
            for k, v in (used.items() if isinstance(used, dict) else ())
            if str(k) in LIMITED_SOURCES and isinstance(v, int)
        }
        for key in self.totals:
            self.totals[key] = int(saved.get(key) or 0)
        self.previous = str(saved.get("previous") or "")
        self.stop_reason = str(saved.get("stop_reason") or "")
        queried = saved.get("queried")
        self.queried = [
            k
            for k in (queried if isinstance(queried, list) else [])
            if isinstance(k, str) and _SHA256.fullmatch(k)
        ][-MAX_QUERIED:]
        enriched = saved.get("tier2_entities")
        self.tier2_entities = (
            min(TIER2_MAX_ENTITIES, max(0, enriched))
            if isinstance(enriched, int) and not isinstance(enriched, bool)
            else 0
        )
        guard = saved.get("stop_guard")
        guard = guard if isinstance(guard, dict) else {}
        self.guard_fired = guard.get("fired") is True
        declined = guard.get("declined")
        self.declined = {
            str(key)[:MAX_LEAD_KEY]: clean_reason(reason)
            for key, reason in list((declined if isinstance(declined, dict) else {}).items())[
                :MAX_DECLINED
            ]
            if isinstance(reason, str)
        }
        self.journal = restore_journal(saved.get("journal"))
        earlier = saved.get("hypothesis")
        earlier = earlier if isinstance(earlier, dict) else {}
        text, level = earlier.get("text"), earlier.get("confidence")
        self.hypothesis = clean_hypothesis(text) if isinstance(text, str) else ""
        self.hypothesis_confidence = level if level in CONFIDENCES else ""


def load_enrichment(path: Path, specs: dict[str, Any]) -> dict[str, list[str]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    playbook = raw.get("enrichment") if isinstance(raw, dict) else None
    if not isinstance(playbook, dict):
        raise ValueError(f"{path.name}: expected an `enrichment` mapping")
    out: dict[str, list[str]] = {}
    for etype, ids in playbook.items():
        for tid in ids or []:
            spec = specs.get(tid)
            if spec is None or spec.input.value != etype:
                raise ValueError(f"{path.name}: {tid!r} does not take {etype}")
            if spec.opsec == "active":
                raise ValueError(
                    f"{path.name}: {tid!r} is an active transform; enrichment is passive"
                )
            if spec.cost.api_credits or spec.cost.quota_requests:
                raise ValueError(
                    f"{path.name}: {tid!r} spends credits or quota; enrichment must be free"
                )
        out[str(etype)] = list(ids or [])
    return out


@dataclass(frozen=True)
class Tier2:
    """The second hop of the free enrichment (T2.31.a), as the playbook file sets it."""

    max_entities: int = 0
    # entity type -> its playbook transforms; the types in priority order
    transforms: dict[str, list[str]] = field(default_factory=dict)


def load_tier2(path: Path, playbook: dict[str, list[str]]) -> Tier2:
    """`tier2` of the enrichment playbook: a cap, the types in priority order and the playbook
    transforms to leave out. It only narrows the playbook `load_enrichment` validated (free and
    passive): it cannot name a transform the playbook does not hold. Absent: no second hop."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    section = raw.get("tier2") if isinstance(raw, dict) else None
    if section is None:
        return Tier2()
    if not isinstance(section, dict) or set(section) - {"max_entities", "types", "skip"}:
        raise ValueError(f"{path.name}: `tier2` takes max_entities, types and skip only")
    cap = section.get("max_entities", 0)
    if isinstance(cap, bool) or not isinstance(cap, int) or not 0 <= cap <= TIER2_MAX_ENTITIES:
        raise ValueError(
            f"{path.name}: tier2.max_entities is a number from 0 to {TIER2_MAX_ENTITIES}"
        )
    types = section.get("types", list(playbook))
    skip = section.get("skip") or []
    if not isinstance(types, list) or not isinstance(skip, list):
        raise ValueError(f"{path.name}: tier2.types and tier2.skip are lists")
    if len({str(etype) for etype in types}) != len(types):
        raise ValueError(f"{path.name}: tier2.types names a type twice")
    for etype in types:
        if etype not in playbook:
            raise ValueError(f"{path.name}: tier2 type {etype!r} is not in the playbook")
    known = {tid for ids in playbook.values() for tid in ids}
    for tid in skip:
        if tid not in known:
            raise ValueError(f"{path.name}: tier2.skip {tid!r} is not a playbook transform")
    return Tier2(
        max_entities=cap,
        transforms={
            str(etype): [tid for tid in playbook[etype] if tid not in skip] for etype in types
        },
    )


async def _done_pairs(deps: EngineDeps, case_id: uuid.UUID) -> set[tuple[str, str]]:
    """(transform_id, entity_id) already executed or skipped anywhere in this case."""
    async with deps.session_factory() as session:
        return await done_pairs(session, case_id)


async def _consult_skills(deps: EngineDeps, events: EventLog) -> tuple[str, str, bool]:
    """(packs text, syntax sheets text, methodology). Everything is served by the skill store's
    loaded snapshot, so a pack changed on disk mid-run cannot alter the prompt (T1.15).
    `methodology`: a consulted pack is the analyst's methodology or derived from it (code review
    F-010), so every planning call that carries the text declares `analyst_methodology`."""
    if deps.skills is None:
        return "(no expertise packs loaded)", "(no syntax sheets loaded)", False
    parts = []
    syntax_parts = []
    methodology = False
    for pack in PLANNER_SKILLS:
        try:
            text = await deps.skills.consult(pack)
        except SkillNotApprovedError as exc:  # F-022: unlocked or changed, said in the feed
            await events.emit(RunEventType.SKILL_CONSULTED, skill_refused(exc, None))
            continue
        except Exception:  # noqa: BLE001 - a missing pack must not stop the run
            continue
        methodology = methodology or deps.skills.is_methodology(pack)
        parts.append(f"## Pack {pack}\n{text}")
        await events.emit(
            RunEventType.SKILL_CONSULTED,
            {"pack": pack, "reference": None, "message": f"Consulted expertise pack {pack}"},
        )
    for pack, reference in PLANNER_SYNTAX_REFS:
        try:
            text = await deps.skills.consult(pack, reference)
        except SkillNotApprovedError as exc:
            await events.emit(RunEventType.SKILL_CONSULTED, skill_refused(exc, reference))
            continue
        except Exception:  # noqa: BLE001 - a missing sheet must not stop the run
            continue
        methodology = methodology or deps.skills.is_methodology(pack)
        syntax_parts.append(f"## Pack {pack}, reference {reference}\n{text}")
        await events.emit(
            RunEventType.SKILL_CONSULTED,
            {
                "pack": pack,
                "reference": reference,
                "message": f"Consulted syntax sheet {pack}/{reference}",
            },
        )
    return (
        "\n\n".join(parts) or "(no expertise packs loaded)",
        "\n\n".join(syntax_parts) or "(no syntax sheets loaded)",
        methodology,
    )


def _planner_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return f"unusable plan ({where}: {first['msg']})"[:200]
    return str(exc)[:200]


def _add(state: AgentState, result: StepResult) -> None:
    state.credits_used += result.credits
    state.totals["new_entities"] += result.summary.get("new_entities", 0)
    state.totals["new_relationships"] += result.summary.get("new_relationships", 0)


async def _budget_event(
    events: EventLog, budget: AgentBudget, state: AgentState, ledger: CostLedger
) -> None:
    data: dict[str, Any] = {
        "api_credits_used": state.credits_used,
        "api_credits_limit": budget.max_api_credits,
        "llm_cost_usd": round(ledger.spent_usd, 6),
        "llm_cost_limit_usd": budget.max_llm_cost_usd,
        "wave": state.wave,
        "message": (
            f"API credits {state.credits_used}/{budget.max_api_credits} · "
            f"LLM ${ledger.spent_usd:.4f}/${budget.max_llm_cost_usd:.2f}"
        ),
    }
    if budget.source_limits:  # T2.26: the analyst's per-run provider caps
        data["source_budgets"] = {
            src: {"used": state.source_used.get(src, 0), "limit": limit}
            for src, limit in sorted(budget.source_limits.items())
        }
        data["message"] += " · " + ", ".join(
            f"{src} {v['used']}/{v['limit']}" for src, v in data["source_budgets"].items()
        )
    await events.emit(RunEventType.BUDGET_UPDATE, data)


async def _public_query(
    query: CompositeQuery, resolved: list[tuple[str, Any, str]], session: AsyncSession
) -> str | None:
    """The query as the planner and the events may read it, when a clause resolved to text the
    planner may not see (ADR-0006: it can pivot on a withheld token by reference only). The
    source gets the real value; the echo of the query must not bring it back. None: nothing
    to hide. A ZoomEye query (T2.23.c) is echoed in ZoomEye syntax."""
    withheld = set()
    for index, clause in enumerate(query.clauses):
        entity = await session.get(Entity, clause.entity_id) if clause.entity_id else None
        if entity is not None and public_value(entity) == WITHHELD:
            withheld.add(index)
    if not withheld:
        return None
    parts = []
    if query.source == "zoomeye":
        from tia.gateway.sources.zoomeye.client import OPS, render_clause

        for index, (name, value, op) in enumerate(resolved):
            if index in withheld:
                parts.append(f"{name}{OPS.get(op, '=')}{WITHHELD}")
            else:
                parts.append(render_clause([name, value, op]))
        return " && ".join(parts)
    for index, (name, value, op) in enumerate(resolved):
        if index in withheld:
            parts.append(f"{'-' if op == 'neq' else ''}{name}:{WITHHELD}")
        else:
            parts.append(render_query([(name, value, op)]))
    return " ".join(parts)


def source_left(budget: AgentBudget, state: AgentState) -> dict[str, int]:
    """What each provider the analyst capped has left for this run (T2.26). Empty when none
    is capped, so the digest and the prompt stay as they were (eval replay)."""
    return {
        source: max(0, limit - state.source_used.get(source, 0))
        for source, limit in budget.source_limits.items()
    }


def _step_cost(source: str, spec_credits: int, quota: int) -> int:
    """A step's worst case in its provider's unit (credits for Censys, requests otherwise)."""
    return spec_credits if source in CREDIT_SOURCES else quota


def provider_guidance(budget: AgentBudget, state: AgentState) -> str:
    """The analyst's provider choices for this run, as trusted guidance lines built by code
    from typed fields only (T2.26). Empty when the analyst set none."""
    lines = []
    if budget.preferred_source:
        name = budget.preferred_source
        lines.append(
            f"- Search provider preference for this run: `{name}` (the analyst holds the most "
            f"quota there). When transforms of several providers answer the same question, "
            f"choose the `{name}` one; spend another provider's quota only where `{name}` has "
            "no equivalent. Free steps still come first."
        )
    left = source_left(budget, state)
    if left:
        units = ", ".join(
            f"{src} {n} {'credit(s)' if src in CREDIT_SOURCES else 'request(s)'}"
            for src, n in sorted(left.items())
        )
        lines.append(
            f"- Per-run provider budget left: {units}. A provider's transforms leave the "
            "options once its budget cannot pay for them."
        )
    return "\n".join(lines)


class _Stopped(Exception):  # noqa: N818 - control flow: the analyst pressed Stop
    pass


@dataclass(frozen=True)
class StepOutcome:
    """What one planned step did, as code words it: `what` ran (a transform id, or a query as
    `_public_query` echoes it; empty when the step never started) and its `outcome` (counts,
    or why it was skipped)."""

    outcome: str
    what: str = ""

    def line(self, step_id: str) -> str:
        """The outcome line the next planner call reads."""
        head = f"{step_id} {self.what}" if self.what else step_id
        return f"{head}: {self.outcome}"


@dataclass
class WaveView:
    """What one planning wave starts from."""

    steer: SteeringState
    digest: Digest
    credits_left: int
    # T2.31.b: the case's open leads when the wave started; empty unless the stop guard is on.
    leads: list[Lead] = field(default_factory=list)


class AgentSession:
    """One agentic run. The steps both engines share live here (T2.17.c), so the events, gates,
    budgets and steering are the same code whichever engine drives them.

    `live` (the engine's in-memory checkpoints) gets the latest state at every checkpoint, so an
    interrupted worker can still pause the run where it was."""

    def __init__(
        self,
        run_id: uuid.UUID,
        case_id: uuid.UUID,
        raw_budget: dict[str, Any],
        budget: AgentBudget,
        ledger: CostLedger,
        state: AgentState,
        deps: EngineDeps,
        events: EventLog,
        live: dict[str, Any],
    ) -> None:
        from tia.engine.runs import RunError

        if deps.router is None or deps.prompts is None:
            raise RunError("no LLM configured for the planner")
        if deps.planner_context not in PLANNER_CONTEXTS:
            raise RunError(f"unknown planner context {deps.planner_context!r}")
        self.run_id, self.case_id = run_id, case_id
        self.raw_budget, self.budget, self.ledger, self.state = raw_budget, budget, ledger, state
        self.deps, self.events, self.live = deps, events, live
        self.router, self.prompts = deps.router, deps.prompts
        self.specs = deps.specs()
        self.transforms = deps.transforms(case_id)
        self.available = {name: bool(client.enabled) for name, client in deps.sources.items()}
        # T2.25.f (hunt_agent@v3): the clauses of each signature Shodan counted on no host this
        # run. Code sends that signature, and any narrower one (a superset of its clauses), to
        # ZoomEye, the second scanner. In memory only: after a resume they go to Shodan once more,
        # which costs a free count.
        self.shodan_empty: list[ClauseKeys] = []
        self.classifier = (
            TokenClassifier(self.router, self.prompts.load("token_screen"))
            if deps.token_screening
            else None
        )
        self._lessons_announced: set[tuple[str, str]] = set()
        # What the last planning wave cost (screening, planner, tools): the next one's estimate.
        self._wave_spent_from = ledger.spent_usd
        self.last_wave_cost = 0.0

    async def lesson_references(self) -> str:
        """Lessons that apply to this case (T2.19.d): each `c2-families` reference whose
        `applies_when` names a value the case holds, as a pack section ("" when none). The
        match is exact on typed entity values, so a lesson never steers an unrelated case."""
        skills = self.deps.skills
        if skills is None:
            return ""
        types = skills.trigger_types(LESSON_PACKS)
        if not types:
            return ""
        present: dict[str, set[str]] = {}
        async with self.deps.session_factory() as session:
            rows = await session.execute(
                select(Entity.type, Entity.value).where(
                    Entity.case_id == self.case_id, Entity.type.in_(sorted(types))
                )
            )
            for etype, value in rows:
                present.setdefault(str(etype), set()).add(str(value).strip().casefold())
        parts = []
        for pack, reference in skills.triggered_references(LESSON_PACKS, present):
            try:
                text = await skills.consult(pack, reference)
            except Exception:  # noqa: BLE001 - a missing lesson must not stop the run
                continue
            parts.append(
                f"## Lesson {pack}/{reference} (applies: the case holds its fingerprint)\n{text}"
            )
            if (pack, reference) not in self._lessons_announced:
                self._lessons_announced.add((pack, reference))
                await self.events.emit(
                    RunEventType.SKILL_CONSULTED,
                    {
                        "pack": pack,
                        "reference": reference,
                        "message": f"The case matches a hunt lesson: {pack}/{reference}",
                    },
                )
        return "\n\n".join(parts)

    async def library_references(self) -> str:
        """The analyst's library entries that apply to this case (T1.35, ADR-0010): picked by
        code (exact trigger values, then the trait type an entry is about), never by the model.
        Analyst-written methodology, so the call that carries them is `analyst_methodology`
        (Mistral only). Off unless `EngineDeps.library` (off in tests and the eval)."""
        if not self.deps.library:
            return ""
        async with self.deps.session_factory() as session:
            matches = await library_for_case(session, self.case_id)
        for match in matches:
            if ("library", match.ref) in self._lessons_announced:
                continue
            self._lessons_announced.add(("library", match.ref))
            await self.events.emit(
                RunEventType.SKILL_CONSULTED,
                {
                    "pack": LIBRARY_PACK,
                    "reference": match.ref,
                    "message": f"Analyst library {match.kind} {match.ref} applies: {match.title}",
                },
            )
        return "\n\n".join(m.block() for m in matches)

    async def checkpoint(self) -> SteeringState:
        """Analyst controls, read before every wave and every step (T1.20)."""
        from tia.engine.runs import _stop_requested

        self.live[LIVE_STATE_KEY] = self.state.as_dict(self.ledger)
        steer = await load_steering(self.deps.session_factory, self.run_id)
        if steer.budget:
            self.budget = AgentBudget.model_validate({**self.raw_budget, **steer.budget})
            self.ledger.budget_usd = self.budget.max_llm_cost_usd
        if await _stop_requested(self.deps.session_factory, self.run_id):
            raise _Stopped
        if steer.pause_requested:
            raise RunPaused("paused by the analyst", self.state.as_dict(self.ledger))
        return steer

    def veto_window(
        self, step_id: str, cost: int, always_approve: bool = False
    ) -> tuple[dict[str, Any], Gate | None]:
        """Countdown (or required approval above N credits) before a planned pivot runs.
        `always_approve`: the transform's catalog policy is `approval` (none in the catalog
        since 2026-11-21; urlscan was, Censys lookups were until 2026-11-15)."""
        from tia.engine.runs import _stop_requested

        budget, factory, run_id = self.budget, self.deps.session_factory, self.run_id
        needs_approval = always_approve or (
            budget.approval_above_credits is not None and cost > budget.approval_above_credits
        )
        window = APPROVAL_TIMEOUT_S if needs_approval else budget.veto_countdown_s
        if window <= 0:
            return {}, None

        async def gate() -> tuple[str, bool] | None:
            deadline = time.monotonic() + window
            while True:
                steer = await load_steering(factory, run_id)
                if step_id in steer.vetoed:
                    return "vetoed by the analyst", False
                if step_id in steer.approved:
                    return None
                if steer.pause_requested or await _stop_requested(factory, run_id):
                    return "held by the analyst (pause or stop) before the query was sent", True
                if time.monotonic() >= deadline:
                    return ("not approved in time", True) if needs_approval else None
                await asyncio.sleep(GATE_POLL_SECONDS)

        return {"veto_window_s": window, "needs_approval": needs_approval}, gate

    async def entity_dict(self, entity_id: uuid.UUID) -> dict[str, Any] | None:
        async with self.deps.session_factory() as session:
            row = await session.get(Entity, entity_id)
            if row is None or row.case_id != self.case_id:
                return None
            return {"type": row.type, "value": row.value, "attributes": dict(row.attributes or {})}

    async def seeds(self) -> list[tuple[uuid.UUID, str]]:
        from tia.engine.runs import RunError

        async with self.deps.session_factory() as session:
            seeds = [
                (row.id, row.type)
                for row in await session.scalars(
                    select(Entity).where(Entity.case_id == self.case_id)
                )
                if (row.attributes or {}).get("seed") is True
            ]
        if not seeds:
            raise RunError("the case has no seed indicator to start from")
        return seeds

    async def enrich(self, seeds: list[tuple[uuid.UUID, str]]) -> None:
        """Wave 0: deterministic enrichment of the seeds (free)."""
        deps, state = self.deps, self.state
        path = deps.catalog_dir.parent / "playbooks" / "enrichment.yaml"
        playbook = load_enrichment(path, self.specs)
        await self.events.emit(
            RunEventType.WAVE_STARTED,
            {"wave": 0, "mode": "agentic", "message": "Enrichment of the seeds (free transforms)"},
        )
        done = await _done_pairs(deps, self.case_id)
        for seed_id, seed_type in seeds:
            for tid in playbook.get(seed_type, []):
                transform = self.transforms.get(tid)
                if transform is None or not transform.available or (tid, str(seed_id)) in done:
                    continue
                steer = await self.checkpoint()
                entity = await self.entity_dict(seed_id)
                if entity is None or steer.is_excluded(str(seed_id), entity["value"]):
                    continue
                result = await transform_step(
                    run_id=self.run_id,
                    case_id=self.case_id,
                    transform=transform,
                    entity=entity,
                    entity_id=str(seed_id),
                    deps=deps,
                    events=self.events,
                    wave=0,
                    rationale="Enrichment playbook (free)",
                    tolerate_errors=True,
                )
                _add(state, result)
        if deps.tier2_enrichment:
            await self._enrich_discovered(seeds, playbook, load_tier2(path, playbook))
        await self._note_enrichment()
        await _budget_event(self.events, self.budget, state, self.ledger)

    async def _note_enrichment(self) -> None:
        """One journal line for wave 0 (planner context 6): how many free lookups ran and what
        they added, counted from the run's own events so a resumed enrichment counts once."""
        if not self.remembers:
            return
        async with self.deps.session_factory() as session:
            payloads = await session.scalars(
                select(RunEvent.payload).where(
                    RunEvent.run_id == self.run_id,
                    RunEvent.event_type == RunEventType.PIVOT_RESULT.value,
                )
            )
            wave0 = [p for p in payloads if p.get("wave") == 0]
        added = sum(int(p.get("new_entities") or 0) for p in wave0)
        journal = self.state.journal
        journal[:] = [item for item in journal if item.step != "W0"]
        journal.insert(
            0,
            journal_entry(
                0, "W0", f"{len(wave0)} free lookup(s) run, {added} new entities", "enrichment"
            ),
        )

    async def _tier2_plan(
        self, seeds: list[tuple[uuid.UUID, str]], playbook: dict[str, list[str]], tier2: Tier2
    ) -> tuple[list[tuple[uuid.UUID, list[str]]], dict[str, int]]:
        """Which discovered entities get the second hop, and with which transforms (T2.31.a).

        A candidate is an entity that a playbook transform run on a seed created, read from the
        case's `pivot_result` events (ids only). The list is therefore the same after a resume,
        and it never holds what the second hop itself found: there is no third hop. Seeds,
        analyst exclusions, internal values, hidden noise and fan-out aggregates are left out.
        A transform already run, noise-blocked or pointless is dropped, and an entity with
        none left takes no slot under the cap."""
        deps = self.deps
        seed_types = {str(seed_id): seed_type for seed_id, seed_type in seeds}
        steer = await self.checkpoint()
        async with deps.session_factory() as session:
            rows = await session.execute(
                select(RunEvent.payload)
                .join(Run, Run.id == RunEvent.run_id)
                .where(
                    Run.case_id == self.case_id,
                    RunEvent.event_type == RunEventType.PIVOT_RESULT.value,
                )
            )
            produced: set[str] = set()
            for (payload,) in rows:
                seed_type = seed_types.get(str(payload.get("entity_id")))
                if seed_type and payload.get("transform_id") in playbook.get(seed_type, []):
                    produced.update(str(i) for i in payload.get("new_entity_ids") or [])
            entities = [
                e
                for e in await session.scalars(select(Entity).where(Entity.case_id == self.case_id))
                if str(e.id) in produced and e.type in tier2.transforms
            ]
            done = await done_pairs(session, self.case_id)
        rank = {etype: index for index, etype in enumerate(tier2.transforms)}
        # Entities merged in one step share a timestamp: the typed value breaks the tie, so
        # the order is the same from one run to the next.
        entities.sort(key=lambda e: (rank[e.type], e.created_at.timestamp(), e.value))
        left = max(0, tier2.max_entities - self.state.tier2_entities)
        plan: list[tuple[uuid.UUID, list[str]]] = []
        counts = {"noise": 0, "over_cap": 0}
        for entity in entities:
            attrs = entity.attributes or {}
            as_dict = {"type": entity.type, "value": entity.value, "attributes": attrs}
            if attrs.get("seed") is True or steer.is_excluded(str(entity.id), entity.value):
                continue
            if internal_reason(entity.type, entity.value) is not None:
                continue
            if deps.noise.hidden(as_dict):
                counts["noise"] += 1
                continue
            open_ids: list[str] = []
            blocked = False
            for tid in tier2.transforms[entity.type]:
                transform = self.transforms.get(tid)
                if transform is None or not transform.available:
                    continue
                if (tid, str(entity.id)) in done or pointless_pivot(tid, attrs, deps.noise):
                    continue
                if deps.noise.blocked(tid, as_dict):
                    blocked = True
                    continue
                open_ids.append(tid)
            if not open_ids:
                counts["noise"] += int(blocked)
            elif len(plan) >= left:
                counts["over_cap"] += 1
            else:
                plan.append((entity.id, open_ids))
        return plan, counts

    async def _enrich_discovered(
        self, seeds: list[tuple[uuid.UUID, str]], playbook: dict[str, list[str]], tier2: Tier2
    ) -> None:
        """Wave 0, second hop (T2.31.a): the free playbook once more, on what the seeds'
        lookups produced, so a free lookup does not cost the planner a step. Same code path as
        the first hop (`transform_step`: noise block, quota, provenance, audit), with a
        checkpoint and the node budget before every step, and the playbook's cap on entities."""
        if tier2.max_entities <= 0 or not tier2.transforms:
            return
        plan, counts = await self._tier2_plan(seeds, playbook, tier2)
        if not plan and not any(counts.values()):
            return
        steps = sum(len(tids) for _, tids in plan)
        message = (
            f"Enrichment, second hop: {steps} free lookup(s) on {len(plan)} discovered "
            f"entit{'y' if len(plan) == 1 else 'ies'}"
        )
        if counts["noise"]:
            message += f"; {counts['noise']} left out as noise"
        if counts["over_cap"]:
            message += f"; {counts['over_cap']} over the cap of {tier2.max_entities}"
        await self.events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": 0,
                "mode": "agentic",
                "tier": 2,
                "entities": len(plan),
                "steps": steps,
                "skipped_noise": counts["noise"],
                "over_cap": counts["over_cap"],
                "cap": tier2.max_entities,
                "message": message,
            },
        )
        for entity_id, tids in plan:
            for tid in tids:
                steer = await self.checkpoint()
                if (full := await self._node_budget_reached()) is not None:
                    # The next `begin_wave` pauses the run on the node budget, as it always did.
                    await self.events.emit(
                        RunEventType.PIVOT_SKIPPED,
                        {
                            "wave": 0,
                            "step": None,
                            "transform_id": tid,
                            "entity_id": str(entity_id),
                            "reason": "node budget",
                            "retryable": True,
                            "message": f"Second hop stopped: node budget reached ({full})",
                        },
                    )
                    return
                entity = await self.entity_dict(entity_id)
                if entity is None or steer.is_excluded(str(entity_id), entity["value"]):
                    continue
                result = await transform_step(
                    run_id=self.run_id,
                    case_id=self.case_id,
                    transform=self.transforms[tid],
                    entity=entity,
                    entity_id=str(entity_id),
                    deps=self.deps,
                    events=self.events,
                    wave=0,
                    rationale=TIER2_RATIONALE,
                    tolerate_errors=True,
                    planned_extra={"tier": 2},
                )
                _add(self.state, result)
            self.state.tier2_entities += 1

    async def consulted(self, pack: str, reference: str | None) -> None:
        label = f"reference {pack}/{reference}" if reference else f"expertise pack {pack}"
        await self.events.emit(
            RunEventType.SKILL_CONSULTED,
            {"pack": pack, "reference": reference, "message": f"Consulted {label}"},
        )

    async def announce_resume(self) -> None:
        await self.events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": self.state.wave,
                "mode": "agentic",
                "resumed": True,
                "message": f"Resumed by the analyst at wave {self.state.wave}",
            },
        )

    async def begin_wave(self, wave: int, *, hunting: bool = False, note: str = "") -> WaveView:
        """Checkpoint, node and LLM budgets, token screening, digest, then `wave_started`.
        `note`: why the router chose this step, when it is not the obvious one (T2.17.e)."""
        deps, state, ledger = self.deps, self.state, self.ledger
        state.wave = wave
        steer = await self.checkpoint()
        budget = self.budget  # after the checkpoint: it folds the analyst's budget changes
        async with deps.session_factory() as session:
            entities = list(
                await session.scalars(select(Entity).where(Entity.case_id == self.case_id))
            )
            node_count = await session.scalar(
                select(func.count()).select_from(Entity).where(Entity.case_id == self.case_id)
            )
            roles = await token_roles(session, self.case_id)
            host_counts = await case_host_counts(session, self.case_id)
            corrections = await load_corrections(session, self.case_id)
        if int(node_count or 0) >= budget.max_nodes:
            raise RunPaused(
                f"node budget reached ({node_count}/{budget.max_nodes})", state.as_dict(ledger)
            )
        if ledger.remaining_usd <= 0:
            raise RunPaused("LLM budget spent", state.as_dict(ledger))
        self._wave_spent_from = ledger.spent_usd

        screened: dict[str, int] = {}
        if self.classifier is not None:
            shown = [  # hidden noise (public-CA names) never reaches the planner: skip it
                e
                for e in entities
                if not deps.noise.hidden(
                    {"type": e.type, "value": e.value, "attributes": e.attributes or {}}
                )
            ]
            screened = await screen_pending_tokens(
                deps.session_factory, shown, self.classifier, ledger=ledger, events=self.events
            )

        census = await run_census(
            deps.session_factory,
            entities,
            self.specs,
            deps.noise,
            roles,
            deps.sources.get("shodan"),
            deps.agent_census,
        )
        credits_left = budget.max_api_credits - state.credits_used
        done = await _done_pairs(deps, self.case_id)
        leads = (
            open_leads(
                entities,
                self.specs,
                self.available,
                done,
                deps.noise,
                roles=roles,
                host_counts=host_counts,
                steering=steer,
                corrections=corrections,
                allow_active=deps.allow_active,
            )
            if deps.stop_guard
            else []
        )
        digest = build_digest(
            entities,
            self.specs,
            self.available,
            done,
            deps.noise,
            budget_credits=credits_left,
            steering=steer,
            token_roles=roles,
            host_counts=host_counts,
            corrections=corrections,
            source_left=source_left(budget, state),
            prefer=budget.preferred_source,
            **await self._graph_shape(),
        )
        started: dict[str, Any] = {
            "wave": wave,
            "mode": "agentic",
            "message": f"Wave {wave}: {'hunting' if hunting else 'planning'}",
        }
        if hunting:
            started["phase"] = "hunt"
        if note:
            started["route"] = note
            started["message"] += f" ({note})"
        if steer.count:
            started["steering"] = steer.summary()
        if screened.get("checked") or screened.get("unavailable"):
            started["token_screening"] = screened
            started["message"] += (
                f" (tokens: {screened['clean']} cleared, {screened['suspect']} suspect, "
                f"{screened['unavailable']} withheld)"
            )
        if census:
            started["census"] = census
            started["message"] += (
                f" ({sum(census.values())} shared trait(s) counted on Shodan, free)"
            )
        await self.events.emit(RunEventType.WAVE_STARTED, started)
        return WaveView(steer, digest, credits_left, leads)

    async def _graph_shape(self) -> dict[str, Any]:
        """`links` and `clusters` for `build_digest` at planner context 6 (ADR-0018 decision 2):
        the case's relationships, and which entities the scoring rules group (cluster id and
        size, never a confidence level). Nothing at context 5: the digest stays as it was."""
        if not self.remembers:
            return {}
        # Imported here: tia.assessment.service imports the engine.
        from tia.assessment.service import load_scored

        _, relationships, scored = await load_scored(self.deps, self.case_id)
        shape: dict[str, Any] = {
            "links": [(r.src_entity_id, r.dst_entity_id, r.type) for r in relationships]
        }
        if self.deps.digest_clusters:
            shape["clusters"] = {
                uuid.UUID(member): (cluster.id, len(cluster.members))
                for cluster in scored.clusters
                for member in cluster.members
            }
        return shape

    @contextmanager
    def planner_errors(self) -> Iterator[None]:
        """Every planner provider failed or returned an unusable plan: the work done so far
        stays in the graph and the run pauses, so the analyst can resume or steer it."""
        try:
            yield
        except LLMBudgetError as exc:
            raise RunPaused(f"LLM budget: {exc}", self.state.as_dict(self.ledger)) from None
        except (LLMError, ValidationError, ValueError) as exc:
            raise RunPaused(
                f"planner: {_planner_error(exc)}", self.state.as_dict(self.ledger)
            ) from None

    async def emit_rejected(self, rejected: list[tuple[str, str]], wave: int) -> None:
        for step_id, reason in rejected:
            await self.events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": wave,
                    "step": step_id,
                    "transform_id": None,
                    "entity_id": None,
                    "reason": f"plan rejected: {reason}",
                    "message": f"Planner step {step_id} rejected: {reason}",
                },
            )

    async def publish_plan(
        self, plan: Plan, served_by: str, rejected: list[tuple[str, str]], wave: int
    ) -> None:
        await self.events.emit(
            RunEventType.HYPOTHESIS_UPDATED,
            {
                "wave": wave,
                "hypothesis": plan.hypothesis,
                "confidence": plan.confidence,
                "evaluation": [e.model_dump() for e in plan.evaluation],
                "served_by": served_by,
                "stop": plan.stop,
                "stop_reason": plan.stop_reason,
                "message": f"Hypothesis ({plan.confidence}): {plan.hypothesis}",
            },
        )
        await _budget_event(self.events, self.budget, self.state, self.ledger)
        await self.emit_rejected(rejected, wave)
        if self.remembers:
            # ADR-0018: only the verdict enum of each evaluated step joins the journal, never
            # its note; the hypothesis is kept as one screened line, replacing the last one.
            judge(self.state.journal, {e.step: e.verdict for e in plan.evaluation}, wave)
            self.state.hypothesis = clean_hypothesis(plan.hypothesis)
            self.state.hypothesis_confidence = plan.confidence

    async def stop_guard(self, view: WaveView, wave: int) -> list[tuple[str, Lead]]:
        """T2.31.b: the planner stopped. The open leads it may still plan, as (digest ref, lead),
        when the run can afford to ask it once more; empty when the stop stands.

        At most once per run, inside the wave being planned (no extra wave), and never past the
        LLM budget: one more call like the one just paid must fit, and leave the assessment
        reserve when the run ends with an assessment. Off unless `EngineDeps.stop_guard` (off in
        the tests and the eval replay, whose recordings hold no such call)."""
        deps, state, ledger = self.deps, self.state, self.ledger
        if not deps.stop_guard or state.guard_fired:
            return []
        offered = plannable(view.leads, view.digest)
        if not offered:
            return []
        call_cost = max(0.0, ledger.spent_usd - self._wave_spent_from)
        assessing = deps.agent_assess or deps.agent_engine == "langgraph"
        reserve = (
            min(deps.assess_reserve_usd, self.budget.max_llm_cost_usd / 2)
            if assessing and deps.assess_reserve_usd > 0
            else 0.0
        )
        if ledger.remaining_usd - call_cost < reserve or ledger.remaining_usd <= call_cost:
            return []
        state.guard_fired = True  # before the call: a replayed node must not pay for it twice
        await self.events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": wave,
                "mode": "agentic",
                "phase": "stop_guard",
                "leads": len(offered),
                "message": f"The planner stopped with {len(offered)} open lead(s): asked once "
                "to plan them or to say why not",
            },
        )
        return offered

    async def guard_unanswered(self, wave: int, exc: Exception | None) -> None:
        """The stop guard's call gave no usable plan: the planner's stop stands, the run goes on."""
        why = type(exc).__name__ if exc is not None else "no plan"
        await self.events.emit(
            RunEventType.PIVOT_SKIPPED,
            {
                "wave": wave,
                "reason": "stop guard not answered",
                "retryable": True,
                "message": f"The planner did not answer about the open leads ({why}): "
                "its stop stands",
            },
        )

    def guard_outcome(
        self, offered: list[tuple[str, Lead]], plan: Plan, steps: list[ValidStep]
    ) -> int:
        """Keep why the planner declined each offered lead it did not plan; how many it declined.

        The reason is the note of the `evaluation` entry it filed under the lead's id (`L1`…),
        else its stop reason. It is the planner's own text: clipped, screened for injection,
        shown to the analyst as plain text, and never put back into a prompt."""
        planned = {(s.transform_id, s.entity_id) for s in steps if s.kind == "transform"}
        notes = {e.step.strip().upper(): e.note for e in plan.evaluation}
        declined = 0
        for index, (_, lead) in enumerate(offered, start=1):
            if (lead.transform_id, lead.entity_id) in planned:
                continue
            declined += 1
            reason = clean_reason(notes.get(f"L{index}") or (plan.stop_reason if plan.stop else ""))
            if reason and len(self.state.declined) < MAX_DECLINED:
                self.state.declined[lead.key] = reason
        return declined

    async def record_open_leads(self) -> None:
        """T2.31.b: what the run leaves untried, in the run summary (`open_leads`) and as one
        event. Counted by code from the graph as it is when the run ends; a failure here only
        leaves the summary without it, the run still completes."""
        deps = self.deps
        if not deps.open_leads:
            return
        try:
            steer = await load_steering(deps.session_factory, self.run_id)
            async with deps.session_factory() as session:
                entities = list(
                    await session.scalars(select(Entity).where(Entity.case_id == self.case_id))
                )
                leads = await load_open_leads(
                    session,
                    self.case_id,
                    entities,
                    self.specs,
                    self.available,
                    deps.noise,
                    steering=steer,
                    allow_active=deps.allow_active,
                )
            summary = public_summary(leads, entities, self.state.declined)
        except Exception as exc:  # noqa: BLE001 - an inventory must never fail a finished run
            log.warning("agent.open_leads_failed", error=type(exc).__name__)
            return
        self.state.open_leads = summary
        await self.events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": self.state.wave,
                "mode": "agentic",
                "phase": "open_leads",
                "total": summary["total"],
                "by_class": summary["by_class"],
                "message": leads_message(summary),
            },
        )

    async def run_step(self, step: ValidStep, wave: int) -> str | None:
        """Execute one validated step; the outcome line for the next wave, if any. At planner
        context 6 the same facts go into the run journal (ADR-0018)."""
        done = await self._step_outcome(step, wave)
        if done is None:
            return None
        if self.remembers:
            record(
                self.state.journal,
                journal_entry(
                    wave,
                    step.step_id,
                    done.outcome,
                    done.what,
                    step.entity_id if step.kind == "transform" else None,
                ),
            )
        return done.line(step.step_id)

    async def _step_outcome(self, step: ValidStep, wave: int) -> StepOutcome | None:
        deps, events, state = self.deps, self.events, self.state
        steer = await self.checkpoint()
        credits_left = self.budget.max_api_credits - state.credits_used
        if (full := await self._node_budget_reached()) is not None:
            # Checked before every step, not only per wave (code review 2026-11-30): a wave of
            # searches could otherwise add hundreds of hosts past the cap. The rest of the wave
            # is skipped (retryable); the next `begin_wave` pauses the run as before.
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": wave,
                    "step": step.step_id,
                    "transform_id": step.transform_id
                    or QUERY_TRANSFORM_IDS[step.query.source if step.query else "shodan"],
                    "entity_id": str(step.entity_id) if step.entity_id else None,
                    "reason": "node budget",
                    "retryable": True,
                    "message": f"Skipped {step.step_id}: node budget reached ({full})",
                },
            )
            return StepOutcome("skipped (node budget)")
        if step.kind == "transform":
            spec = self.specs[step.transform_id]
            if spec.cost.api_credits > credits_left:
                await events.emit(
                    RunEventType.PIVOT_SKIPPED,
                    {
                        "wave": wave,
                        "step": step.step_id,
                        "transform_id": spec.id,
                        "entity_id": str(step.entity_id),
                        "reason": "API credit budget",
                        "retryable": True,
                        "message": f"Skipped {spec.id}: API credit budget",
                    },
                )
                return StepOutcome("skipped (credit budget)")
            cost = _step_cost(spec.source, spec.cost.api_credits, spec.cost.quota_requests)
            if await self._over_source_budget(spec.source, cost, wave, step.step_id, spec.id):
                return StepOutcome(f"skipped ({spec.source} budget for this run)")
            entity = await self.entity_dict(step.entity_id) if step.entity_id else None
            if entity is None:
                return None
            if steer.is_excluded(str(step.entity_id), entity["value"]):
                return StepOutcome("skipped (excluded by the analyst)")
            extra, gate = self.veto_window(
                step.step_id,
                spec.cost.api_credits,
                always_approve=spec.planner_policy == "approval",
            )
            with track_requests() as spent:
                result = await transform_step(
                    run_id=self.run_id,
                    case_id=self.case_id,
                    transform=self.transforms[spec.id],
                    entity=entity,
                    entity_id=str(step.entity_id),
                    deps=deps,
                    events=events,
                    wave=wave,
                    rationale=step.rationale,
                    step_id=step.step_id,
                    expected_value=step.expected_value,
                    tolerate_errors=True,
                    planned_extra=extra,
                    gate=gate,
                )
            self._charge(spec.source, spent, result)
            what = spec.id
        else:
            # T2.23.c: a hunt signature may be ZoomEye's, which spends points under its own
            # daily cap, never a Shodan credit.
            source = step.query.source if step.query is not None else "shodan"
            paid = source == "shodan"
            # A hunt without a credit left can still count, which is free.
            count_only = step.hunt_mode == "count" or (
                paid and step.hunt_mode == "search" and credits_left < 1
            )
            if paid and credits_left < 1 and not count_only:
                await events.emit(
                    RunEventType.PIVOT_SKIPPED,
                    {
                        "wave": wave,
                        "step": step.step_id,
                        "transform_id": QUERY_TRANSFORM_ID,
                        "entity_id": None,
                        "reason": "API credit budget",
                        "message": "Skipped Shodan query: API credit budget",
                    },
                )
                return StepOutcome("skipped (credit budget)")
            if step.query is None:  # validate_plan always sets it for query steps
                return None
            cost = _step_cost(
                source,
                PROBE_CREDITS.get(source, 0),
                1 if count_only else PROBE_REQUESTS.get(source, 1),
            )
            if await self._over_source_budget(
                source, cost, wave, step.step_id, QUERY_TRANSFORM_IDS[source]
            ):
                return StepOutcome(f"skipped ({source} budget for this run)")
            if any(
                c.entity_id is not None and str(c.entity_id) in steer.excluded_ids
                for c in step.query.clauses
            ):
                return StepOutcome("skipped (excluded by the analyst)")
            try:
                async with deps.session_factory() as session:
                    resolved = await resolve_query(step.query, session, self.case_id)
                    rendered = render_query(resolved, source)
                    public = await _public_query(step.query, resolved, session)
            except QueryError as exc:
                await events.emit(
                    RunEventType.PIVOT_SKIPPED,
                    {
                        "wave": wave,
                        "step": step.step_id,
                        "transform_id": QUERY_TRANSFORM_IDS[source],
                        "entity_id": None,
                        "reason": f"invalid query: {exc}",
                        "message": f"Planner query rejected: {exc}",
                    },
                )
                return StepOutcome(f"rejected ({exc})")
            extra, gate = self.veto_window(step.step_id, 0 if count_only or not paid else 1)
            with track_requests() as spent:
                result = await query_step(
                    run_id=self.run_id,
                    case_id=self.case_id,
                    resolved=[list(r) for r in resolved],
                    rendered=rendered,
                    facets=step.query.facets,
                    anchor_id=str(step.entity_id) if step.entity_id else None,
                    deps=deps,
                    events=events,
                    wave=wave,
                    rationale=step.rationale,
                    step_id=step.step_id,
                    expected_value=step.expected_value,
                    search_limit=AGENT_QUERY_LIMIT,
                    tolerate_errors=True,
                    planned_extra=extra,
                    gate=gate,
                    origins=step.origins or None,
                    count_only=count_only,
                    display=public,
                    source=source,
                )
            self._charge(source, spent, result)
            if not step.hunt_mode and result.skipped_reason is None:
                state.queried.append(run_query_key(step.query))
            what = f"{'' if paid else 'zoomeye '}query {public or rendered}"
        _add(state, result)
        if step.hunt_mode and step.query is not None and source == "shodan" and result.total == 0:
            self.shodan_empty.append(clause_keys(step.query))
        outcome = result.outcome()
        facets = typed_facets(result.facets) if step.hunt_mode else ""
        return StepOutcome(f"{outcome}; facets: {facets}" if facets else outcome, what)

    def note_repeats(self, rejected: list[tuple[str, str]], wave: int) -> None:
        """A query refused as a repeat goes into the journal too (planner context 6): its first
        result is a few lines above, so the planner sees both."""
        if not self.remembers:
            return
        for step_id, reason in rejected:
            if reason == REPEATED_QUERY:
                record(self.state.journal, journal_entry(wave, step_id, f"rejected ({reason})"))

    @property
    def remembers(self) -> bool:
        """Planner context 6 (ADR-0018): the run journal and the previous hypothesis are kept."""
        return self.deps.planner_context >= 6

    def planner_prompt(self, task: str) -> Prompt:
        """The planner prompt of this run's context: the version is pinned, never "the latest"."""
        return self.prompts.load(task, self.deps.planner_context)

    def planner_data(self, view: WaveView) -> str:
        """The spotlighted DATA block of a planning prompt. Context 5: the digest. Context 6:
        the run journal, the previous hypothesis, then the digest, in one block (ADR-0018)."""
        limit = DATA_BLOCK_CHARS[self.deps.planner_context]
        if not self.remembers:
            return spotlight_untrusted(view.digest.text, max_len=limit, label="DATA")
        state, budget = self.state, self.budget
        spent = state.credits_used >= budget.max_api_credits and budget.max_api_credits > 0
        text = memory_block(
            state.journal,
            {str(entity_id): ref for ref, entity_id in view.digest.refs.items()},
            state.hypothesis,
            state.hypothesis_confidence,
            view.digest.text,
            note="(no Shodan credit left for this run)" if spent else "",
        )
        return spotlight_untrusted(text, max_len=limit, label="DATA")

    @staticmethod
    def repeat_lines(rejected: list[tuple[str, str]]) -> list[str]:
        """Outcome lines for the steps refused as a query this run already sent: the planner
        only sees the last wave, so it learns here why its step did not run. Nothing when no
        step repeats (the prompt stays as it was)."""
        return [
            f"{sid}: rejected ({reason})" for sid, reason in rejected if reason == REPEATED_QUERY
        ]

    async def _node_budget_reached(self) -> str | None:
        """`count/max` when the case already holds `max_nodes` entities, else None."""
        async with self.deps.session_factory() as session:
            count = int(
                await session.scalar(
                    select(func.count()).select_from(Entity).where(Entity.case_id == self.case_id)
                )
                or 0
            )
        limit = self.budget.max_nodes
        return f"{count}/{limit}" if count >= limit else None

    async def report_budget(self) -> None:
        await _budget_event(self.events, self.budget, self.state, self.ledger)

    async def _over_source_budget(
        self, source: str, cost: int, wave: int, step_id: str, transform_id: str
    ) -> bool:
        """True (and a `pivot_skipped`) when the analyst's per-run cap on `source` cannot pay
        for this step's worst case (T2.26). An uncapped provider keeps only its daily cap."""
        limit = self.budget.source_limits.get(source)  # type: ignore[call-overload]
        if limit is None or cost <= 0:
            return False
        if self.state.source_used.get(source, 0) + cost <= limit:
            return False
        await self.events.emit(
            RunEventType.PIVOT_SKIPPED,
            {
                "wave": wave,
                "step": step_id,
                "transform_id": transform_id,
                "entity_id": None,
                "source": source,
                "reason": f"{source} budget for this run",
                "retryable": True,
                "message": f"Skipped {transform_id}: {source} budget for this run",
            },
        )
        return True

    def _charge(self, source: str, spent: dict[str, int], result: StepResult) -> None:
        """Add what the step really spent to the per-provider counters (T2.26): the requests
        the provider counted (cached answers give theirs back), Censys's credits."""
        used = self.state.source_used
        for name, n in spent.items():
            if name in LIMITED_SOURCES and name not in CREDIT_SOURCES and n:
                used[name] = used.get(name, 0) + n
        if source in CREDIT_SOURCES and result.credits:
            used[source] = used.get(source, 0) + result.credits

    def analyst_notes(self, steer: SteeringState) -> str:
        """The planner's "Analyst guidance": the analyst's hints, then their provider choices
        for this run (T2.26). Both engines read it here; unchanged when no choice is set."""
        guidance = provider_guidance(self.budget, self.state)
        hints = hints_block(steer)
        if not guidance:
            return hints
        if not steer.recent_hints():
            return guidance
        return f"{hints}\n{guidance}"

    def assessment_reserve_reached(self, *, assessing: bool) -> str | None:
        """Stop planning while the budget still pays for the closing assessment (real case
        2026-11-13: the waves left $0.03 and the second cluster was never assessed). The next
        wave is estimated at the cost of the last one. The reserve is
        `TIA_AGENT_ASSESS_RESERVE_USD`, at most half the run's LLM budget, and only applies when
        the run ends with an assessment. Returns the stop reason, or None to go on."""
        if not assessing or self.deps.assess_reserve_usd <= 0:
            return None
        reserve = min(self.deps.assess_reserve_usd, self.budget.max_llm_cost_usd / 2)
        if self.ledger.remaining_usd - self.last_wave_cost >= reserve:
            return None
        return (
            f"kept ${self.ledger.remaining_usd:.2f} of the LLM budget for the assessment "
            f"(reserve ${reserve:.2f})"
        )

    async def end_wave(self, lines: list[str]) -> None:
        state, budget = self.state, self.budget
        self.last_wave_cost = max(0.0, self.ledger.spent_usd - self._wave_spent_from)
        await _budget_event(self.events, budget, state, self.ledger)
        state.previous = "\n".join(lines)
        if state.credits_used >= budget.max_api_credits and budget.max_api_credits > 0:
            # Free pivots could continue, but the planner should know: say it next wave.
            state.previous += "\n(no Shodan credit left for this run)"

    async def decisive_first(
        self, steps: list[ValidStep], digest: Digest, wave: int, max_steps: int
    ) -> tuple[list[ValidStep], int]:
        """(ANALYST TUNING) Rule-chosen decisive pivots go first, whatever the planner wrote.

        Today one rule: the issuer CN of a private CA (role `issuer` only, cleared token, no
        noise: public CAs are noise) names the machine that issued the certificate, so its
        Shodan pivot is the strongest open lead. HR-17 feedback (TraderTraitor real case,
        2026-11-11): the planner spent the run's only credit on a unique certificate instead.
        The pivot keeps its free count first (`free_probe: count`), so a CA name shared widely
        costs nothing. Returns the steps and how many the rule added or moved to the front.

        ADR-0007 (analyst 2026-11-12): the planner judges; the digest *recommends* this pivot and
        the planner may decline it with a reason. The forced rule only runs when
        `EngineDeps.decisive_rule` is on (`TIA_DECISIVE_RULE`, off by default)."""
        if not self.deps.decisive_rule:
            return steps, 0
        decisive: list[ValidStep] = []
        cost = (
            self.specs[DECISIVE_ISSUER_CN].cost.api_credits
            if DECISIVE_ISSUER_CN in self.specs
            else 1
        )
        if self.budget.max_api_credits - self.state.credits_used < cost:
            return steps, 0  # the step would only be skipped for its credit
        for ref, options in digest.options.items():
            if DECISIVE_ISSUER_CN not in options or digest.types.get(ref) != "cert_cn":
                continue
            if digest.roles.get(ref) != frozenset({"issuer"}) or ref in digest.excluded:
                continue
            entity_id = digest.refs[ref]
            entity = await self.entity_dict(entity_id)
            attrs = (entity or {}).get("attributes") or {}
            if entity is None or attrs.get("noise") or not token_cleared(attrs):
                continue
            planned = next(
                (
                    s
                    for s in steps
                    if s.transform_id == DECISIVE_ISSUER_CN and s.entity_id == entity_id
                ),
                None,
            )
            decisive.append(
                planned
                or ValidStep(
                    step_id=f"W{wave}R{len(decisive) + 1}",
                    kind="transform",
                    rationale="Decisive pivot (rule): the issuer CN of a private CA names the "
                    "machine that issued the certificate; free count first",
                    expected_value="hosts presenting certificates from the same private CA",
                    transform_id=DECISIVE_ISSUER_CN,
                    entity_id=entity_id,
                )
            )
        if not decisive:
            return steps, 0
        rest = [s for s in steps if s not in decisive]
        return (decisive + rest)[: max(max_steps, len(decisive))], len(decisive)

    async def assess_clusters(self) -> None:
        """Close the run with the T1.22 loop on its confirmed clusters (moderate or above, not
        yet assessed), on the run's own ledger, so the run ends with a citable judgment and a
        complete report. Both engines end here (v1 since 2026-11-11, analyst decision; LangGraph
        in its `assess` node). A failure skips the assessment; the run still completes."""
        # Imported here: tia.assessment.service imports the engine.
        from tia.assessment.service import (
            agent_clusters,
            assessment_prompt,
            load_scored,
            run_tally,
            write_cluster_assessments,
        )

        deps = self.deps
        await self.checkpoint()
        entities, relationships, scored = await load_scored(deps, self.case_id)
        clusters = await agent_clusters(deps, self.case_id, self.run_id, scored)
        if clusters:
            await self.events.emit(
                RunEventType.WAVE_STARTED,
                {
                    "wave": self.state.wave,
                    "mode": "agentic",
                    "phase": "assess",
                    "message": f"Assessing {len(clusters)} confirmed cluster(s)",
                },
            )

            async def keep_going() -> bool:
                await self.checkpoint()  # raises on a pause or a stop
                return False

            try:
                await write_cluster_assessments(
                    self.run_id,
                    self.case_id,
                    clusters,
                    (entities, relationships, scored),
                    assessment_prompt(deps),
                    self.ledger,
                    deps,
                    self.events,
                    keep_going,
                )
            except (RunPaused, _Stopped):
                raise  # the analyst's pause or stop is not an assessment failure
            except Exception as exc:  # noqa: BLE001 - code review F-061: any failure skips it
                log.warning("agent.assessment_failed", error=type(exc).__name__)
                await self.events.emit(
                    RunEventType.PIVOT_SKIPPED,
                    {
                        "reason": "assessment not written",
                        "message": f"Assessment not written ({type(exc).__name__}): "
                        "start one from the clusters panel",
                    },
                )
        tally = await run_tally(deps.session_factory, self.case_id, self.run_id)
        if any(tally.values()):
            self.state.assessment = tally

    def summary(self) -> dict[str, Any]:
        state = self.state
        assessed = {"assessment": state.assessment} if state.assessment else {}
        lessons = {"lessons": state.lessons} if state.lessons else {}
        return {**state.as_dict(self.ledger), **assessed, **lessons, **self.left_open()}

    def left_open(self) -> dict[str, Any]:
        """`open_leads` for the run summary, once `record_open_leads` counted them."""
        return {"open_leads": self.state.open_leads} if self.state.open_leads else {}


async def run_agent(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    raw_budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
) -> dict[str, Any]:
    from tia.engine.runs import RunError

    if deps.router is None or deps.prompts is None:
        raise RunError("no LLM configured for the planner")
    budget = AgentBudget.model_validate(raw_budget)
    ledger = CostLedger(budget.max_llm_cost_usd)
    state = AgentState()
    saved = checkpoints.get("agent_state")
    if isinstance(saved, dict):  # resume after a pause (T1.20)
        state.restore(saved)
        ledger.spent_usd = float(saved.get("llm_cost_usd") or 0.0)
    session = AgentSession(
        run_id, case_id, raw_budget, budget, ledger, state, deps, events, checkpoints
    )
    try:
        if deps.agent_engine == "langgraph":  # ADR-0005: v2 behind a flag until T2.17.g
            from tia.engine.agent_graph import drive_graph

            return await drive_graph(session)
        return await _drive(session)
    except _Stopped:
        state.stop_reason = "stopped by the analyst"
        await session.record_open_leads()  # a stopped run leaves the most untried
        return {**state.as_dict(ledger), **session.left_open(), "stopped": True}


@dataclass(frozen=True)
class PlannerPacks:
    """What a v1 planning call reads besides the digest: the packs (with the lessons that
    apply), the syntax sheets, and whether any of it is the analyst's methodology."""

    skills: str
    syntax: str
    methodology: bool


async def _ask_planner(
    session: AgentSession,
    prompt: Prompt,
    view: WaveView,
    wave: int,
    packs: PlannerPacks,
    *,
    repair_note: str | None = None,
    guard: str | None = None,
) -> tuple[PlannerCall, ValidatedPlan]:
    """One v1 planner call for this wave, and its plan checked against the digest."""
    budget, state = session.budget, session.state
    call = await plan_wave(
        session.router,
        prompt,
        digest=view.digest,
        skills=packs.skills,
        methodology=packs.methodology,
        syntax=packs.syntax,
        previous_wave=state.previous,
        wave=wave,
        max_waves=budget.max_waves,
        max_steps=budget.max_steps_per_wave,
        credits_left=view.credits_left,
        ledger=session.ledger,
        analyst_notes=session.analyst_notes(view.steer),
        repair_note=repair_note,
        guard_note=guard,
        data_block=session.planner_data(view),
    )
    validated = validate_plan(
        call.plan,
        view.digest,
        wave=wave,
        max_steps=budget.max_steps_per_wave,
        query_available=session.available.get("shodan", False),
        ran_queries=state.queried,
    )
    return call, validated


async def _drive(session: AgentSession) -> dict[str, Any]:
    deps, events, state = session.deps, session.events, session.state

    seeds = await session.seeds()
    # --- wave 0: deterministic enrichment of the seeds (free); skipped on resume -----------
    if state.wave == 0:
        await session.enrich(seeds)
    else:
        await session.announce_resume()

    # --- planner waves ----------------------------------------------------------------------
    prompt = session.planner_prompt("pivot_planning")
    skills, syntax, skills_methodology = await _consult_skills(deps, events)
    wave = max(state.wave, 1)
    while wave <= session.budget.max_waves:
        if (
            reserved := session.assessment_reserve_reached(assessing=deps.agent_assess)
        ) is not None:
            state.stop_reason = reserved
            break
        view = await session.begin_wave(wave)
        budget = session.budget
        # A lesson applies once the case holds its fingerprint (often found by wave 0); the
        # analyst's library entries (T1.35) the same way.
        lessons = "\n\n".join(
            part
            for part in (await session.lesson_references(), await session.library_references())
            if part
        )
        packs = PlannerPacks(
            f"{skills}\n\n{lessons}" if lessons else skills,
            syntax,
            skills_methodology or bool(lessons),
        )

        with session.planner_errors():
            # T2.18.d (ADR-0006): one repair attempt per wave when a planned native query fails
            # to parse — the refusal message (safe, names the allowed filters) goes back to the
            # planner, which returns a corrected plan. Off in the eval replay (order-based).
            call, validated = await _ask_planner(session, prompt, view, wave, packs)
            if validated.parse_errors and deps.planner_query_repair:
                # Keep the refusal visible in the run events, then ask the planner once.
                await session.emit_rejected(validated.rejected, wave)
                call, validated = await _ask_planner(
                    session,
                    prompt,
                    view,
                    wave,
                    packs,
                    repair_note="; ".join(validated.parse_errors)[:400],
                )
        plan = call.plan
        await session.publish_plan(plan, call.routed.served_by, validated.rejected, wave)
        # T2.31.b: the planner stops with leads still open: one more call, once per run, lists
        # them; it plans them or says why not. A call that fails leaves its stop as it was.
        if (plan.stop or not validated.steps) and (offered := await session.stop_guard(view, wave)):
            try:
                call, validated = await _ask_planner(
                    session, prompt, view, wave, packs, guard=guard_note(offered)
                )
            except (LLMError, ValidationError, ValueError) as exc:
                await session.guard_unanswered(wave, exc)
            else:
                plan = call.plan
                session.guard_outcome(offered, plan, validated.steps)
                await session.publish_plan(plan, call.routed.served_by, validated.rejected, wave)
        steps, ruled = await session.decisive_first(
            validated.steps, view.digest, wave, budget.max_steps_per_wave
        )
        stopping = plan.stop or not validated.steps
        if stopping and not ruled:
            state.stop_reason = plan.stop_reason or "no valid step proposed"
            break
        if stopping:  # the planner stops, but a decisive pivot is still open: run it first
            steps = steps[:ruled]

        lines = session.repeat_lines(validated.rejected)
        session.note_repeats(validated.rejected, wave)
        for step in steps:
            line = await session.run_step(step, wave)
            if line is not None:
                lines.append(line)
        await session.end_wave(lines)
        wave += 1
        if stopping:
            state.stop_reason = plan.stop_reason or "no valid step proposed"
            break
    else:
        state.stop_reason = f"reached the wave limit ({session.budget.max_waves})"

    if deps.agent_assess:
        await session.assess_clusters()
    await session.record_open_leads()
    return session.summary()


def estimate(
    budget: AgentBudget,
    seeds_by_type: dict[str, int],
    playbook: dict[str, list[str]],
    planner_price_per_wave: float,
    tier2_entities: int = 0,
) -> dict[str, Any]:
    """Pre-run estimate shown before the analyst confirms (spec §6.4 rule 1).
    `tier2_entities`: how many discovered entities the second hop may enrich (0 = off)."""
    enrichment = sum(len(playbook.get(t, [])) * n for t, n in seeds_by_type.items())
    llm_max = min(budget.max_llm_cost_usd, planner_price_per_wave * budget.max_waves)
    return {
        "enrichment_steps": enrichment,
        "enrichment_tier2_entities": tier2_entities,
        "enrichment_credits": 0,
        "max_api_credits": budget.max_api_credits,
        "source_limits": dict(sorted(budget.source_limits.items())),
        "preferred_source": budget.preferred_source,
        "max_llm_cost_usd": round(llm_max, 4),
        "llm_cost_per_wave_usd": round(planner_price_per_wave, 4),
        "max_waves": budget.max_waves,
        "max_steps": budget.max_waves * budget.max_steps_per_wave,
    }
