"""Assessment runs (T1.22): score the case, snapshot its clusters, write and validate narratives.

An assessment run (`mode: assessment`) goes through the same queue, event stream and audit as
pivot runs: the analyst sees each cluster being assessed in the run feed, with its LLM cost.
Clusters are snapshotted in `clusters` under their stable `key` (sha256 of the members), so an
assessment stays attached to the exact member set it was written for: when the graph changes,
the cluster gets a new key and its old assessment shows as outdated.

The LangGraph agent ends with the same writing loop (`write_cluster_assessments`, T2.17.e): what
it assesses by itself is `agent_clusters`, on the run's own LLM budget.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.assessment.evidence import build_pack, trait_facts
from tia.assessment.writer import WrittenAssessment, write_assessment
from tia.audit.writer import record_audit
from tia.contracts.events import RunEventType
from tia.db.models import Assessment, Case, Cluster, Entity, RelationshipRow, Run
from tia.engine.history import done_pairs
from tia.graph.store import case_graph, edge_provenance
from tia.llm.errors import LLMBudgetError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger
from tia.scoring.engine import LEVELS, ClusterScore, ScoredGraph
from tia.scoring.service import score_rows
from tia.skills.store import SkillNotApprovedError, skill_refused

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps, EventLog

ASSESSMENT_SKILLS = ("intel-writing",)
KEY_PATTERN = r"^[0-9a-f]{16}$"

# (ANALYST TUNING) What the agent assesses by itself when a run ends. Anything else stays one
# click away (Assess in the clusters panel), so a run spends nothing on a weak cluster.
AGENT_MIN_CONFIDENCE = "moderate"  # `low`, `moderate` or `high`
AGENT_MAX_CLUSTERS = 3


class AssessmentBudget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_llm_cost_usd: float = Field(default=0.5, gt=0, le=10)
    max_clusters: int = Field(default=5, ge=1, le=20)


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Empty: every current cluster without an up-to-date accepted assessment.
    cluster_keys: list[Annotated[str, Field(pattern=KEY_PATTERN)]] = Field(
        default_factory=list, max_length=20
    )
    budget: AssessmentBudget = AssessmentBudget()
    # Re-assess clusters that already have an accepted assessment for the same members.
    force: bool = False


async def score_current(session: AsyncSession, case_id: uuid.UUID, deps: EngineDeps) -> ScoredGraph:
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    return score_rows(entities, relationships, provenance, deps.specs(), deps.scoring)


async def assessments_by_key(
    session: AsyncSession, case_id: uuid.UUID, *, accepted_only: bool = False
) -> dict[str, Assessment]:
    """Latest assessment per cluster key (accepted ones only when asked)."""
    rows = await session.scalars(
        select(Assessment)
        .where(Assessment.case_id == case_id)
        .order_by(Assessment.created_at.desc(), Assessment.id)
    )
    latest: dict[str, Assessment] = {}
    for row in rows:
        attrs = row.attributes or {}
        if accepted_only and attrs.get("status") != "accepted":
            continue
        key = attrs.get("cluster_key")
        if isinstance(key, str) and key not in latest:
            latest[key] = row
    return latest


async def load_scored(
    deps: EngineDeps, case_id: uuid.UUID
) -> tuple[list[Entity], list[RelationshipRow], ScoredGraph]:
    async with deps.session_factory() as session:
        entities, relationships = await case_graph(session, case_id)
        provenance = await edge_provenance(session, case_id)
    scored = score_rows(entities, relationships, provenance, deps.specs(), deps.scoring)
    return entities, relationships, scored


async def agent_clusters(
    deps: EngineDeps, case_id: uuid.UUID, run_id: uuid.UUID, scored: ScoredGraph
) -> list[ClusterScore]:
    """Confirmed clusters with no accepted assessment for these members, and none from this
    run: a resumed run must not pay again for a draft the validator rejected."""
    async with deps.session_factory() as session:
        accepted = await assessments_by_key(session, case_id, accepted_only=True)
        latest = await assessments_by_key(session, case_id)
    floor = LEVELS.index(AGENT_MIN_CONFIDENCE)
    chosen = [
        c
        for c in scored.clusters
        if LEVELS.index(c.confidence) >= floor
        and c.key not in accepted
        and (c.key not in latest or latest[c.key].attributes.get("run_id") != str(run_id))
    ]
    return chosen[:AGENT_MAX_CLUSTERS]


async def run_tally(session_factory: Any, case_id: uuid.UUID, run_id: uuid.UUID) -> dict[str, int]:
    """What a run wrote, from the rows: a resume must count what came before the pause."""
    async with session_factory() as session:
        rows = await session.scalars(select(Assessment).where(Assessment.case_id == case_id))
        statuses = [
            (r.attributes or {}).get("status")
            for r in rows
            if (r.attributes or {}).get("run_id") == str(run_id)
        ]
    return {"accepted": statuses.count("accepted"), "rejected": statuses.count("rejected")}


def pick_clusters(
    scored: ScoredGraph,
    request: AssessmentRequest,
    accepted: dict[str, Assessment],
) -> list[ClusterScore]:
    wanted = set(request.cluster_keys)
    chosen = [
        c
        for c in scored.clusters
        if (not wanted or c.key in wanted) and (request.force or c.key not in accepted)
    ]
    return chosen[: request.budget.max_clusters]


async def create_assessment_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    request: AssessmentRequest,
    deps: EngineDeps,
) -> tuple[Run, int]:
    """Validate the request against the current graph, then queue the run. Returns the run and
    the number of clusters it will assess."""
    from tia.engine.runs import RunError, RunStatus

    if await session.get(Case, case_id) is None:
        raise LookupError("case not found")
    if deps.router is None or deps.prompts is None:
        raise RunError("no LLM provider is configured for assessments")
    scored = await score_current(session, case_id, deps)
    if not scored.clusters:
        raise RunError("the graph has no cluster yet: pivot until strong links appear")
    accepted = await assessments_by_key(session, case_id, accepted_only=True)
    chosen = pick_clusters(scored, request, accepted)
    if not chosen:
        raise RunError("every selected cluster already has an assessment (use force to redo it)")
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode="assessment",
        budget=request.budget.model_dump(),
        status=RunStatus.QUEUED.value,
        checkpoints={
            "transform_id": "assessment",
            "cluster_keys": [c.key for c in chosen],
            "force": request.force,
        },
    )
    session.add(run)
    await session.flush()
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={
            "run_id": str(run.id),
            "mode": "assessment",
            "clusters": [c.key for c in chosen],
            "budget": request.budget.model_dump(),
        },
    )
    await session.commit()
    await session.refresh(run)
    return run, len(chosen)


async def snapshot_cluster(
    session: AsyncSession, case_id: uuid.UUID, cluster: ClusterScore, now: datetime
) -> Cluster:
    rows = await session.scalars(select(Cluster).where(Cluster.case_id == case_id))
    row = next((r for r in rows if (r.attributes or {}).get("key") == cluster.key), None)
    snapshot = {
        "key": cluster.key,
        "seeds": list(cluster.seeds),
        "links": list(cluster.links),
        "metrics": cluster.metrics,
        "confidence": cluster.confidence,
        "trace": cluster.trace,
        "scored_at": now.isoformat(),
    }
    if row is None:
        row = Cluster(case_id=case_id, label=cluster.id, entity_ids=list(cluster.members))
        session.add(row)
    row.label = cluster.id
    row.entity_ids = list(cluster.members)
    row.attributes = snapshot
    await session.flush()
    return row


def _assessment_row(
    case_id: uuid.UUID,
    cluster_row: Cluster,
    cluster: ClusterScore,
    written: WrittenAssessment,
    evidence: dict[str, Any],
    run_id: uuid.UUID,
) -> Assessment:
    draft = written.draft
    validation = written.validation
    return Assessment(
        case_id=case_id,
        cluster_id=cluster_row.id,
        narrative=draft.narrative if draft else "",
        confidence_computed=cluster.confidence,
        confidence_llm=draft.confidence if draft else None,
        attributes={
            "status": "accepted" if written.accepted else "rejected",
            "cluster_key": cluster.key,
            "cluster_label": cluster.id,
            "summary": draft.summary if draft else "",
            "likelihood": draft.likelihood if draft else None,
            "justification": draft.confidence_justification if draft else "",
            "gaps": list(draft.gaps) if draft else [],
            "next_steps": list(draft.next_steps) if draft else [],
            # ADR-0007: the LLM's judgment of which traits tie the cluster (evidence ids).
            "decisive": [j.model_dump() for j in draft.decisive] if draft else [],
            "generic": [j.model_dump() for j in draft.generic] if draft else [],
            # T2.31.k: the competing explanation, when the prompt asked for one (validated text).
            "alternative": (
                draft.alternative.model_dump() if draft and draft.alternative else None
            ),
            "errors": validation.errors[:30],
            "warnings": validation.warnings[:10],
            "cited": sorted(validation.cited),
            "evidence": evidence,
            "prompt": written.prompt_ref,
            "models": [a.served_by for a in written.attempts],
            "attempts": len(written.attempts),
            "cost_usd": written.cost_usd,
            "run_id": str(run_id),
        },
    )


async def _consult(deps: EngineDeps, events: EventLog) -> tuple[str, bool]:
    """(packs text, methodology): `methodology` when a pack is the analyst's methodology or
    derived from it (code review F-010), so the assessment call declares it."""
    if deps.skills is None:
        return "(no expertise packs loaded)", False
    parts = []
    methodology = False
    for pack in ASSESSMENT_SKILLS:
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
    return "\n\n".join(parts) or "(no expertise packs loaded)", methodology


def _message(cluster: ClusterScore, written: WrittenAssessment) -> str:
    draft = written.draft
    if written.accepted and draft is not None:
        argued = f", argued {draft.confidence}" if draft.confidence != cluster.confidence else ""
        return f"Assessed {cluster.id}: {draft.likelihood} ({cluster.confidence} computed{argued})"
    first = written.validation.errors[0] if written.validation.errors else "invalid answer"
    return f"Assessment of {cluster.id} rejected by the validator: {first}"[:300]


# The assessment prompt is pinned, never "the latest file" (like the planner's, ADR-0018): a new
# version changes no assessment and no eval replay until its flag is turned on.
ASSESSMENT_PROMPT_DEFAULT = 5
# T2.31.k: asks for the competing explanation. v7 widens v6's list of alternatives (not the
# adversary's infrastructure, different tenants over time); v6 was never sent to a model and
# stays in the repository unused (a prompt file is never edited in place).
ASSESSMENT_PROMPT_ALTERNATIVE = 7


def assessment_prompt(deps: EngineDeps) -> Prompt:
    """The `cluster_assessment` prompt of this deployment: v7 with
    `EngineDeps.assessment_alternative`, else the default."""
    if deps.prompts is None:
        raise RuntimeError("no LLM provider is configured for assessments")
    version = (
        ASSESSMENT_PROMPT_ALTERNATIVE if deps.assessment_alternative else ASSESSMENT_PROMPT_DEFAULT
    )
    return deps.prompts.load("cluster_assessment", version)


async def run_assessment(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    raw_budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
    should_stop: Callable[[], Awaitable[bool]],
) -> dict[str, Any]:
    router, prompts = deps.router, deps.prompts
    if router is None or prompts is None:
        raise RuntimeError("no LLM provider is configured for assessments")
    budget = AssessmentBudget.model_validate(raw_budget)
    keys: Sequence[str] = checkpoints.get("cluster_keys") or []
    ledger = CostLedger(budget.max_llm_cost_usd)
    prompt = assessment_prompt(deps)
    entities, relationships, scored = await load_scored(deps, case_id)
    by_key = {c.key: c for c in scored.clusters}
    clusters = [by_key[k] for k in keys if k in by_key]
    await events.emit(
        RunEventType.WAVE_STARTED,
        {
            "wave": 1,
            "mode": "assessment",
            "message": f"Assessing {len(clusters)} cluster(s) with {prompt.ref}",
        },
    )
    missing = len(keys) - len(clusters)
    if missing:
        await events.emit(
            RunEventType.PIVOT_SKIPPED,
            {
                "reason": "graph changed",
                "message": f"{missing} cluster(s) changed since the request and were skipped",
            },
        )
    return await write_cluster_assessments(
        run_id,
        case_id,
        clusters,
        (entities, relationships, scored),
        prompt,
        ledger,
        deps,
        events,
        should_stop,
    )


async def write_cluster_assessments(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    clusters: Sequence[ClusterScore],
    graph: tuple[list[Entity], list[RelationshipRow], ScoredGraph],
    prompt: Prompt,
    ledger: CostLedger,
    deps: EngineDeps,
    events: EventLog,
    should_stop: Callable[[], Awaitable[bool]],
) -> dict[str, Any]:
    router = deps.router
    if router is None:
        raise RuntimeError("no LLM provider is configured for assessments")
    entities, relationships, scored = graph
    async with deps.session_factory() as session:
        done = await done_pairs(session, case_id)
    facts = trait_facts(entities, relationships, deps.noise, done)
    skills, methodology = await _consult(deps, events)
    summary: dict[str, Any] = {"assessed": 0, "accepted": 0, "rejected": 0}
    for cluster in clusters:
        if await should_stop():
            summary["stopped"] = True
            break
        pack = build_pack(cluster, entities, relationships, scored.links, facts)
        await events.emit(
            RunEventType.PIVOT_EXECUTING,
            {
                "cluster": cluster.id,
                "cluster_key": cluster.key,
                "message": f"Writing the assessment of {cluster.id} "
                f"({len(cluster.members)} entities, {len(pack.items)} evidence items)",
            },
        )
        try:
            written = await write_assessment(
                router,
                prompt,
                pack=pack,
                skills=skills,
                ledger=ledger,
                methodology=methodology,
                alternative=deps.assessment_alternative,
            )
        except LLMBudgetError:
            summary["budget_spent"] = True
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "cluster": cluster.id,
                    "reason": "LLM budget spent",
                    "message": f"LLM budget spent before {cluster.id}",
                },
            )
            break
        now = datetime.now(UTC)
        async with deps.session_factory() as session:
            cluster_row = await snapshot_cluster(session, case_id, cluster, now)
            row = _assessment_row(case_id, cluster_row, cluster, written, pack.as_dict(), run_id)
            session.add(row)
            await session.flush()
            await record_audit(
                session,
                category="assessment",
                action="write",
                case_id=case_id,
                payload={
                    "run_id": str(run_id),
                    "assessment_id": str(row.id),
                    "cluster_key": cluster.key,
                    "status": row.attributes["status"],
                    "confidence_computed": cluster.confidence,
                    "confidence_llm": row.confidence_llm,
                    "errors": len(written.validation.errors),
                },
            )
            await session.commit()
            assessment_id = str(row.id)
        summary["assessed"] += 1
        summary["accepted" if written.accepted else "rejected"] += 1
        await events.emit(
            RunEventType.ASSESSMENT_WRITTEN,
            {
                "cluster": cluster.id,
                "cluster_key": cluster.key,
                "assessment_id": assessment_id,
                "status": "accepted" if written.accepted else "rejected",
                "confidence_computed": cluster.confidence,
                "confidence_llm": written.draft.confidence if written.draft else None,
                "errors": written.validation.errors[:5],
                "warnings": written.validation.warnings[:5],
                "message": _message(cluster, written),
            },
        )
        await events.emit(
            RunEventType.BUDGET_UPDATE,
            {
                "llm_cost_usd": round(ledger.spent_usd, 6),
                "llm_budget_usd": ledger.budget_usd,
                "message": f"LLM ${ledger.spent_usd:.4f}/${ledger.budget_usd:.2f}",
            },
        )
    summary["llm_cost_usd"] = round(ledger.spent_usd, 6)
    return summary
