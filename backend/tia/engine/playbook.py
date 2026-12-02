"""Playbook mode (T2.06, spec §6.4): deterministic runs of ordered catalog transforms.

A playbook (`catalog/playbooks/*.yaml`) is an ordered list of steps; each step is one catalog
transform plus optional conditions (`when.source_enabled`). A `playbook` run executes the steps
in order on every entity of the step's input type present in the case at that point, skipping
(transform, entity) pairs already executed or skipped in this case (`_done_pairs`), so a run is
deterministic, idempotent and resumable: re-queueing it just skips what is done. No LLM in the
loop (the final assessment stays a separate `assessment` run, spec §6.4 mode table).

Safety rules, enforced by the loader (fail closed, like the transform catalog):
- only `opsec: passive` transforms — active transforms (live DNS) are never in a playbook
  (analyst decision 2026-10-31, same rule as the enrichment wave);
- every step's transform must exist in the catalog;
- no duplicate transform inside one playbook;
- VirusTotal (1 request/day) is deliberately absent from the shipped defaults: manual only.

Budgets: paid steps (`api_credits`) are capped by the run's `max_api_credits`; quota steps
(`quota_requests`, e.g. urlscan) by the source's daily cap in `EngineDeps.daily_quotas`
(enforced inside `transform_step` from `api_calls`); expansion stops at `max_nodes`. Exhausted
budgets skip the remaining steps (retryable), they do not fail the run — a playbook is
predictable, and the analyst can re-run it after raising the budget.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select

from tia.contracts.events import RunEventType
from tia.db.models import Entity
from tia.engine.agent import RunPaused, _done_pairs
from tia.engine.steering import load_steering
from tia.engine.steps import transform_step
from tia.engine.transforms.catalog import TransformSpec

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps, EventLog

MAX_STEPS = 50


class StepWhen(BaseModel):
    """Conditions on a step. Only `source_enabled` today: skip the step when the source has
    no key (the planner never sees unavailable transforms either)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_enabled: str | None = Field(default=None, pattern=r"^[a-z0-9]{2,32}$")


class PlaybookStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    transform: str = Field(pattern=r"^[a-z0-9]+\.[a-z0-9_]{2,64}$")
    when: StepWhen | None = None


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    title: str = Field(min_length=5, max_length=120)
    description: str = Field(min_length=10, max_length=600)
    steps: list[PlaybookStep] = Field(min_length=1, max_length=MAX_STEPS)


class PlaybookBudget(BaseModel):
    """Hard per-run limits for a playbook run (spec §6.4 rule 2; no LLM, so no $/wave fields)."""

    model_config = ConfigDict(extra="forbid")

    max_api_credits: int = Field(default=2, ge=0, le=20)
    max_nodes: int = Field(default=300, ge=10, le=5000)


def load_playbooks(directory: Path, specs: dict[str, TransformSpec]) -> dict[str, Playbook]:
    """All `catalog/playbooks/*.yaml`. Files with an `enrichment:` key (the agentic wave-0
    playbook) are skipped here — `load_enrichment` owns them. Anything else is an error."""
    playbooks: dict[str, Playbook] = {}
    for path in sorted(directory.glob("*.yaml")):
        if path.is_symlink():
            raise ValueError(f"{path.name}: symlinks are not allowed in the playbook catalog")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"invalid playbook file {path.name}: expected a mapping")
        if "enrichment" in raw:
            continue  # agentic wave 0 (tia.engine.agent.load_enrichment)
        items = raw.get("playbooks")
        if not isinstance(items, list) or not items:
            raise ValueError(f"invalid playbook file {path.name}: expected a `playbooks` list")
        for item in items:
            try:
                pb = Playbook.model_validate(item)
            except ValidationError as exc:
                raise ValueError(f"invalid playbook file {path.name}: {exc}") from exc
            if pb.id in playbooks:
                raise ValueError(f"duplicate playbook id {pb.id!r}")
            seen: set[str] = set()
            for step in pb.steps:
                spec = specs.get(step.transform)
                if spec is None:
                    raise ValueError(
                        f"{path.name}: playbook {pb.id!r} step {step.transform!r} "
                        "is not in the transform catalog"
                    )
                if spec.opsec == "active":
                    raise ValueError(
                        f"{path.name}: {step.transform!r} is an active transform; "
                        "playbooks are passive (analyst decision 2026-10-31)"
                    )
                if step.transform in seen:
                    raise ValueError(
                        f"{path.name}: playbook {pb.id!r} lists {step.transform!r} twice"
                    )
                seen.add(step.transform)
            playbooks[pb.id] = pb
    if not playbooks:
        raise ValueError(f"no playbooks found under {directory}")
    return playbooks


async def run_playbook(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    raw_budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
) -> dict[str, Any]:
    """Execute one playbook deterministically. Steps run in order on every matching entity;
    (transform, entity) pairs already done in this case are skipped, so a paused-and-resumed
    run continues where it stopped."""
    from tia.engine.runs import RunError, _stop_requested  # deferred: runs imports this module

    playbook_id = str(checkpoints.get("playbook_id") or "")
    playbooks = load_playbooks(deps.catalog_dir.parent / "playbooks", deps.specs())
    pb = playbooks.get(playbook_id)
    if pb is None:
        raise RunError(f"unknown playbook {playbook_id!r}")
    budget = PlaybookBudget.model_validate(raw_budget)
    specs = deps.specs()
    transforms = deps.transforms(case_id)
    available = {name: bool(client.enabled) for name, client in deps.sources.items()}

    async with deps.session_factory() as session:
        seed_rows = await session.scalars(select(Entity).where(Entity.case_id == case_id))
        # JSONB is filtered in Python, not in SQL (same code on SQLite and Postgres).
        if not any((e.attributes or {}).get("seed") is True for e in seed_rows):
            raise RunError("add seed indicators before starting a playbook")

    done = await _done_pairs(deps, case_id)
    credits_used = 0
    totals = {"new_entities": 0, "new_relationships": 0}
    steps_run = 0
    stop_reason = ""

    for index, step in enumerate(pb.steps, start=1):
        spec = specs[step.transform]
        steer = await load_steering(deps.session_factory, run_id)
        if await _stop_requested(deps.session_factory, run_id):
            stop_reason = "stopped by the analyst"
            break
        if steer.pause_requested:
            raise RunPaused("paused by the analyst", {"playbook": pb.id, "step": index})
        if step.when and step.when.source_enabled and not available.get(step.when.source_enabled):
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": index,
                    "transform_id": spec.id,
                    "entity_id": None,
                    "reason": f"source {step.when.source_enabled!r} is not configured",
                    "retryable": False,
                    "message": f"Skipped {spec.id}: source {step.when.source_enabled} has no key",
                },
            )
            continue
        if spec.cost.api_credits and credits_used + spec.cost.api_credits > budget.max_api_credits:
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": index,
                    "transform_id": spec.id,
                    "entity_id": None,
                    "reason": "API credit budget",
                    "retryable": True,
                    "message": f"Skipped {spec.id}: API credit budget "
                    f"({credits_used}/{budget.max_api_credits})",
                },
            )
            continue

        async with deps.session_factory() as session:
            rows = list(
                await session.scalars(
                    select(Entity)
                    .where(Entity.case_id == case_id, Entity.type == spec.input.value)
                    .order_by(Entity.value)
                )
            )
        pending = [
            row
            for row in rows
            if (spec.id, str(row.id)) not in done and not steer.is_excluded(str(row.id), row.value)
        ]
        if not pending:
            continue
        await events.emit(
            RunEventType.WAVE_STARTED,
            {
                "wave": index,
                "mode": "playbook",
                "playbook": pb.id,
                "transform_id": spec.id,
                "message": f"Playbook {pb.id}: step {index}/{len(pb.steps)} — {spec.id} "
                f"on {len(pending)} {spec.input.value}(s)",
            },
        )
        steps_run += 1
        node_budget_hit = False
        credit_skipped = 0
        for position, row in enumerate(pending):
            if await _stop_requested(deps.session_factory, run_id):
                stop_reason = "stopped by the analyst"
                break
            async with deps.session_factory() as session:
                node_count = await session.scalar(
                    select(func.count()).select_from(Entity).where(Entity.case_id == case_id)
                )
            if int(node_count or 0) >= budget.max_nodes:
                node_budget_hit = True
                break
            # Re-checked before every paid call, not once per step (code review F-001): one step
            # runs its transform on every matching entity, and each call spends its credits.
            if (
                spec.cost.api_credits
                and credits_used + spec.cost.api_credits > budget.max_api_credits
            ):
                credit_skipped = len(pending) - position
                break
            entity = {
                "type": row.type,
                "value": row.value,
                "attributes": dict(row.attributes or {}),
            }
            result = await transform_step(
                run_id=run_id,
                case_id=case_id,
                transform=transforms[spec.id],
                entity=entity,
                entity_id=str(row.id),
                deps=deps,
                events=events,
                wave=index,
                rationale=f"playbook {pb.id} step {index}",
                tolerate_errors=True,
            )
            credits_used += result.credits
            totals["new_entities"] += result.summary.get("new_entities", 0)
            totals["new_relationships"] += result.summary.get("new_relationships", 0)
            if result.skipped_reason and result.skipped_reason.startswith("stopped by the analyst"):
                stop_reason = "stopped by the analyst"
                break
        if credit_skipped:
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": index,
                    "transform_id": spec.id,
                    "entity_id": None,
                    "reason": "API credit budget",
                    "retryable": True,
                    "skipped_entities": credit_skipped,
                    "message": f"Skipped {spec.id} on {credit_skipped} more "
                    f"{spec.input.value}(s): API credit budget "
                    f"({credits_used}/{budget.max_api_credits})",
                },
            )
        if node_budget_hit:
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {
                    "wave": index,
                    "transform_id": spec.id,
                    "entity_id": None,
                    "reason": f"node budget reached ({budget.max_nodes})",
                    "retryable": True,
                    "message": f"Skipped the rest of {spec.id}: node budget "
                    f"({budget.max_nodes}) reached",
                },
            )
        await events.emit(
            RunEventType.BUDGET_UPDATE,
            {
                "wave": index,
                "api_credits_used": credits_used,
                "api_credits_limit": budget.max_api_credits,
                "by_source": {spec.source: credits_used} if credits_used else {},
                "message": f"API credits: {credits_used} / {budget.max_api_credits}",
            },
        )
        if stop_reason:
            break

    return {
        "playbook": pb.id,
        "steps": len(pb.steps),
        "steps_run": steps_run,
        **totals,
        "credits_used": credits_used,
        "stop_reason": stop_reason or f"finished: {steps_run}/{len(pb.steps)} steps executed",
    }
