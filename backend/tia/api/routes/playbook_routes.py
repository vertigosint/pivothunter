"""Playbook runs (T2.06, spec §6.4): list the deterministic playbooks, estimate one, start one.

A playbook run executes `catalog/playbooks/*.yaml` steps in order on the case's entities, within
the run budget (`PlaybookBudget`: API credits, node cap). No LLM in the loop — the final
assessment stays a separate `assessment` run. VirusTotal (1 request/day) is not in the shipped
playbooks: manual only.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import RunOut, engine_deps
from tia.cases.kinds import CaseAction, CaseKindError, check_kind
from tia.db.models import Case, Entity
from tia.db.session import get_db_session
from tia.engine.playbook import Playbook, PlaybookBudget, load_playbooks
from tia.engine.runs import EngineDeps, RunError, create_playbook_run

router = APIRouter(prefix="/api/v1", tags=["playbooks"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]


class StepOut(BaseModel):
    transform: str
    input: str
    source: str
    api_credits: int
    quota_requests: int
    when_source_enabled: str | None
    available: bool
    description: str


class PlaybookOut(BaseModel):
    id: str
    title: str
    description: str
    steps: list[StepOut]


class EstimateStepOut(StepOut):
    entities_now: int
    # Worst case if every current entity of the input type were pivoted (the graph grows).
    estimated_credits: int
    estimated_quota_requests: int


class PlaybookEstimateOut(BaseModel):
    playbook: str
    budget: PlaybookBudget
    steps: list[EstimateStepOut]
    max_api_credits_possible: int
    max_quota_requests_possible: int


class PlaybookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget: PlaybookBudget = PlaybookBudget()


def _playbooks(deps: EngineDeps) -> dict[str, Playbook]:
    return load_playbooks(deps.catalog_dir.parent / "playbooks", deps.specs())


def _to_out(deps: EngineDeps, pb: Playbook) -> PlaybookOut:
    specs = deps.specs()
    available = {name: bool(client.enabled) for name, client in deps.sources.items()}
    steps = []
    for step in pb.steps:
        spec = specs[step.transform]
        steps.append(
            StepOut(
                transform=spec.id,
                input=spec.input.value,
                source=spec.source,
                api_credits=spec.cost.api_credits,
                quota_requests=spec.cost.quota_requests,
                when_source_enabled=step.when.source_enabled if step.when else None,
                available=available.get(spec.source, False),
                description=spec.description,
            )
        )
    return PlaybookOut(id=pb.id, title=pb.title, description=pb.description, steps=steps)


async def _entity_counts(session: AsyncSession, case_id: uuid.UUID) -> dict[str, int]:
    rows = await session.scalars(select(Entity).where(Entity.case_id == case_id))
    counts: dict[str, int] = {}
    for e in rows:
        counts[e.type] = counts.get(e.type, 0) + 1
    return counts


@router.get("/playbooks")
async def list_playbooks(deps: Deps) -> list[PlaybookOut]:
    return [_to_out(deps, pb) for pb in _playbooks(deps).values()]


@router.post("/cases/{case_id}/playbooks/{playbook_id}/estimate")
async def playbook_estimate(
    case_id: uuid.UUID,
    playbook_id: str,
    body: PlaybookRequest,
    session: Session,
    deps: Deps,
) -> PlaybookEstimateOut:
    """Deterministic pre-run estimate (spec §6.4 rule 1): per step, the entities of its input
    type currently in the case and the worst-case cost. The graph grows as steps run, so this is
    a lower bound; the hard caps are the run budget."""
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        check_kind(case, CaseAction.PLAYBOOK)
    except CaseKindError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    playbooks = _playbooks(deps)
    pb = playbooks.get(playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail=f"unknown playbook {playbook_id!r}")
    counts = await _entity_counts(session, case_id)
    base = _to_out(deps, pb)
    steps: list[EstimateStepOut] = []
    for step_out in base.steps:
        n = counts.get(step_out.input, 0)
        steps.append(
            EstimateStepOut(
                **step_out.model_dump(),
                entities_now=n,
                estimated_credits=step_out.api_credits * n,
                estimated_quota_requests=step_out.quota_requests * n,
            )
        )
    return PlaybookEstimateOut(
        playbook=pb.id,
        budget=body.budget,
        steps=steps,
        max_api_credits_possible=sum(s.estimated_credits for s in steps),
        max_quota_requests_possible=sum(s.estimated_quota_requests for s in steps),
    )


@router.post("/cases/{case_id}/playbooks/{playbook_id}/runs", status_code=status.HTTP_202_ACCEPTED)
async def playbook_start(
    case_id: uuid.UUID,
    playbook_id: str,
    body: PlaybookRequest,
    request: Request,
    session: Session,
    deps: Deps,
) -> RunOut:
    try:
        run = await create_playbook_run(
            session,
            case_id=case_id,
            playbook_id=playbook_id,
            budget=body.budget,
            playbooks=_playbooks(deps),
        )
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except RunError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)
