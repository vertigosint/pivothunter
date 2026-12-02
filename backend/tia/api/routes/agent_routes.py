"""Agentic runs (T1.19): pre-run estimate (spec §6.4 rule 1), then start."""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import RunOut, engine_deps
from tia.api.routes.settings_routes import provider_usage
from tia.cases.kinds import CaseAction, CaseKindError, check_kind
from tia.db.models import Case, Entity
from tia.db.session import get_db_session
from tia.engine.agent import (
    LIMITED_SOURCES,
    SEARCH_PROVIDERS,
    AgentBudget,
    estimate,
    load_enrichment,
    load_tier2,
)
from tia.engine.runs import EngineDeps, RunError, create_agent_run
from tia.llm.errors import LLMError

router = APIRouter(prefix="/api/v1", tags=["agent"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]

# Planner call size used for the estimate: digest + packs in, plan out (measured order of size).
EST_INPUT_TOKENS = 9_000
EST_OUTPUT_TOKENS = 5_500  # reasoning + answer, measured on Mistral Large 4


class AgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget: AgentBudget = AgentBudget()


class EstimateOut(BaseModel):
    budget: AgentBudget
    seeds: dict[str, int]
    planner_models: list[str]
    planner_available: bool
    estimate: dict[str, Any]
    # T2.26: the search providers and the capped ones, with their key state and TIA's counter.
    providers: list[dict[str, Any]] = []


def _enabled(deps: EngineDeps) -> set[str]:
    return {name for name, client in deps.sources.items() if client.enabled}


async def _providers(session: AsyncSession, deps: EngineDeps) -> list[dict[str, Any]]:
    enabled = _enabled(deps)
    rows = await provider_usage(session, (*SEARCH_PROVIDERS, *LIMITED_SOURCES))
    return [
        {
            **row,
            "enabled": row["name"] in enabled,
            "limitable": row["name"] in LIMITED_SOURCES,
            "searchable": row["name"] in SEARCH_PROVIDERS,
        }
        for row in rows
    ]


def _check_providers(budget: AgentBudget, deps: EngineDeps) -> None:
    """A preferred provider without a key would steer the planner to options it never gets."""
    if budget.preferred_source and budget.preferred_source not in _enabled(deps):
        raise HTTPException(
            status_code=422,
            detail=f"The preferred provider {budget.preferred_source} has no API key set.",
        )


def _planner_price(deps: EngineDeps) -> tuple[float, list[str], bool]:
    """Worst-case price of one planner call across the chain (first model that can serve)."""
    if deps.router is None:
        return 0.0, [], False
    chain = deps.router.chain("pivot_planning")
    worst = 0.0
    for ref in chain:
        provider, _, model = ref.partition("/")
        try:
            price = deps.router.catalog.price(provider, model)
        except LLMError:
            continue
        worst = max(worst, price.worst_case(EST_INPUT_TOKENS, EST_OUTPUT_TOKENS))
    return worst, chain, True


async def _seed_counts(session: AsyncSession, case_id: uuid.UUID) -> dict[str, int]:
    rows = await session.scalars(select(Entity).where(Entity.case_id == case_id))
    return dict(Counter(e.type for e in rows if (e.attributes or {}).get("seed") is True))


@router.post("/cases/{case_id}/agent/estimate")
async def agent_estimate(
    case_id: uuid.UUID, body: AgentRequest, session: Session, deps: Deps
) -> EstimateOut:
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        check_kind(case, CaseAction.AGENT)
    except CaseKindError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    seeds = await _seed_counts(session, case_id)
    specs = deps.specs()
    path = deps.catalog_dir.parent / "playbooks" / "enrichment.yaml"
    playbook = load_enrichment(path, specs)
    # T2.31.a: the second hop's size is only known once the seeds are enriched; show its cap.
    tier2 = load_tier2(path, playbook).max_entities if deps.tier2_enrichment else 0
    # Count only what will run: a transform whose source is disabled (no key) is skipped.
    enabled = _enabled(deps)
    playbook = {
        etype: [tid for tid in ids if specs[tid].source in enabled]
        for etype, ids in playbook.items()
    }
    price, chain, available = _planner_price(deps)
    return EstimateOut(
        budget=body.budget,
        seeds=seeds,
        planner_models=chain,
        planner_available=available,
        estimate=estimate(body.budget, seeds, playbook, price, tier2),
        providers=await _providers(session, deps),
    )


@router.post("/cases/{case_id}/agent/runs", status_code=status.HTTP_202_ACCEPTED)
async def agent_start(
    case_id: uuid.UUID, body: AgentRequest, request: Request, session: Session, deps: Deps
) -> RunOut:
    _check_providers(body.budget, deps)
    try:
        run = await create_agent_run(
            session,
            case_id=case_id,
            budget=body.budget,
            llm_available=deps.router is not None and deps.prompts is not None,
        )
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except RunError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)
