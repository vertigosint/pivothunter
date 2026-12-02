"""Framework code analysis (T1.32, ADR-0008): start an analysis, read its result.

`POST /cases/{id}/code-analysis` validates the repository URL and ref before anything is queued;
the worker does the rest (`tia.codeanalysis.service`). `GET` returns the files read, the traits
kept (third-party text, shown as plain text by the UI) and the rules computed on read.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import RunOut
from tia.cases.kinds import CaseKindError
from tia.codeanalysis.extraction import Trait
from tia.codeanalysis.rules import build_rules
from tia.codeanalysis.service import (
    CodeAnalysisBudget,
    CodeAnalysisRequestError,
    create_code_analysis_run,
)
from tia.db.models import Case, CodeAnalysis, Run
from tia.db.session import get_db_session

log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1", tags=["code-analysis"])
Session = Annotated[AsyncSession, Depends(get_db_session)]


class CodeAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    ref: str | None = Field(default=None, max_length=210)
    budget: CodeAnalysisBudget = CodeAnalysisBudget()
    # T2.28: analyse even a repository the qualification judges not offensive (audited).
    force: bool = False


class CodeAnalysisSummary(BaseModel):
    run_id: uuid.UUID
    status: str
    owner: str
    repo: str
    ref: str | None
    commit_sha: str | None
    traits: int
    created_at: str
    # T2.28: the repository qualification (category, signals, stops, forced...), when it ran.
    qualification: dict[str, Any] | None = None


class CodeAnalysisOut(CodeAnalysisSummary):
    repository_url: str
    tree_truncated: bool
    files: list[dict[str, Any]]
    trait_list: list[dict[str, Any]]
    flags: dict[str, Any]
    rules: list[dict[str, Any]]
    labels: list[dict[str, Any]]
    max_clauses: int
    # T2.25.d (ADR-0016): the Athar family rule and its variants, in shadow.
    athar: list[dict[str, Any]] = Field(default_factory=list)


def _traits(rows: list[dict[str, Any]]) -> list[Trait]:
    fields = set(Trait.__dataclass_fields__)
    return [Trait(**{k: v for k, v in row.items() if k in fields}) for row in rows]


def _summary(row: CodeAnalysis, run: Run) -> dict[str, Any]:
    return {
        "run_id": row.run_id,
        "status": run.status,
        "owner": row.owner,
        "repo": row.repo,
        "ref": row.ref,
        "commit_sha": row.commit_sha,
        "traits": len(row.traits or []),
        "created_at": row.created_at.isoformat(),
        "qualification": (row.flags or {}).get("qualification"),
    }


@router.post("/cases/{case_id}/code-analysis", status_code=status.HTTP_202_ACCEPTED)
async def start_code_analysis(
    case_id: uuid.UUID, body: CodeAnalysisRequest, request: Request, session: Session
) -> RunOut:
    try:
        run = await create_code_analysis_run(
            session,
            case_id=case_id,
            url=body.url,
            ref=body.ref,
            budget=body.budget,
            force=body.force,
        )
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except CodeAnalysisRequestError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)


@router.get("/cases/{case_id}/code-analysis")
async def list_code_analyses(case_id: uuid.UUID, session: Session) -> list[CodeAnalysisSummary]:
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    rows = await session.execute(
        select(CodeAnalysis, Run)
        .join(Run, Run.id == CodeAnalysis.run_id)
        .where(CodeAnalysis.case_id == case_id)
        .order_by(CodeAnalysis.created_at.desc())
    )
    return [CodeAnalysisSummary(**_summary(row, run)) for row, run in rows.all()]


@router.get("/cases/{case_id}/code-analysis/{run_id}")
async def get_code_analysis(
    case_id: uuid.UUID, run_id: uuid.UUID, session: Session
) -> CodeAnalysisOut:
    found = (
        await session.execute(
            select(CodeAnalysis, Run)
            .join(Run, Run.id == CodeAnalysis.run_id)
            .where(CodeAnalysis.case_id == case_id, CodeAnalysis.run_id == run_id)
        )
    ).first()
    if found is None:
        raise HTTPException(status_code=404, detail="Code analysis not found")
    row, run = found
    traits = row.traits or []
    not_analysed = (row.flags or {}).get("not_analysed") is True
    computed = build_rules(_traits(traits), framework=f"{row.owner}/{row.repo}")
    at = row.commit_sha or (row.ref or "").removeprefix("heads/").removeprefix("tags/")
    url = f"https://github.com/{row.owner}/{row.repo}" + (f"/tree/{at}" if at else "")
    return CodeAnalysisOut(
        **_summary(row, run),
        repository_url=url,
        tree_truncated=row.tree_truncated,
        files=row.files or [],
        trait_list=[{"index": i, **t} for i, t in enumerate(traits)],
        flags=row.flags or {},
        # T2.28: a repository judged not offensive was never read: no rule at all, not one
        # empty rule per tool.
        rules=[] if not_analysed else computed["rules"],
        labels=computed["labels"],
        max_clauses=computed["max_clauses"],
        athar=[] if not_analysed else await _athar_shadow(session, row, traits, url),
    )


async def _athar_shadow(
    session: Any, row: CodeAnalysis, traits: list[dict[str, Any]], url: str
) -> list[dict[str, Any]]:
    """T2.25.d: the same traits as one Athar family rule and its variants, in shadow (shown
    next to today's rules, never instead of them). A failure here never breaks the analysis."""
    from tia.athar.produce import framework_rules, shadow_json, tlp_tag

    try:
        case = await session.get(Case, row.case_id)
        produced = framework_rules(
            _traits(traits),
            framework=f"{row.owner}/{row.repo}",
            repository=f"https://github.com/{row.owner}/{row.repo}",
            commit=row.commit_sha or "",
            tlp=tlp_tag(case.tlp if case is not None else "CLEAR"),
            date=row.created_at.date().isoformat(),
        )
        return shadow_json(produced)
    except Exception:  # shadow output: logged, never fatal
        log.warning("athar.shadow_failed", where="code_analysis")
        return []
