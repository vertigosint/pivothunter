"""Cluster assessments (T1.22) and Markdown report export (HR-15)."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import Deps, RunOut
from tia.assessment.service import AssessmentRequest, create_assessment_run, score_current
from tia.audit.writer import record_audit
from tia.config.settings import REPO_ROOT
from tia.db.models import Assessment, Case, Report
from tia.db.session import get_db_session
from tia.engine.runs import RunError
from tia.reports.context import build_infra_context
from tia.reports.render import ReportError, ReportRenderer

router = APIRouter(prefix="/api/v1", tags=["assessments"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
TEMPLATE_DIR = REPO_ROOT / "templates" / "reports"
MAX_LISTED = 100


def report_renderer(request: Request) -> ReportRenderer:
    renderer = getattr(request.app.state, "report_renderer", None)
    if renderer is None:
        renderer = request.app.state.report_renderer = ReportRenderer(TEMPLATE_DIR)
    return renderer


Renderer = Annotated[ReportRenderer, Depends(report_renderer)]


class AssessmentRunOut(BaseModel):
    run: RunOut
    clusters: int


class AssessmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    cluster_key: str | None
    cluster_label: str | None
    status: str
    current: bool  # written for the cluster's current members
    summary: str
    narrative: str
    likelihood: str | None
    confidence_computed: str
    confidence_llm: str | None
    justification: str
    gaps: list[str]
    next_steps: list[str]
    # ADR-0007: the assessment's judgment, evidence ids with a one-line reason (validated text).
    decisive: list[dict[str, str]] = Field(default_factory=list)
    generic: list[dict[str, str]] = Field(default_factory=list)
    # T2.31.k: the competing explanation and what would rule it out (validated text), or None.
    alternative: dict[str, str] | None = None
    errors: list[str]
    warnings: list[str]
    # Evidence id -> {kind, ref (entity or relationship id), type}: lets the UI highlight a
    # citation on the graph. The `line` text stays server-side (it holds third-party values).
    evidence: dict[str, dict[str, str]]
    models: list[str]
    cost_usd: float
    created_at: datetime


def _judged(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    return [
        {"id": str(i.get("id", "")), "why": str(i.get("why", ""))}
        for i in raw[:5]
        if isinstance(i, dict)
    ]


def _alternative(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict) or not str(raw.get("explanation") or "").strip():
        return None
    return {
        "explanation": str(raw.get("explanation") or ""),
        "rule_out": str(raw.get("rule_out") or ""),
    }


def _out(row: Assessment, current_keys: set[str]) -> AssessmentOut:
    attrs: dict[str, Any] = row.attributes or {}
    key = attrs.get("cluster_key")
    evidence = attrs.get("evidence") or {}
    return AssessmentOut(
        id=row.id,
        cluster_key=key,
        cluster_label=attrs.get("cluster_label"),
        status=str(attrs.get("status") or "rejected"),
        current=key in current_keys,
        summary=str(attrs.get("summary") or ""),
        narrative=row.narrative,
        likelihood=attrs.get("likelihood"),
        confidence_computed=row.confidence_computed,
        confidence_llm=row.confidence_llm,
        justification=str(attrs.get("justification") or ""),
        gaps=list(attrs.get("gaps") or []),
        next_steps=list(attrs.get("next_steps") or []),
        decisive=_judged(attrs.get("decisive")),
        generic=_judged(attrs.get("generic")),
        alternative=_alternative(attrs.get("alternative")),
        errors=list(attrs.get("errors") or []),
        warnings=list(attrs.get("warnings") or []),
        evidence={
            str(eid): {
                "kind": str(item.get("kind", "")),
                "ref": str(item.get("ref", "")),
                "type": str(item.get("type", "")),
            }
            for eid, item in evidence.items()
            if isinstance(item, dict)
        },
        models=list(attrs.get("models") or []),
        cost_usd=float(attrs.get("cost_usd") or 0.0),
        created_at=row.created_at,
    )


@router.post("/cases/{case_id}/assessments/runs", status_code=status.HTTP_202_ACCEPTED)
async def start_assessment(
    case_id: uuid.UUID, body: AssessmentRequest, request: Request, session: Session, deps: Deps
) -> AssessmentRunOut:
    try:
        run, count = await create_assessment_run(session, case_id=case_id, request=body, deps=deps)
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except RunError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return AssessmentRunOut(run=RunOut.model_validate(run), clusters=count)


@router.get("/cases/{case_id}/assessments")
async def list_assessments(case_id: uuid.UUID, session: Session, deps: Deps) -> list[AssessmentOut]:
    """Newest first. The UI shows the latest per cluster key; older ones are history."""
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    scored = await score_current(session, case_id, deps)
    current = {c.key for c in scored.clusters}
    rows = await session.scalars(
        select(Assessment)
        .where(Assessment.case_id == case_id)
        .order_by(Assessment.created_at.desc(), Assessment.id)
        .limit(MAX_LISTED)
    )
    return [_out(row, current) for row in rows]


class TemplateOut(BaseModel):
    id: str


@router.get("/reports/templates")
async def list_templates(renderer: Renderer) -> list[TemplateOut]:
    return [TemplateOut(id=t) for t in renderer.templates() if t.startswith("infra_")]


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(default="infra_assessment", pattern=r"^infra_[a-z0-9_]{1,58}$")


class ReportOut(BaseModel):
    id: uuid.UUID
    template_id: str
    filename: str
    sha256: str
    markdown: str


def _filename(title: str, template_id: str, tlp: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "case"
    return f"{slug}-{template_id.replace('_', '-')}-tlp-{tlp.lower().replace('+', '-')}.md"


@router.post("/cases/{case_id}/reports", status_code=status.HTTP_201_CREATED)
async def export_report(
    case_id: uuid.UUID, body: ReportRequest, session: Session, deps: Deps, renderer: Renderer
) -> ReportOut:
    try:
        context = await build_infra_context(
            session,
            case_id,
            specs=deps.specs(),
            settings=deps.scoring,
            sources=deps.sources,
            noise=deps.noise,
            allow_active=deps.allow_active,
        )
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    try:
        markdown = renderer.render(body.template_id, context)
    except ReportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    assessed = [c["assessment"]["id"] for c in context["clusters"] if c["assessment"]]
    report = Report(
        case_id=case_id,
        template_id=body.template_id,
        format="markdown",
        attributes={"sha256": digest, "chars": len(markdown), "assessments": assessed},
    )
    session.add(report)
    await session.flush()
    await record_audit(
        session,
        category="report",
        action="export",
        case_id=case_id,
        payload={
            "report_id": str(report.id),
            "template_id": body.template_id,
            "sha256": digest,
            "tlp": context["case"]["tlp"],
            "assessments": assessed,
        },
    )
    await session.commit()
    return ReportOut(
        id=report.id,
        template_id=body.template_id,
        filename=_filename(context["case"]["title"], body.template_id, context["case"]["tlp"]),
        sha256=digest,
        markdown=markdown,
    )
