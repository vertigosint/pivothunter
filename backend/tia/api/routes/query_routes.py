"""Composite queries (T1.17.a): field catalog, free count preview, 1-credit search run."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import RunOut, engine_deps
from tia.audit.writer import record_audit
from tia.cases.kinds import CaseKindError
from tia.db.models import Case, Entity
from tia.db.session import get_db_session
from tia.engine.query import (
    CompositeQuery,
    QueryError,
    check_facets,
    entity_fields,
    facet_names,
    field_catalog,
    render,
    resolve,
)
from tia.engine.query_native import NativeQueryError, origins_for, parse_native
from tia.engine.runs import EngineDeps, RunError, create_query_run
from tia.engine.steps import QUERY_SEARCH_LIMIT
from tia.gateway.sources.shodan.client import ShodanError, ShodanSourceClient

router = APIRouter(prefix="/api/v1", tags=["queries"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]


class FieldOut(BaseModel):
    name: str
    hint: str
    entity_types: list[str]
    accepts_list: bool


class CatalogOut(BaseModel):
    source: str
    available: bool
    fields: list[FieldOut]
    facets: list[str]
    search_limit: int


class PreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # T2.18.d/.f (ADR-0006): the analyst may write a source's native syntax (`native`) or typed
    # clauses (`query`); both go through the same parse → validate → canonical re-render gate.
    # `source` selects the grammar for `native` (default shodan; censys in T2.18.f, urlscan in
    # T2.18.g) and is refused with `query`, which carries its own source.
    query: CompositeQuery | None = None
    native: str | None = None
    source: Literal["shodan", "censys", "urlscan", "modat", "netlas", "zoomeye"] = "shodan"

    @model_validator(mode="after")
    def _exactly_one(self) -> PreviewIn:
        if (self.query is None) == (self.native is None):
            raise ValueError(
                "give exactly one of `query` (typed clauses) or `native` (source syntax)"
            )
        if self.query is not None and self.source != "shodan":
            raise ValueError("`source` applies to `native` only; `query` carries its own source")
        return self


class PreviewOut(BaseModel):
    query: str
    total: int | None
    facets: dict[str, list[dict[str, Any]]]
    search_allowed: bool
    reason: str


class SearchIn(PreviewIn):
    anchor_entity_id: uuid.UUID | None = None
    max_api_credits: int = Field(default=1, ge=1, le=10)
    # Censys has no free count: every run spends a credit, confirmed explicitly (2026-11-04).
    confirm_credits: bool = False


def _parsed(body: PreviewIn) -> tuple[CompositeQuery, list[dict[str, Any]]]:
    """One gate for both entry forms: native strings are parsed (origin `analyst`, grammar
    chosen by `body.source`), typed clauses keep their entity references. The canonical render
    is what reaches the source."""
    if body.native is not None:
        parsed = parse_native(body.native, source=body.source, origin="analyst")
        return parsed.query, [o.as_dict() for o in parsed.origins]
    assert body.query is not None
    return body.query, origins_for(body.query, "analyst")


def _shodan(deps: EngineDeps) -> ShodanSourceClient | None:
    client = deps.sources.get("shodan")
    return client if isinstance(client, ShodanSourceClient) and client.enabled else None


@router.get("/queries/catalog")
async def catalog(deps: Deps) -> CatalogOut:
    return CatalogOut(
        source="shodan",
        available=_shodan(deps) is not None,
        fields=[
            FieldOut(
                name=f.name,
                hint=f.hint,
                entity_types=list(f.entity_types),
                accepts_list=f.accepts_list,
            )
            for f in field_catalog()
        ],
        facets=facet_names(),
        search_limit=QUERY_SEARCH_LIMIT,
    )


@router.get("/cases/{case_id}/entities/{entity_id}/query-fields")
async def fields_for_entity(
    case_id: uuid.UUID, entity_id: uuid.UUID, session: Session
) -> dict[str, str]:
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case_id:
        raise HTTPException(status_code=404, detail="Entity not found")
    return dict(entity_fields(entity.type))


@router.post("/cases/{case_id}/queries/preview")
async def preview(case_id: uuid.UUID, body: PreviewIn, session: Session, deps: Deps) -> PreviewOut:
    """Shodan: free `host/count` with facets — what the search would return, before a credit.
    Censys/urlscan have no free count: the preview only parses and returns the canonical render
    (no network call, nothing spent); the run itself spends one probe."""
    if await session.get(Case, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        query, literals = _parsed(body)
        resolved = await resolve(query, session, case_id)
        rendered = render(resolved, query.source, same_service=query.same_service)
    except NativeQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except QueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if query.source == "shodan":
        check_facets(query.facets)
        client = _shodan(deps)
        if client is None:
            raise HTTPException(
                status_code=422, detail="Shodan is not configured (missing API key?)"
            )
        try:
            stats = await client.count_stats([list(r) for r in resolved], query.facets)
        except ShodanError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
    else:
        stats = {"query": rendered, "total": None, "facets": {}}
    total = stats["total"]
    await record_audit(
        session,
        category="query",
        action="preview",
        case_id=case_id,
        payload={
            "source": query.source,
            "query": rendered,
            "total": total,
            "literals": literals,
        },
    )
    await session.commit()
    if query.source != "shodan":
        allowed, reason = (
            False,
            (
                f"{query.source} has no free count: a run spends one probe "
                + (
                    "(1 credit, needs confirm_credits)"
                    if query.source == "censys"
                    else "(1 Modat search of the month, 10 hosts at most)"
                    if query.source == "modat"
                    else "(1 Netlas count, then 1 search within one page)"
                    if query.source == "netlas"
                    else "(1 ZoomEye point, then 1 point per result within one page of 100)"
                    if query.source == "zoomeye"
                    else "(1 daily search)"
                )
                + "; the preview above is the canonical render of your query."
            ),
        )
    elif not total:
        allowed, reason = False, "No host matches: nothing to search."
    elif total > QUERY_SEARCH_LIMIT:
        allowed, reason = (
            False,
            (f"{total} hosts is more than one page ({QUERY_SEARCH_LIMIT}): add a constraint."),
        )
    else:
        allowed, reason = True, f"{total} hosts fit in one page: the search costs 1 credit."
    return PreviewOut(
        query=rendered, total=total, facets=stats["facets"], search_allowed=allowed, reason=reason
    )


@router.post("/cases/{case_id}/queries/search", status_code=status.HTTP_202_ACCEPTED)
async def search(
    case_id: uuid.UUID, body: SearchIn, request: Request, session: Session, deps: Deps
) -> RunOut:
    try:
        query, literals = _parsed(body)
        run = await create_query_run(
            session,
            case_id=case_id,
            query=query,
            anchor_entity_id=body.anchor_entity_id,
            available=deps.source_enabled,
            max_api_credits=body.max_api_credits,
            credits_confirmed=body.confirm_credits,
            literals=literals,
        )
    except NativeQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except RunError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await request.app.state.run_dispatcher.dispatch(run.id)
    return RunOut.model_validate(run)
