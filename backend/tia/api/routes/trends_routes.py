"""Trends case API (T1.38, ADR-0013): a trends case's frameworks, snapshots and dashboard.

All under `/api/v1/cases/{case_id}/trends`, for a case of kind `trends` only (409 otherwise):

- `GET /frameworks`, `PUT /frameworks`: the framework cases it reads (editable; TLP-bound).
- `POST /estimate` (free): frameworks, rules and the worst-case Shodan credits.
- `POST /snapshots`: queue a snapshot. It needs `confirm_credits` when it may search.
- `GET /snapshots`, `GET /snapshots/{id}?framework=`: the list, and one snapshot with its
  dashboard figures (computed on read, indicative), whole or narrowed to one framework case.
- `GET /snapshots/{id}/hosts.csv?framework=`: the hosts table. Cells cannot run as formulas.
- `GET /history?facet=&framework=`: lines across the case's completed snapshots.
- `DELETE /snapshots/{id}`: admin only.

No agent tool reaches these routes. Every third-party string in the answers (facet values, ASN
holder and name) is plain text, and the flagged ones are marked. The UI renders them as text.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.users_routes import require_admin
from tia.audit.context import current_user_id
from tia.audit.writer import record_audit
from tia.cases.kinds import CaseKindError
from tia.db.models import Case, TrendHost, TrendSnapshot, TrendSnapshotHeuristic, User
from tia.db.session import get_db_session
from tia.trends import aggregate
from tia.trends.config import TrendsConfig, default_trends_config
from tia.trends.frameworks import (
    MAX_FRAMEWORKS,
    TrendError,
    framework_options,
    set_frameworks,
    trends_case,
)
from tia.trends.metadata import views
from tia.trends.snapshot import ACTIVE, create_snapshot, estimate

router = APIRouter(prefix="/api/v1/cases/{case_id}/trends", tags=["trends"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Admin = Annotated[User, Depends(require_admin)]
FACET = Literal["asn", "org", "port", "country", "ssl.cert.issuer.cn"]
Framework = Annotated[uuid.UUID | None, Query()]
MAX_SNAPSHOTS_LISTED = 50
HISTORY_SNAPSHOTS = 12


def config() -> TrendsConfig:
    return default_trends_config()


Config = Annotated[TrendsConfig, Depends(config)]


async def _case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    try:
        return await trends_case(session, case_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="Case not found") from None
    except CaseKindError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None


class FrameworksIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_ids: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_FRAMEWORKS)


class SnapshotIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_credits: bool = False


def _snapshot_out(row: TrendSnapshot) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "case_id": str(row.case_id),
        "status": row.status,
        "params": row.params or {},
        "progress": row.progress or {},
        "tlp": row.tlp,
        "credits_used": row.credits_used,
        "ipdb_requests": row.ipdb_requests,
        "created_at": row.created_at.isoformat(),
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    }


async def _get(session: AsyncSession, case: Case, snapshot_id: uuid.UUID) -> TrendSnapshot:
    row = await session.get(TrendSnapshot, snapshot_id)
    if row is None or row.case_id != case.id:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return row


async def _parts(
    session: AsyncSession, snapshot_id: uuid.UUID
) -> tuple[list[TrendSnapshotHeuristic], list[TrendHost]]:
    heuristics = list(
        await session.scalars(
            select(TrendSnapshotHeuristic)
            .where(TrendSnapshotHeuristic.snapshot_id == snapshot_id)
            .order_by(TrendSnapshotHeuristic.created_at)
        )
    )
    hosts = list(
        await session.scalars(select(TrendHost).where(TrendHost.snapshot_id == snapshot_id))
    )
    return heuristics, hosts


def _key(framework: uuid.UUID | None) -> str | None:
    return str(framework) if framework else None


@router.get("/frameworks")
async def get_frameworks(case_id: uuid.UUID, session: Session) -> dict[str, Any]:
    case = await _case(session, case_id)
    return {"tlp": case.tlp, "items": await framework_options(session, case)}


@router.put("/frameworks")
async def put_frameworks(
    case_id: uuid.UUID, body: FrameworksIn, session: Session
) -> dict[str, Any]:
    case = await _case(session, case_id)
    try:
        await set_frameworks(session, case, body.case_ids)
    except TrendError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {"tlp": case.tlp, "items": await framework_options(session, case)}


@router.post("/estimate")
async def estimate_snapshot(case_id: uuid.UUID, session: Session, cfg: Config) -> dict[str, Any]:
    case = await _case(session, case_id)
    return await estimate(session, case, cfg)


@router.post("/snapshots", status_code=status.HTTP_202_ACCEPTED)
async def start_snapshot(
    case_id: uuid.UUID, body: SnapshotIn, request: Request, session: Session, cfg: Config
) -> dict[str, Any]:
    case = await _case(session, case_id)
    try:
        row = await create_snapshot(
            session,
            case,
            cfg,
            credits_confirmed=body.confirm_credits,
            user_id=current_user_id.get(),
        )
    except TrendError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    await request.app.state.snapshot_dispatcher.dispatch(row.id)
    return _snapshot_out(row)


@router.get("/snapshots")
async def list_snapshots(case_id: uuid.UUID, session: Session) -> dict[str, Any]:
    case = await _case(session, case_id)
    rows = await session.scalars(
        select(TrendSnapshot)
        .where(TrendSnapshot.case_id == case.id)
        .order_by(TrendSnapshot.created_at.desc())
        .limit(MAX_SNAPSHOTS_LISTED)
    )
    return {"items": [_snapshot_out(r) for r in rows]}


@router.get("/snapshots/{snapshot_id}")
async def get_snapshot(
    case_id: uuid.UUID, snapshot_id: uuid.UUID, session: Session, framework: Framework = None
) -> dict[str, Any]:
    case = await _case(session, case_id)
    row = await _get(session, case, snapshot_id)
    out = _snapshot_out(row)
    if row.status in ACTIVE:
        return {**out, "dashboard": None}
    heuristics, hosts = await _parts(session, snapshot_id)
    metadata = await views(session, [h.ip for h in hosts])
    return {
        **out,
        "dashboard": aggregate.dashboard(
            heuristics, hosts, metadata, row.baseline or {}, _key(framework)
        ),
    }


@router.get("/snapshots/{snapshot_id}/hosts")
async def get_hosts(
    case_id: uuid.UUID, snapshot_id: uuid.UUID, session: Session, framework: Framework = None
) -> dict[str, Any]:
    case = await _case(session, case_id)
    await _get(session, case, snapshot_id)
    heuristics, hosts = await _parts(session, snapshot_id)
    metadata = await views(session, [h.ip for h in hosts])
    scope = aggregate.narrow(heuristics, _key(framework))
    return {"items": aggregate.host_rows(hosts, scope, metadata)}


@router.get("/snapshots/{snapshot_id}/hosts.csv")
async def export_hosts(
    case_id: uuid.UUID, snapshot_id: uuid.UUID, session: Session, framework: Framework = None
) -> Response:
    case = await _case(session, case_id)
    row = await _get(session, case, snapshot_id)
    heuristics, hosts = await _parts(session, snapshot_id)
    metadata = await views(session, [h.ip for h in hosts])
    rows = aggregate.host_rows(hosts, aggregate.narrow(heuristics, _key(framework)), metadata)
    await record_audit(
        session,
        category="trends",
        action="export_csv",
        case_id=case.id,
        payload={"snapshot_id": str(snapshot_id), "rows": len(rows), "tlp": row.tlp},
    )
    await session.commit()
    return Response(
        content=aggregate.hosts_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="tia-trends-{snapshot_id}.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/history")
async def get_history(
    case_id: uuid.UUID,
    session: Session,
    facet: Annotated[FACET, Query()] = "asn",
    framework: Framework = None,
) -> dict[str, Any]:
    case = await _case(session, case_id)
    snapshots = list(
        await session.scalars(
            select(TrendSnapshot)
            .where(TrendSnapshot.case_id == case.id, TrendSnapshot.status == "completed")
            .order_by(TrendSnapshot.created_at.desc())
            .limit(HISTORY_SNAPSHOTS)
        )
    )
    snapshots.reverse()
    parts = []
    for snap in snapshots:
        heuristics, _ = await _parts(session, snap.id)
        parts.append((str(snap.id), snap.created_at.isoformat(), heuristics))
    return aggregate.history(parts, facet, _key(framework))


@router.delete("/snapshots/{snapshot_id}")
async def delete_snapshot(
    case_id: uuid.UUID, snapshot_id: uuid.UUID, session: Session, admin: Admin
) -> dict[str, str]:
    case = await _case(session, case_id)
    row = await _get(session, case, snapshot_id)
    if row.status in ACTIVE:
        raise HTTPException(
            status_code=409, detail="A queued or running snapshot cannot be deleted."
        )
    await session.execute(delete(TrendHost).where(TrendHost.snapshot_id == snapshot_id))
    await session.execute(
        delete(TrendSnapshotHeuristic).where(TrendSnapshotHeuristic.snapshot_id == snapshot_id)
    )
    await record_audit(
        session,
        category="trends",
        action="snapshot_delete",
        case_id=case.id,
        payload={"snapshot_id": str(snapshot_id)},
        user_id=admin.id,
    )
    await session.delete(row)
    await session.commit()
    return {"status": "deleted"}
