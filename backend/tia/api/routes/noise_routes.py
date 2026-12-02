"""MISP warning lists status (T1.47, ADR-0014): which commit is served, when GitHub was last
checked, and an admin's "check now". No route takes or returns a case value."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.users_routes import require_admin
from tia.audit.writer import record_audit
from tia.db.models import User
from tia.db.session import get_db_session
from tia.engine.noise.filter import repo_warninglist_feed

router = APIRouter(prefix="/api/v1/noise", tags=["noise"])


@router.get("/warninglists")
async def warninglists_status() -> dict[str, Any]:
    """What this API process serves. It reloads the shared cache first, so a refresh the worker
    made shows at once."""
    feed = repo_warninglist_feed()
    feed.load_cache()
    return feed.status()


@router.post("/warninglists/refresh")
async def refresh_warninglists(
    session: Annotated[AsyncSession, Depends(get_db_session)],
    _admin: Annotated[User, Depends(require_admin)],
) -> dict[str, Any]:
    """Check GitHub now (admin; at most once a minute). Downloads only a new commit's lists."""
    status = await repo_warninglist_feed().refresh(force=True)
    await record_audit(
        session,
        category="noise",
        action="warninglists_refresh",
        payload={"state": status["state"], "commit": status["commit"], "error": status["error"]},
    )
    await session.commit()
    return status
