import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import User
from tia.db.session import get_db_session

router = APIRouter(prefix="/api/v1", tags=["api"])


@router.get("/session")
async def session_probe(
    request: Request, db: AsyncSession = Depends(get_db_session)
) -> dict[str, str | None]:
    """Protected route for auth middleware tests; also tells the UI who is signed in (T2.13.e:
    the Users page is admin-only). Token-mode sessions have no user."""
    raw = getattr(request.state, "user_id", None)
    username: str | None = None
    role: str | None = None
    if raw is not None:
        user = await db.get(User, uuid.UUID(str(raw)))
        if user is not None:
            username, role = user.username, user.role
    return {"status": "authenticated", "username": username, "role": role}
