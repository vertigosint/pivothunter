"""Quota and credit budgets per source.

Two stores keep a paid source's monthly credit budget (Shodan query credits, Censys credits)
behind one async interface, `CreditStore`: reserve before the call, settle after it with what
the provider really charged.

- `QuotaTracker` counts in this process's memory: unit tests, and a client built with no store.
- `DbCreditStore` (code review F-009) counts in Postgres (`source_credits`), per UTC month, under
  `tia.db.locks.spend_lock`, so the API, the worker's jobs and restarts share one budget. The
  engine, the API and the CLI build their clients with it (`build_source_clients`).

Daily request quotas (VirusTotal, urlscan, ip-db.com, Modat, Netlas) count `api_calls` rows since
00:00 UTC. `reserve_requests` checks and writes those rows in one locked transaction before the
request is sent, so concurrent jobs cannot both pass the last slot (F-009); `release_requests`
deletes them when nothing was sent (a cache hit).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tia.db.locks import spend_lock
from tia.db.models import ApiCall, SourceCredit


@dataclass(frozen=True)
class QuotaStatus:
    """A key's tightest request window as its provider reports it (VirusTotal, Modat): read by
    `tia.engine.steps` before a counted call, through a client's `quota_status()`."""

    window: str  # hourly | daily | monthly
    used: int
    allowed: int

    @property
    def remaining(self) -> int:
        return max(0, self.allowed - self.used)


@dataclass(frozen=True)
class CreditHold:
    """Credits set aside for one call; `settle` turns them into what the call really cost."""

    source: str
    units: int
    row_id: uuid.UUID | None = None


class CreditStore(Protocol):
    async def reserve(self, source: str, units: int, limit: int | None) -> CreditHold | None:
        """Hold `units` credits, or None when they would exceed `limit` this month."""
        ...

    async def settle(self, hold: CreditHold, spent: int) -> None:
        """Record what the call cost (0 releases the hold)."""
        ...


def month_start(now: datetime | None = None) -> datetime:
    """00:00 UTC on the first day of the current month: the monthly budgets' window."""
    now = now or datetime.now(UTC)
    return now.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)


class QuotaTracker:
    """In-memory counter (one process, no month window): tests and stand-alone clients."""

    def __init__(self) -> None:
        self._used: dict[str, int] = {}
        self._limits: dict[str, int | None] = {}

    def set_limit(self, source: str, limit: int | None) -> None:
        self._limits[source] = limit

    def used(self, source: str) -> int:
        return self._used.get(source, 0)

    def record(self, source: str, units: int = 1) -> None:
        if units < 1:
            return
        self._used[source] = self.used(source) + units

    def remaining(self, source: str) -> int | None:
        limit = self._limits.get(source)
        if limit is None:
            return None
        return max(0, limit - self.used(source))

    def would_exceed(self, source: str, units: int = 1) -> bool:
        limit = self._limits.get(source)
        if limit is None:
            return False
        return self.used(source) + units > limit

    async def reserve(self, source: str, units: int, limit: int | None) -> CreditHold | None:
        if limit is None:
            limit = self._limits.get(source)
        if limit is not None and self.used(source) + units > limit:
            return None
        self.record(source, units)
        return CreditHold(source, units)

    async def settle(self, hold: CreditHold, spent: int) -> None:
        self._used[hold.source] = max(0, self.used(hold.source) - hold.units + max(0, spent))


class DbCreditStore:
    """Monthly credit budgets in Postgres, shared by every process (code review F-009)."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    async def reserve(self, source: str, units: int, limit: int | None) -> CreditHold | None:
        async with self._factory() as session, spend_lock(session, f"credits:{source}"):
            if limit is not None and await self._used(session, source) + units > limit:
                await session.rollback()
                return None
            row = SourceCredit(
                source=source, units=units, state="reserved", created_at=datetime.now(UTC)
            )
            session.add(row)
            await session.commit()
            return CreditHold(source, units, row.id)

    async def settle(self, hold: CreditHold, spent: int) -> None:
        if hold.row_id is None:
            return
        async with self._factory() as session:
            if spent <= 0:
                await session.execute(delete(SourceCredit).where(SourceCredit.id == hold.row_id))
            else:
                await session.execute(
                    update(SourceCredit)
                    .where(SourceCredit.id == hold.row_id)
                    .values(units=spent, state="spent", settled_at=datetime.now(UTC))
                )
            await session.commit()

    async def used(self, source: str) -> int:
        """Credits spent or held this month (UTC)."""
        async with self._factory() as session:
            return await self._used(session, source)

    @staticmethod
    async def _used(session: AsyncSession, source: str) -> int:
        total = await session.scalar(
            select(func.coalesce(func.sum(SourceCredit.units), 0)).where(
                SourceCredit.source == source, SourceCredit.created_at >= month_start()
            )
        )
        return int(total or 0)


def day_start(now: datetime | None = None) -> datetime:
    """00:00 UTC today: the daily quotas' window (VirusTotal resets its quota then)."""
    now = now or datetime.now(UTC)
    return now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)


async def requests_today(session: AsyncSession, source: str) -> int:
    """Requests `api_calls` holds for `source` since 00:00 UTC (sent, or reserved to be sent)."""
    used = await session.scalar(
        select(func.count())
        .select_from(ApiCall)
        .where(ApiCall.source == source, ApiCall.created_at >= day_start())
    )
    return int(used or 0)


async def reserve_requests(
    factory: async_sessionmaker[AsyncSession],
    *,
    source: str,
    n: int,
    limit: int | None,
    case_id: uuid.UUID | None,
    transform_id: str | None,
    query: str | None,
) -> list[uuid.UUID] | None:
    """Write the `n` rows of a request about to be sent, or None when the daily `limit` has no
    room for them. Check and write share one locked transaction (code review F-009)."""
    async with factory() as session, spend_lock(session, f"daily:{source}"):
        if limit is not None and await requests_today(session, source) + n > limit:
            await session.rollback()
            return None
        now = datetime.now(UTC)
        rows = [
            ApiCall(
                id=uuid.uuid4(),
                case_id=case_id,
                source=source,
                transform_id=transform_id,
                query=query,
                created_at=now,
            )
            for _ in range(n)
        ]
        session.add_all(rows)
        ids = [row.id for row in rows]
        await session.commit()
    return ids


async def release_requests(factory: async_sessionmaker[AsyncSession], ids: list[uuid.UUID]) -> None:
    """Delete reserved rows of a request that was never sent (served from the cache)."""
    if not ids:
        return
    async with factory() as session:
        await session.execute(delete(ApiCall).where(ApiCall.id.in_(ids)))
        await session.commit()
