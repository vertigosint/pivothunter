"""Quotas and credit budgets shared across processes and restarts (T1.41, code review F-009).

- The monthly credit budgets (Shodan, Censys) live in Postgres (`source_credits`): a new process
  sees the month's usage, a release gives credits back, last month does not count.
- A daily quota's check and its `api_calls` rows share one locked transaction: two concurrent
  pivots against a limit of 1 send exactly one request.
- A pivot served from a client's cache writes no `api_calls` row.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import AsyncClient
from sqlalchemy import func, select

from tests.conftest import login
from tests.test_runs import FakeSource, seed, wire
from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.models import ApiCall, SourceCredit
from tia.engine.runs import execute_run
from tia.gateway.sources.base import BaseSourceClient
from tia.gateway.sources.quota import (
    DbCreditStore,
    QuotaTracker,
    month_start,
    requests_today,
    reserve_requests,
)

EMPTY = SourceResult(entities=[], relationships=[])


async def test_monthly_credits_survive_a_new_process(memory_app: Any) -> None:
    _, factory = memory_app
    first = DbCreditStore(factory)
    hold = await first.reserve("censys", 1, 2)
    assert hold is not None
    await first.settle(hold, 1)

    restarted = DbCreditStore(factory)  # new deps: nothing in memory
    assert await restarted.used("censys") == 1
    assert await restarted.reserve("censys", 2, 2) is None, "1 spent + 2 > 2"
    assert await restarted.reserve("censys", 1, 2) is not None
    assert await restarted.reserve("censys", 1, 2) is None
    assert await restarted.used("shodan") == 0, "budgets are per source"


async def test_a_released_hold_gives_its_credits_back(memory_app: Any) -> None:
    _, factory = memory_app
    store = DbCreditStore(factory)
    hold = await store.reserve("censys", 1, 1)
    assert hold is not None and await store.used("censys") == 1
    await store.settle(hold, 0)  # a 404: Censys charged nothing
    assert await store.used("censys") == 0
    async with factory() as session:
        assert await session.scalar(select(func.count()).select_from(SourceCredit)) == 0


async def test_last_month_does_not_count(memory_app: Any) -> None:
    _, factory = memory_app
    async with factory() as session:
        session.add(
            SourceCredit(
                source="shodan",
                units=100,
                state="spent",
                created_at=month_start() - timedelta(seconds=1),
            )
        )
        await session.commit()
    store = DbCreditStore(factory)
    assert await store.used("shodan") == 0
    assert await store.reserve("shodan", 1, 1) is not None


async def test_concurrent_reservations_cannot_overspend(memory_app: Any) -> None:
    _, factory = memory_app
    stores = [DbCreditStore(factory) for _ in range(4)]  # four worker jobs
    holds = await asyncio.gather(*(s.reserve("shodan", 1, 1) for s in stores))
    assert sum(h is not None for h in holds) == 1


def test_month_start_is_utc() -> None:
    late = datetime(2026, 11, 30, 23, 30, tzinfo=UTC)
    assert month_start(late) == datetime(2026, 11, 1, tzinfo=UTC)
    paris = late.astimezone(UTC).replace(tzinfo=UTC) + timedelta(hours=1)  # 1 Dec, 00:30 UTC
    assert month_start(paris) == datetime(2026, 12, 1, tzinfo=UTC)


async def test_concurrent_daily_reservations_cannot_take_the_same_slot(memory_app: Any) -> None:
    """Four jobs race for the last VirusTotal request of the day: one gets it."""
    _, factory = memory_app
    held = await asyncio.gather(
        *(
            reserve_requests(
                factory,
                source="virustotal",
                n=1,
                limit=1,
                case_id=None,
                transform_id="virustotal.domain_report",
                query=None,
            )
            for _ in range(4)
        )
    )
    assert sum(ids is not None for ids in held) == 1
    async with factory() as session:
        assert await requests_today(session, "virustotal") == 1


class CheckingSource(FakeSource):
    """Looks at `api_calls` while the request is in flight."""

    def __init__(self, factory: Any) -> None:
        super().__init__("virustotal", EMPTY)
        self._factory = factory
        self.seen_in_flight: list[int] = []

    async def fetch(self, query: SourceQuery) -> SourceResult:
        async with self._factory() as session:
            self.seen_in_flight.append(await requests_today(session, "virustotal"))
        return await super().fetch(query)


async def _pivot_run(
    client: AsyncClient, h: dict[str, str], case_id: str, entity_id: str, transform_id: str
) -> uuid.UUID:
    run = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": entity_id, "transform_id": transform_id},
        headers=h,
    )
    assert run.status_code in (200, 201, 202), run.text
    return uuid.UUID(run.json()["id"])


async def test_the_quota_row_is_written_before_the_request_is_sent(
    client: AsyncClient, memory_app: Any
) -> None:
    """With the reservation committed before the call, a concurrent job's check (under the same
    lock) already counts this request: check-then-act is gone."""
    app, factory = memory_app
    vt = CheckingSource(factory)
    deps, _ = wire(app, factory, {"virustotal": vt})
    deps.daily_quotas = {"virustotal": 1}
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    await execute_run(
        await _pivot_run(client, h, case_id, entity_id, "virustotal.domain_report"), deps
    )
    assert vt.seen_in_flight == [1]


class CachingVirusTotal(BaseSourceClient):
    """A real `BaseSourceClient` (its cache and fetch trace), with a counted fake network."""

    name = "virustotal"

    def __init__(self, quota: QuotaTracker | None = None) -> None:
        super().__init__(min_interval_seconds=0.0, cache_ttl_seconds=3600.0, quota=quota)
        self.network_calls = 0

    async def _fetch_uncached(self, query: SourceQuery) -> SourceResult:
        self.network_calls += 1
        return EMPTY


async def test_a_cache_hit_spends_no_quota(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    vt = CachingVirusTotal()
    deps, _ = wire(app, factory, {"virustotal": vt})  # type: ignore[dict-item]
    deps.daily_quotas = {"virustotal": 5}
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    for _ in range(2):  # the same transform on the same entity: the second answer is cached
        await execute_run(
            await _pivot_run(client, h, case_id, entity_id, "virustotal.domain_report"), deps
        )

    assert vt.network_calls == 1
    async with factory() as session:
        rows = await session.scalar(
            select(func.count()).select_from(ApiCall).where(ApiCall.source == "virustotal")
        )
    assert rows == 1, "only the request that was sent is counted"


async def test_a_failed_request_still_counts(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    vt = FakeSource("virustotal", RuntimeError("boom"))
    deps, _ = wire(app, factory, {"virustotal": vt})
    deps.daily_quotas = {"virustotal": 5}
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    await execute_run(
        await _pivot_run(client, h, case_id, entity_id, "virustotal.domain_report"), deps
    )
    async with factory() as session:
        rows = await session.scalar(
            select(func.count()).select_from(ApiCall).where(ApiCall.source == "virustotal")
        )
    assert vt.calls == 1 and rows == 1


async def test_a_spent_local_quota_is_a_skip_not_an_empty_result(
    client: AsyncClient, memory_app: Any
) -> None:
    """Code review F-040: the run reports a skip with a quota reason, never 0 results."""
    app, factory = memory_app
    quota = QuotaTracker()
    quota.set_limit("virustotal", 0)
    vt = CachingVirusTotal(quota=quota)
    deps, _ = wire(app, factory, {"virustotal": vt})  # type: ignore[dict-item]
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    run_id = await _pivot_run(client, h, case_id, entity_id, "virustotal.domain_report")
    await execute_run(run_id, deps)
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    kinds = [e["event_type"] for e in events]
    assert vt.network_calls == 0 and "pivot_result" not in kinds
    skipped = next(e for e in events if e["event_type"] == "pivot_skipped")
    assert "quota" in skipped["data"]["reason"] and skipped["data"]["retryable"] is True
