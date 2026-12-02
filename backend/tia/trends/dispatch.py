"""Hand a queued trend snapshot to an executor: the arq worker in the stack, inline in tests/dev.

Same pattern as `tia.engine.dispatch` for runs: each dispatch gets its own job id (arq drops a
job id it has already seen), and running twice is prevented by the atomic queued -> running
claim in `execute_snapshot`, not by the job id.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from typing import Protocol

from arq import ArqRedis, create_pool
from arq.connections import RedisSettings

JOB_NAME = "execute_trend_snapshot"


class SnapshotDispatcher(Protocol):
    async def dispatch(self, snapshot_id: uuid.UUID) -> None: ...


class ArqSnapshotDispatcher:
    def __init__(self, redis_url: str) -> None:
        self._settings = RedisSettings.from_dsn(redis_url)
        self._pool: ArqRedis | None = None

    async def dispatch(self, snapshot_id: uuid.UUID) -> None:
        if self._pool is None:
            self._pool = await create_pool(self._settings)
        job = await self._pool.enqueue_job(
            JOB_NAME,
            str(snapshot_id),
            _job_id=f"trend:{snapshot_id}:{uuid.uuid4().hex[:12]}",
        )
        if job is None:
            raise RuntimeError(f"snapshot {snapshot_id} could not be queued")

    async def aclose(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()


class InlineSnapshotDispatcher:
    """Run in the API process (tests, dev without a worker). Keeps task references alive."""

    def __init__(self, executor: Callable[[uuid.UUID], Awaitable[object]]) -> None:
        self._executor = executor
        self.tasks: set[asyncio.Task[object]] = set()

    async def dispatch(self, snapshot_id: uuid.UUID) -> None:
        task: asyncio.Task[object] = asyncio.ensure_future(self._executor(snapshot_id))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
