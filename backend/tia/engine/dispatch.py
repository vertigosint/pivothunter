"""Hand a queued run to an executor: the arq worker in the stack, inline in tests/dev."""

from __future__ import annotations

import asyncio
import uuid
from typing import Protocol

from arq import ArqRedis, create_pool
from arq.connections import RedisSettings

from tia.engine.runs import RunExecutor


class RunDispatcher(Protocol):
    async def dispatch(self, run_id: uuid.UUID) -> None: ...


class ArqDispatcher:
    """Enqueue `execute_run` on the arq worker.

    Each dispatch gets its own job id: arq silently drops a job whose id it has already seen
    (results are kept for an hour), which made a resumed run never execute (found live,
    2026-10-31). Running a run twice is prevented by `execute_run`'s atomic queued→running
    claim, not by the job id."""

    def __init__(self, redis_url: str) -> None:
        self._settings = RedisSettings.from_dsn(redis_url)
        self._pool: ArqRedis | None = None

    async def dispatch(self, run_id: uuid.UUID) -> None:
        if self._pool is None:
            self._pool = await create_pool(self._settings)
        job = await self._pool.enqueue_job(
            "execute_run", str(run_id), _job_id=f"run:{run_id}:{uuid.uuid4().hex[:12]}"
        )
        if job is None:  # arq refused it (duplicate id): never lose a run silently
            raise RuntimeError(f"run {run_id} could not be queued")

    async def aclose(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()


class InlineDispatcher:
    """Run in the API process (tests, dev without a worker). Keeps task references alive."""

    def __init__(self, executor: RunExecutor) -> None:
        self._executor = executor
        self.tasks: set[asyncio.Task[object]] = set()

    async def dispatch(self, run_id: uuid.UUID) -> None:
        task: asyncio.Task[object] = asyncio.create_task(self._executor(run_id))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
