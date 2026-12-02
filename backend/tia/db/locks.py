"""Serialise a check-then-spend section per key, across processes (code review F-009).

The API and the worker (4 jobs at once) share every quota and credit budget. A budget check
and the row that spends it must therefore run under one lock:

- in Postgres, a transaction-level advisory lock on the key (`pg_advisory_xact_lock`, released
  at commit or rollback; https://www.postgresql.org/docs/16/functions-admin.html#FUNCTIONS-ADVISORY-LOCKS);
- in this process, an `asyncio.Lock` per key as well, so the in-memory SQLite test database
  (which has no advisory locks) gets the same behaviour.
"""

from __future__ import annotations

import asyncio
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = (
    weakref.WeakKeyDictionary()
)


def _local_lock(key: str) -> asyncio.Lock:
    locks = _LOCKS.setdefault(asyncio.get_running_loop(), {})
    return locks.setdefault(key, asyncio.Lock())


@asynccontextmanager
async def spend_lock(session: AsyncSession, key: str) -> AsyncIterator[None]:
    """Hold the lock for `key` until the caller's transaction ends (commit inside the block)."""
    async with _local_lock(key):
        if session.get_bind().dialect.name == "postgresql":
            # hashtext() maps the key to the lock's integer id; the key is a fixed source name.
            await session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": f"tia:{key}"}
            )
        yield
