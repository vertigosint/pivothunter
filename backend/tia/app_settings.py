"""Analyst preferences edited in the Settings UI (T1.27), stored in the `settings` table.

Only two keys, both validated on write and on read (a bad row falls back to the defaults):
- `run_defaults`: the budgets the Agent and Playbook panels start from. Every run still sends its
  own budget, validated by `AgentBudget` / `PlaybookBudget`, so these are only starting values.
- `llm_routing`: the preferred `provider/model` per task. The router tries it first, then the
  configured chain (`config/models.yaml`); the egress policy and budgets still apply.

Secrets never go here (spec §8.3): API keys stay in the secret store and the UI never sees them.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import structlog
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Setting
from tia.engine.agent import AgentBudget
from tia.engine.playbook import PlaybookBudget

log = structlog.get_logger(__name__)

RUN_DEFAULTS = "run_defaults"
LLM_ROUTING = "llm_routing"


class RunDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: AgentBudget = AgentBudget()
    playbook: PlaybookBudget = PlaybookBudget()


async def _read(session: AsyncSession, key: str) -> dict[str, Any] | None:
    row = await session.scalar(select(Setting).where(Setting.key == key))
    return dict(row.value) if row is not None and isinstance(row.value, dict) else None


async def _write(session: AsyncSession, key: str, value: dict[str, Any]) -> None:
    row = await session.scalar(select(Setting).where(Setting.key == key))
    if row is None:
        session.add(Setting(key=key, value=value, is_secret=False))
    else:
        row.value = value


async def get_run_defaults(session: AsyncSession) -> RunDefaults:
    raw = await _read(session, RUN_DEFAULTS)
    if raw is None:
        return RunDefaults()
    try:
        return RunDefaults.model_validate(raw)
    except ValidationError:
        log.warning("settings.invalid_row", key=RUN_DEFAULTS)
        return RunDefaults()


async def set_run_defaults(session: AsyncSession, value: RunDefaults) -> None:
    await _write(session, RUN_DEFAULTS, value.model_dump(mode="json"))


def clean_routing(
    raw: Mapping[str, Any], tasks: Mapping[str, list[str]], models: list[str]
) -> dict[str, str]:
    """Keep only known tasks mapped to a catalog model (`provider/model`)."""
    known = set(models)
    return {
        str(task): str(ref)
        for task, ref in raw.items()
        if task in tasks and isinstance(ref, str) and ref in known
    }


async def get_llm_routing(session: AsyncSession) -> dict[str, str]:
    raw = await _read(session, LLM_ROUTING)
    return {str(k): str(v) for k, v in (raw or {}).items() if isinstance(v, str)}


async def set_llm_routing(session: AsyncSession, value: dict[str, str]) -> None:
    await _write(session, LLM_ROUTING, value)


def routing_preferences(
    session_factory: Callable[[], AsyncSession],
) -> Callable[[], Awaitable[dict[str, str]]]:
    """The router's `preferences` callable: one short read per LLM call (a few rows at most)."""

    async def load() -> dict[str, str]:
        async with session_factory() as session:
            return await get_llm_routing(session)

    return load
