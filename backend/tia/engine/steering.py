"""Analyst steering of a running agent (T1.20, spec §6.4.1).

Commands are append-only rows (`run_steering`): the API validates and records them, and the
worker folds them into a `SteeringState` at each checkpoint (before each wave and each step,
and while a planned pivot waits out its veto window). Folding in order means the latest command
wins (pin then unpin = not pinned) and nothing is lost if the API and the worker act at once.

Trust: commands come from the authenticated analyst (session + CSRF). Hints are the only free
text and reach the planner as trusted guidance, outside the DATA block; they are length-capped.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tia.db.models import RunSteering

Action = Literal[
    "pause", "resume", "veto", "approve", "pin", "unpin", "exclude", "include", "hint", "budget"
]
MAX_HINT_CHARS = 1000
MAX_HINTS_IN_PROMPT = 5
EXCLUDED_VALUE_MAX = 500

# Fields of `AgentBudget` the analyst may change mid-run (all of them, re-validated on merge).
BUDGET_FIELDS = frozenset(
    {
        "max_waves",
        "max_steps_per_wave",
        "max_api_credits",
        "max_llm_cost_usd",
        "max_nodes",
        "veto_countdown_s",
        "approval_above_credits",
    }
)


class SteeringCommand(BaseModel):
    """One analyst control. Which fields are required depends on the action."""

    model_config = ConfigDict(extra="forbid")

    action: Action
    step: str | None = Field(default=None, pattern=r"^W\d{1,3}S\d{1,3}$")
    entity_id: uuid.UUID | None = None
    value: str | None = Field(default=None, min_length=1, max_length=EXCLUDED_VALUE_MAX)
    text: str | None = Field(default=None, min_length=1, max_length=MAX_HINT_CHARS)
    budget: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _fields_match_action(self) -> SteeringCommand:
        need: dict[str, tuple[str, ...]] = {
            "veto": ("step",),
            "approve": ("step",),
            "pin": ("entity_id",),
            "unpin": ("entity_id",),
            "hint": ("text",),
            "budget": ("budget",),
        }
        for name in need.get(self.action, ()):
            if getattr(self, name) is None:
                raise ValueError(f"`{self.action}` needs `{name}`")
        if self.action in ("exclude", "include") and (self.entity_id is None) == (
            self.value is None
        ):
            raise ValueError(f"`{self.action}` needs exactly one of `entity_id` or `value`")
        if self.budget is not None:
            unknown = set(self.budget) - BUDGET_FIELDS
            if unknown:
                raise ValueError(f"unknown budget field(s): {', '.join(sorted(unknown))}")
        if self.text is not None and any(ord(c) < 32 and c not in "\n\t" for c in self.text):
            raise ValueError("control characters are not allowed in a hint")
        return self

    def payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True, exclude={"action"})


@dataclass
class SteeringState:
    pause_requested: bool = False
    vetoed: set[str] = field(default_factory=set)
    approved: set[str] = field(default_factory=set)
    pinned: set[str] = field(default_factory=set)  # entity ids
    excluded_ids: set[str] = field(default_factory=set)
    excluded_values: set[str] = field(default_factory=set)  # lower-cased
    hints: list[str] = field(default_factory=list)
    budget: dict[str, Any] = field(default_factory=dict)
    count: int = 0

    def is_excluded(self, entity_id: str, value: str) -> bool:
        return entity_id in self.excluded_ids or value.strip().lower() in self.excluded_values

    def recent_hints(self) -> list[str]:
        return self.hints[-MAX_HINTS_IN_PROMPT:]

    def guidance(self) -> str:
        """Fingerprint of what shapes a plan. A plan made under another one is out of date:
        the agent re-plans instead of resuming it (T2.17.c)."""
        shaping = (
            sorted(self.pinned),
            sorted(self.excluded_ids),
            sorted(self.excluded_values),
            self.hints,
        )
        return hashlib.sha256(repr(shaping).encode()).hexdigest()

    def summary(self) -> dict[str, Any]:
        """Compact view for events and the UI."""
        return {
            "pinned": sorted(self.pinned),
            "excluded_ids": sorted(self.excluded_ids),
            "excluded_values": sorted(self.excluded_values),
            "hints": self.recent_hints(),
            "budget": dict(self.budget),
            "pause_requested": self.pause_requested,
        }


def fold(rows: list[tuple[str, dict[str, Any]]]) -> SteeringState:
    state = SteeringState(count=len(rows))
    for action, payload in rows:
        if action == "pause":
            state.pause_requested = True
        elif action == "resume":
            state.pause_requested = False
        elif action == "veto":
            state.vetoed.add(str(payload["step"]))
            state.approved.discard(str(payload["step"]))
        elif action == "approve":
            if str(payload["step"]) not in state.vetoed:  # a veto is final
                state.approved.add(str(payload["step"]))
        elif action == "pin":
            state.pinned.add(str(payload["entity_id"]))
        elif action == "unpin":
            state.pinned.discard(str(payload["entity_id"]))
        elif action in ("exclude", "include"):
            target, key = (
                (state.excluded_ids, str(payload["entity_id"]))
                if "entity_id" in payload
                else (state.excluded_values, str(payload["value"]).strip().lower())
            )
            (target.add if action == "exclude" else target.discard)(key)
        elif action == "hint":
            state.hints.append(str(payload["text"]))
        elif action == "budget":
            state.budget.update(payload.get("budget") or {})
    return state


SessionFactory = async_sessionmaker[AsyncSession] | Callable[[], Any]


async def load_steering(factory: SessionFactory, run_id: uuid.UUID) -> SteeringState:
    async with factory() as session:
        rows = await session.execute(
            select(RunSteering.action, RunSteering.payload)
            .where(RunSteering.run_id == run_id)
            .order_by(RunSteering.created_at, RunSteering.id)
        )
        return fold([(a, dict(p or {})) for a, p in rows.all()])


def hints_block(state: SteeringState) -> str:
    hints = state.recent_hints()
    if not hints:
        return "(no analyst guidance)"
    return "\n".join(f"- {h.strip()}" for h in hints)
