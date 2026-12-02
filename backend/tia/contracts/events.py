from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RunEventType(StrEnum):
    WAVE_STARTED = "wave_started"
    HYPOTHESIS_UPDATED = "hypothesis_updated"
    PIVOT_PLANNED = "pivot_planned"
    PIVOT_EXECUTING = "pivot_executing"
    PIVOT_RESULT = "pivot_result"
    PIVOT_SKIPPED = "pivot_skipped"
    SKILL_CONSULTED = "skill_consulted"
    INJECTION_FLAGGED = "injection_flagged"
    BUDGET_UPDATE = "budget_update"
    ASSESSMENT_WRITTEN = "assessment_written"
    RUN_PAUSED = "run_paused"
    RUN_COMPLETED = "run_completed"


class RunEventPayload(BaseModel):
    """Typed run stream event (spec §6.4.1)."""

    run_id: str
    seq: int
    event_type: RunEventType
    data: dict[str, Any] = Field(default_factory=dict)
