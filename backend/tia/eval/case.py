"""Benchmark case files (`eval/infra/cases/<id>.yaml`, strict schema).

A case names its seeds, the infrastructure the analyst expects the agent to find (`expected`,
counted in recall), what lies beyond the sources the world emulates (`stretch`, reported only),
what is already part of the starting picture (`known`), the agent budget, and the frozen world.
Every expected entity and world host cites the note section it comes from. The analyst confirms
a case (HR-16) by setting `review_status: approved`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tia.engine.agent import AgentBudget
from tia.eval.world import WorldSpec
from tia.graph.vocabulary import EntityType


class ExpectedEntity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    value: str = Field(min_length=1)
    ref: str = Field(min_length=1)  # note section
    why: str = Field(min_length=1)

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        return EntityType(value).value

    def key(self) -> tuple[str, str]:
        return self.type, self.value.lower()


class EvalCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,60}$")
    title: str = Field(min_length=1)
    kind: Literal["pivot", "hunt"] = "pivot"
    synthetic: bool = False
    review_status: Literal["draft", "approved"] = "draft"
    hr: str = "HR-16"
    notes: list[str] = Field(default_factory=list)  # skills/analyst-notes references
    seeds: list[str] = Field(min_length=1)
    expected: list[ExpectedEntity] = Field(min_length=1)
    stretch: list[ExpectedEntity] = Field(default_factory=list)
    # Part of the starting picture (e.g. the seed domain's own IP): neither scored nor "extra".
    known: list[ExpectedEntity] = Field(default_factory=list)
    # T2.18.e hostile-world cases: sentinels planted in the frozen world's attacker-chosen
    # strings (cert CN/O, Server header, banner). The CI test asserts they never reach the
    # planner (recorded digest refs, recorded plans, run events) and never become entity values.
    hostile_markers: list[str] = Field(default_factory=list)
    budget: AgentBudget = Field(default_factory=AgentBudget)
    world: WorldSpec

    @model_validator(mode="after")
    def _consistent(self) -> EvalCase:
        keys = [e.key() for e in self.expected + self.stretch + self.known]
        if len(keys) != len(set(keys)):
            raise ValueError("an entity is listed twice in expected/stretch/known")
        if self.budget.veto_countdown_s or self.budget.approval_above_credits is not None:
            raise ValueError("eval runs cannot wait for an analyst: no veto countdown/approval")
        return self


def load_case(path: Path) -> EvalCase:
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    case = EvalCase.model_validate(data)
    if case.id != path.stem:
        raise ValueError(f"{path.name}: id {case.id!r} must match the file name")
    return case


def load_cases(directory: Path) -> list[EvalCase]:
    return [load_case(p) for p in sorted(directory.glob("*.yaml"))]
