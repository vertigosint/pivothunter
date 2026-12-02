"""Scoring configuration: `config/sources.yaml` (HR-06) and `config/scoring.yaml` (HR-14).

Strict schemas, fail closed: a typo in a rule must stop the service, not silently disable it.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

Reliability = Literal["A", "B", "C", "D", "E", "F"]
RELIABILITY_RANK: dict[str, int] = {letter: rank for rank, letter in enumerate("ABCDEF", 1)}

METRICS = frozenset(
    {
        "strong_links",
        "medium_links",
        "pivot_families",
        "source_groups",
        "noise_members",
        "temporal_coherence",
        "reliability",
    }
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceRating(_Strict):
    reliability: Reliability
    group: str | None = Field(default=None, pattern=r"^[a-z0-9_-]{2,40}$")
    note: str = ""


class SourcesConfig(_Strict):
    sources: dict[str, SourceRating]

    def rating(self, source: str) -> str:
        entry = self.sources.get(source)
        return entry.reliability if entry else "F"

    def group(self, source: str) -> str:
        entry = self.sources.get(source)
        return (entry.group if entry and entry.group else None) or source


class Fanout(_Strict):
    free_ratio: float = Field(ge=0, le=1)
    at_threshold: float = Field(gt=0, le=1)
    beyond: float = Field(gt=0, le=1)
    default_threshold: int = Field(ge=1, le=10_000)


class Temporal(_Strict):
    slack_days: int = Field(ge=0, le=3650)
    decay_days: int = Field(ge=1, le=36500)
    floor: float = Field(gt=0, le=1)


class Corroboration(_Strict):
    single_group: float = Field(gt=0, le=1)
    multi_group: float = Field(gt=0, le=1)


class Bands(_Strict):
    strong: float = Field(gt=0, le=1)
    medium: float = Field(gt=0, le=1)
    # Code review F-019 (analyst 2026-11-22, option A): "strong" also needs this many independent
    # source groups on the link, or a transform prior at least `strong_without_corroboration`;
    # otherwise the link stays "medium" whatever its number. None keeps the number alone.
    strong_min_source_groups: int | None = Field(default=None, ge=1, le=10)
    strong_without_corroboration: Literal["low", "medium", "high"] | None = None

    @model_validator(mode="after")
    def _ordered(self) -> Bands:
        if self.medium >= self.strong:
            raise ValueError("bands.medium must be below bands.strong")
        return self


class Prevalence(_Strict):
    # HR-14, analyst 2026-11-16: a trait counted on more hosts than this is weak like noise.
    count_above: int = Field(ge=1, le=10_000_000)
    factor: float = Field(gt=0, le=1)


class LinkStrength(_Strict):
    prior: dict[Literal["low", "medium", "high"], float]
    relationship_cap: dict[str, float] = Field(default_factory=dict)
    fanout: Fanout
    noise: dict[str, float] = Field(default_factory=dict)
    prevalence: Prevalence | None = None
    temporal: Temporal
    corroboration: Corroboration
    bands: Bands

    @field_validator("prior", "relationship_cap", "noise")
    @classmethod
    def _unit(cls, value: dict[str, float]) -> dict[str, float]:
        for key, factor in value.items():
            if not 0 < factor <= 1:
                raise ValueError(f"{key}: factor must be in (0, 1]")
        return value

    @model_validator(mode="after")
    def _complete(self) -> LinkStrength:
        if set(self.prior) != {"low", "medium", "high"}:
            raise ValueError("prior needs low, medium and high")
        return self


class Credibility(_Strict):
    stale_days: int = Field(ge=1, le=36500)


class Clustering(_Strict):
    min_temporal_factor: float = Field(ge=0, le=1)
    min_size: int = Field(ge=2, le=1000)
    # Links found only by these transforms are scored and shown but never join a cluster (name
    # searches: every certificate naming a domain is not shared infrastructure). HR-14, T1.31.c.
    unclustered_transforms: tuple[str, ...] = ()


Condition = dict[str, float | int | str]


def _check_condition(cond: Condition) -> Condition:
    for key, bound in cond.items():
        prefix, _, metric = key.partition("_")
        if prefix not in {"min", "max"} or metric not in METRICS:
            raise ValueError(f"unknown condition {key!r}")
        if metric == "reliability":
            if bound not in RELIABILITY_RANK:
                raise ValueError(f"{key}: expected a letter A-F")
        elif isinstance(bound, str | bool):
            raise ValueError(f"{key}: expected a number")
    return cond


class ConfidenceLevel(_Strict):
    level: Literal["high", "moderate"]
    all: Condition = Field(default_factory=dict)
    any: list[Condition] = Field(default_factory=list)

    @field_validator("all")
    @classmethod
    def _all(cls, value: Condition) -> Condition:
        return _check_condition(value)

    @field_validator("any")
    @classmethod
    def _any(cls, value: list[Condition]) -> list[Condition]:
        return [_check_condition(c) for c in value]


class Confidence(_Strict):
    levels: list[ConfidenceLevel] = Field(min_length=1)
    pivot_families: dict[str, list[str]] = Field(default_factory=dict)
    # ADR-0008: links derived from other data (a subdomain from the names a source gave) tie a
    # cluster together but are no evidence of their own: left out of the confidence metrics.
    derived_relationships: tuple[str, ...] = ()

    def family(self, relationship_type: str) -> str:
        for name, types in self.pivot_families.items():
            if relationship_type in types:
                return name
        return relationship_type


class ScoringConfig(_Strict):
    link_strength: LinkStrength
    credibility: Credibility
    clustering: Clustering
    confidence: Confidence


class ScoringSettings(_Strict):
    sources: SourcesConfig
    scoring: ScoringConfig


def _load(path: Path) -> object:
    if path.is_symlink():
        raise ValueError(f"{path.name}: symlinks are not allowed")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_scoring_settings(config_dir: Path) -> ScoringSettings:
    try:
        return ScoringSettings(
            sources=SourcesConfig.model_validate(_load(config_dir / "sources.yaml")),
            scoring=ScoringConfig.model_validate(_load(config_dir / "scoring.yaml")),
        )
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        raise ValueError(f"invalid scoring configuration: {exc}") from exc


@lru_cache(maxsize=1)
def default_scoring_settings() -> ScoringSettings:
    from tia.config.settings import REPO_ROOT

    return load_scoring_settings(REPO_ROOT / "config")
