"""The analyst's tuning of trend snapshots, read from `config/trends.yaml` (T1.38, ADR-0013).

(ANALYST TUNING) review queue #58. One strict schema: an unknown key is refused, so a typo can
never silently raise the spend. Facets must be in the Shodan client's live-checked `FACETS`, and
baseline queries are rendered through the client's own validators at load.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tia.config.settings import REPO_ROOT
from tia.gateway.sources.shodan.client import FACETS, render_query

CONFIG_PATH = REPO_ROOT / "config" / "trends.yaml"
MAX_FACETS = 5  # Shodan's limit per call (`render_facets`)


def _check_facets(names: list[str]) -> list[str]:
    if not 0 < len(names) <= MAX_FACETS or len(set(names)) != len(names):
        raise ValueError(f"1 to {MAX_FACETS} distinct facets")
    unknown = sorted(set(names) - FACETS)
    if unknown:
        raise ValueError(f"facets not in the Shodan allowlist: {unknown}")
    return names


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    query: list[tuple[str, str, str]]
    facets: list[str]

    @field_validator("facets")
    @classmethod
    def _facets(cls, value: list[str]) -> list[str]:
        return _check_facets(value)

    @model_validator(mode="after")
    def _renders(self) -> Baseline:
        render_query([list(clause) for clause in self.query])  # raises ValueError
        return self


class TrendsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    facets: list[str]
    top_values: int = Field(default=20, ge=1, le=100)
    baselines: list[Baseline] = Field(default_factory=list)
    shodan_search_credits: int = Field(default=10, ge=0, le=100)
    search_max_total: int = Field(default=100, ge=1, le=100)  # one page, never more
    ipdb_per_snapshot: int = Field(default=500, ge=0, le=1000)
    max_ips: int = Field(default=1000, ge=1, le=5000)
    metadata_cache_days: int = Field(default=7, ge=1, le=90)

    @field_validator("facets")
    @classmethod
    def _facets(cls, value: list[str]) -> list[str]:
        return _check_facets(value)

    @model_validator(mode="after")
    def _one_baseline_per_facet(self) -> TrendsConfig:
        seen: set[str] = set()
        for baseline in self.baselines:
            overlap = seen & set(baseline.facets)
            if overlap:
                raise ValueError(f"facets with two baselines: {sorted(overlap)}")
            seen |= set(baseline.facets)
        return self

    def baseline_for(self, facet: str) -> Baseline | None:
        return next((b for b in self.baselines if facet in b.facets), None)


def load_trends_config(path: Path = CONFIG_PATH) -> TrendsConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return TrendsConfig.model_validate(raw)


@lru_cache(maxsize=1)
def default_trends_config() -> TrendsConfig:
    return load_trends_config()
