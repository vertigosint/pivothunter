"""The analyst's tuning of code analysis, read from `config/code_analysis.yaml` (T1.32, ADR-0008).

(ANALYST TUNING) HUMAN-REVIEW(HR-41). One strict schema, loaded once, shared by the extraction
checks (back-end ports) and the rules (generic values). Matching is case-insensitive.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from tia.config.settings import REPO_ROOT

CONFIG_PATH = REPO_ROOT / "config" / "code_analysis.yaml"


class GenericConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    server_prefixes: list[str] = Field(default_factory=list)
    values: list[str] = Field(default_factory=list)
    header_names: list[str] = Field(default_factory=list)  # prefixes of a header's name


class TuningConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    generic: GenericConfig = GenericConfig()
    backend_ports: list[int] = Field(default_factory=list)


@dataclass(frozen=True)
class Tuning:
    server_prefixes: tuple[str, ...]
    values: frozenset[str]
    header_names: tuple[str, ...]
    backend_ports: frozenset[int]


def load_tuning(path: Path = CONFIG_PATH) -> Tuning:
    """Raises ValueError (pydantic) on an unknown key: a typo must not silently empty a list."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    config = TuningConfig.model_validate(raw)
    return Tuning(
        server_prefixes=tuple(p.lower() for p in config.generic.server_prefixes),
        values=frozenset(v.lower() for v in config.generic.values),
        header_names=tuple(n.lower() for n in config.generic.header_names),
        backend_ports=frozenset(config.backend_ports),
    )


@lru_cache(maxsize=1)
def default_tuning() -> Tuning:
    return load_tuning()
