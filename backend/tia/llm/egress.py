"""Egress policy (spec §5.3): which data classes may reach which LLM provider. Blocks only."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


class DataClass(StrEnum):
    PUBLIC_OSINT = "public_osint"
    CASE_METADATA = "case_metadata"
    CORP_TELEMETRY = "corp_telemetry"
    SECRETS = "secrets"
    # The analyst's own methodology notes (`skills/analyst-notes/`, T2.11.b distill). Never
    # material imported into `skills-local/` (it may be employer material).
    ANALYST_METHODOLOGY = "analyst_methodology"


class _ProviderRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["cloud", "local"]
    allow: set[DataClass] = Field(default_factory=set)
    redact: set[DataClass] = Field(default_factory=set)

    @model_validator(mode="after")
    def _never_secrets(self) -> _ProviderRule:
        if DataClass.SECRETS in self.allow | self.redact:
            raise ValueError("the `secrets` data class can never be sent to an LLM")
        return self


class EgressPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classes: list[DataClass]
    providers: dict[str, _ProviderRule]
    # Redaction (pseudonymisation) is not implemented yet: `redact` classes are blocked.
    redaction_available: bool = False

    def violations(self, provider: str, data_classes: set[DataClass]) -> set[DataClass]:
        """Classes that would be sent to `provider` against policy (empty set = allowed)."""
        rule = self.providers.get(provider)
        if rule is None:  # unknown provider: nothing is allowed
            return set(data_classes) or {DataClass.PUBLIC_OSINT}
        permitted = set(rule.allow)
        if self.redaction_available:
            permitted |= rule.redact
        return {c for c in data_classes if c not in permitted}


def load_egress_policy(path: Path) -> EgressPolicy:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return EgressPolicy.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ValueError(f"invalid egress policy {path}: {exc}") from exc
