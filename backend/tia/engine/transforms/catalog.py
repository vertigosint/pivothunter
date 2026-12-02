"""Transform specs: `catalog/transforms/*.yaml` (spec §6.3, HR-09). Strict schema, fail closed."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from tia.graph.vocabulary import EntityType


class TransformCost(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_credits: int = Field(ge=0, le=100)
    # A free call made first to measure fan-out (Shodan `count`) before spending credits.
    free_probe: Literal["count"] | None = None
    # Requests counted against the source's daily quota (VirusTotal), not paid credits.
    quota_requests: int = Field(default=0, ge=0, le=10)
    # A call the provider does not count (a Modat host lookup, checked live 2026-11-21): not
    # capped and not recorded, even when the source has a daily cap for its other calls.
    uncounted: bool = False


class TransformSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9]+\.[a-z0-9_]{2,64}$")
    input: EntityType
    output: list[EntityType] = Field(min_length=1)
    source: str = Field(pattern=r"^[a-z0-9]{2,32}$")
    params: dict[str, Any] = Field(default_factory=dict)
    filter: str | None = None  # source query field, for search transforms
    # Censys indexes certificates by SHA-256; Shodan's `ssl.cert.fingerprint` takes the SHA-1.
    value_from: Literal["value", "attributes.sha1", "attributes.sha256"] = "value"
    cost: TransformCost
    pivot_strength_prior: Literal["low", "medium", "high"]
    fanout_threshold: int = Field(ge=1, le=10_000)
    # `passive`: third-party data only, nothing reaches adversary infrastructure.
    # `active`: the query can reach infrastructure the adversary may run (live DNS: an uncached
    # lookup reaches the domain's authoritative nameserver). Analyst decision 2026-10-31: active
    # transforms are off unless `TIA_ACTIVE_TRANSFORMS=true`, never in the enrichment wave and
    # never offered to the agent planner (see `planner_policy`).
    opsec: Literal["passive", "active"]
    description: str = Field(min_length=10, max_length=600)
    # Agent planner policy. `auto`: offered and run like any step; `approval`: offered, but each
    # planned pivot waits for the analyst's explicit approval (analyst decision 2026-11-04 for
    # Censys and urlscan); `never`: analyst-only. Unset: `never` for daily-quota sources
    # (VirusTotal, 1 request/day), else `auto`. Active transforms are always `never`.
    planner: Literal["auto", "approval", "never"] | None = None
    # T2.19.a: a certificate token is a subject or an issuer value (the role on its `shares_*`
    # edge), and each needs its own filter. The digest offers a spec with a role only for tokens
    # seen in that role, or whose role the graph does not record.
    input_role: Literal["subject", "issuer"] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> TransformSpec:
        if not self.id.startswith(f"{self.source}."):
            raise ValueError(f"transform id {self.id!r} must start with its source {self.source!r}")
        if self.input_role and self.input not in (EntityType.CERT_CN, EntityType.CERT_ORG):
            raise ValueError(f"{self.id}: only certificate tokens have a role")
        if self.cost.uncounted and (self.cost.quota_requests or self.cost.api_credits):
            raise ValueError(f"{self.id}: an uncounted call costs no quota and no credit")
        if self.cost.free_probe and not self.filter:
            raise ValueError(f"{self.id}: a free probe needs a search filter")
        if self.opsec == "active" and self.planner not in (None, "never"):
            raise ValueError(f"{self.id}: active transforms are never offered to the planner")
        return self

    @property
    def planner_policy(self) -> Literal["auto", "approval", "never"]:
        if self.opsec == "active":
            return "never"
        if self.planner is not None:
            return self.planner
        return "never" if self.cost.quota_requests else "auto"


def load_transform_specs(directory: Path) -> dict[str, TransformSpec]:
    specs: dict[str, TransformSpec] = {}
    for path in sorted(directory.glob("*.yaml")):
        if path.is_symlink():
            raise ValueError(f"{path.name}: symlinks are not allowed in the catalog")
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            items = raw.get("transforms", [raw]) if isinstance(raw, dict) else None
            if not isinstance(items, list):
                raise ValueError("expected a mapping with a `transforms` list")
            for item in items:
                spec = TransformSpec.model_validate(item)
                if spec.id in specs:
                    raise ValueError(f"duplicate transform id {spec.id!r}")
                specs[spec.id] = spec
        except (yaml.YAMLError, ValidationError, ValueError) as exc:
            raise ValueError(f"invalid transform catalog file {path.name}: {exc}") from exc
    if not specs:
        raise ValueError(f"no transforms found under {directory}")
    return specs
