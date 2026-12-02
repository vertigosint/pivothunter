"""One pivot = noise gate + transform + noise tags + fan-out aggregation (spec §6.4 rule 3).

The run engine (T1.14) and the manual CLI both go through `execute_pivot`, so a noisy pivot is
never expanded, whoever asked for it. The outcome says what happened in plain fields the run
events (`pivot_result` / `pivot_skipped`) are built from.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tia.contracts.transforms import TransformInput, TransformOutput
from tia.engine.noise.filter import NoiseFilter
from tia.engine.transforms.runtime import CatalogTransform
from tia.trust.internal import internal_reason


@dataclass(frozen=True)
class PivotOutcome:
    transform_id: str
    output: TransformOutput
    skipped_reason: str | None = None
    raw_blob_ref: str | None = None
    aggregated_types: tuple[str, ...] = ()
    expanded: bool = True

    @property
    def skipped(self) -> bool:
        return self.skipped_reason is not None


async def execute_pivot(
    transform: CatalogTransform,
    entity: dict[str, Any],
    entity_id: str,
    noise: NoiseFilter,
) -> PivotOutcome:
    # An internal address or name never reaches a source, whoever asked (code review F-012).
    reason = internal_reason(entity["type"], entity["value"]) or noise.blocked(transform.id, entity)
    if reason is not None:
        empty = TransformOutput(entities=[], relationships=[])
        return PivotOutcome(transform.id, empty, skipped_reason=reason, expanded=False)

    output, raw_blob_ref = await transform.run_with_provenance(
        TransformInput(entity_type=entity["type"], entity_id=entity_id, value=entity["value"])
    )
    output = noise.annotate(output)
    # T2.18.d: a token whose free count exceeded the configured threshold is tagged prevalent
    # (deterministic noise tag from citable source data).
    output = noise.apply_prevalence(output, input_entity=entity)
    # A hostname shared by thousands of hosts is the hoster's, not the actor's (HR-17).
    output = noise.apply_shared_hostnames(output)
    aggregated = noise.aggregate(
        output,
        input_entity=entity,
        transform_id=transform.id,
        threshold=transform.spec.fanout_threshold,
    )
    collapsed = tuple(
        sorted(
            e["attributes"]["member_type"]
            for e in aggregated.entities
            if e["type"] == "cluster" and e["attributes"].get("transform_id") == transform.id
        )
    )
    stats = _pivot_stats(aggregated, entity)
    expanded = not collapsed and stats.get("expanded", True) is not False
    return PivotOutcome(
        transform.id,
        aggregated,
        raw_blob_ref=raw_blob_ref,
        aggregated_types=collapsed,
        expanded=expanded,
    )


def _pivot_stats(output: TransformOutput, entity: dict[str, Any]) -> dict[str, Any]:
    for e in output.entities:
        if e["type"] == entity["type"] and e["value"] == entity["value"]:
            stats = (e.get("attributes") or {}).get("pivot_stats")
            return stats if isinstance(stats, dict) else {}
    return {}
