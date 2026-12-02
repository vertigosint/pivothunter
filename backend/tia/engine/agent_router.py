"""Who goes next (T2.17.e, ADR-0005 decision 4): rails in code, a router between them.

`RAILS` are the only moves the graph allows from each point, and `allowed_targets` closes the
ones the budget or the case rule out. Whatever chooses next can only pick among what is left:

- `code_route`, the default: rules over typed facts.
- `supervise`, optional (`TIA_AGENT_SUPERVISOR=true`, off by default): one small LLM call that
  sees `RouteFacts` only (counts, levels, budget left, never source text) and answers an enum of
  the open targets. It cannot add an edge, skip an approval or raise a budget. Any failure, and
  any answer outside the enum, leaves the code router's choice in place: a router must never
  stop an investigation.

A target can still be a pass-through. `hunt_agent` stays the only way from a pivot to `assess`,
so with nothing to hunt it hands over without a word.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from tia.contracts.llm import LLMRequest
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter

# (ANALYST TUNING) How the code router spends the analyst's waves.
KEEP_LAST_WAVE_FOR_HUNT = True  # a confirmed cluster gets the last wave, even if pivots go on
HUNT_WHEN_PIVOTS_DRY = True  # a pivot wave that added nothing moves on to the hunt
# Hunt rounds in a row that found no new server before the run moves on to the assessment
# (0 = never): each round is a planner call and maybe probes, spent for nothing (code review
# 2026-11-30). Not fewer than 3: a hunt refines by free counts first (Shodan count, then a
# ZoomEye probe, then the search), so two rounds without a server are its normal path.
ASSESS_AFTER_DRY_HUNTS = 3

SUPERVISOR_TASK = "agent_supervisor"
PIVOT, HUNT, ASSESS = "pivot_agent", "hunt_agent", "assess"

# Point of the run (what just happened) -> allowed targets. A pivot agent that stopped has no
# choice: the hunt looks at the case next, and only the hunt leads to the assessment.
RAILS: dict[str, tuple[str, ...]] = {
    "pivot_wave": (PIVOT, HUNT),
    "pivot_stopped": (HUNT,),
    "hunt_wave": (HUNT, PIVOT, ASSESS),
    "hunt_stopped": (ASSESS,),
}
# Where a point leads when every target of its rail is closed.
LAST_RESORT = {
    "pivot_wave": HUNT,
    "pivot_stopped": HUNT,
    "hunt_wave": ASSESS,
    "hunt_stopped": ASSESS,
}


@dataclass(frozen=True)
class RouteFacts:
    """Typed state only: this is everything the supervisor reads."""

    point: str
    waves_left: int
    new_entities: int  # added by the wave that just ended
    new_hosts: int  # non-noise hosts added by the hunt round that just ended
    credits_left: int
    llm_left_usd: float
    clusters_to_hunt: int
    clusters_to_assess: int
    dry_hunt_rounds: int = 0  # hunt rounds in a row, this one included, that found no server


def allowed_targets(facts: RouteFacts) -> tuple[str, ...]:
    open_targets = {
        PIVOT: facts.waves_left > 0,
        HUNT: facts.waves_left > 0 and facts.clusters_to_hunt > 0,
        ASSESS: True,
    }
    options = tuple(t for t in RAILS[facts.point] if open_targets[t])
    return options or (LAST_RESORT[facts.point],)


def code_route(facts: RouteFacts, options: tuple[str, ...]) -> tuple[str, str]:
    """The target, and what to tell the analyst when it is not the obvious one."""
    if len(options) == 1:
        return options[0], ""
    if facts.point == "hunt_wave":
        if facts.new_hosts > 0 and PIVOT in options:
            return PIVOT, "new servers to look at"
        dry = ASSESS_AFTER_DRY_HUNTS and facts.dry_hunt_rounds >= ASSESS_AFTER_DRY_HUNTS
        if dry and ASSESS in options:
            return ASSESS, f"{facts.dry_hunt_rounds} hunt rounds in a row found no new server"
        return (HUNT if HUNT in options else ASSESS), ""
    if KEEP_LAST_WAVE_FOR_HUNT and facts.waves_left == 1:
        return HUNT, "last wave kept for the hunt"
    if HUNT_WHEN_PIVOTS_DRY and facts.new_entities == 0:
        return HUNT, "the last wave added nothing"
    return PIVOT, ""


def stop_reason_after_route(current: str, target: str, ruled_stop: str = "") -> str:
    """The run's stop reason once the router chose `target`.

    Back to the pivot agent (a hunt found new servers), an earlier stop no longer stands: the
    run's summary must not keep it (code review 2026-11-30). A rule of the code router that ends
    the hunt (`ruled_stop`) names its own reason. An assessment reached with no reason at all
    means the hunt had nothing left."""
    if target == PIVOT:
        return ""
    if ruled_stop:
        return ruled_stop
    if target == ASSESS and not current:
        return "no cluster left to hunt"
    return current


def supervisor_schema(options: tuple[str, ...]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"next": {"type": "string", "enum": list(options)}},
        "required": ["next"],
        "additionalProperties": False,
    }


async def supervise(
    router: LLMRouter,
    prompt: Prompt,
    facts: RouteFacts,
    options: tuple[str, ...],
    default: str,
    ledger: CostLedger,
) -> str | None:
    """The supervisor's pick among `options`, or None to keep the code router's."""
    system = prompt.render(
        {
            "state": json.dumps(asdict(facts), sort_keys=True),
            "options": ", ".join(options),
            "default": default,
        }
    )
    request = LLMRequest(
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": "Choose the next step. Answer with the JSON only."},
        ],
        response_schema=supervisor_schema(options),
    )
    try:
        routed = await router.complete(
            SUPERVISOR_TASK, request, data_classes={DataClass.CASE_METADATA}, ledger=ledger
        )
        response = routed.response
        raw = response.parsed if response.parsed is not None else json.loads(response.content or "")
    except (LLMError, ValueError):
        return None
    choice = raw.get("next") if isinstance(raw, dict) else None
    return choice if choice in options else None
