"""Open leads (T2.31.b): what a case still offers that nobody tried, computed by code.

A run used to end when the planner said so, even with a recommended pivot open or a trait counted
on a few hosts never searched, and the analyst was not told what was left. This module lists
those leads from typed facts only (entity types, transform ids, counts, tags the code computed):
no model judges or writes anything here, and a value is only ever shown through the digest's
gate (`public_value`).

Three kinds of lead:

- `recommended`: an entity the digest tags `recommended:` (a private CA's issuer name, a public
  CA's name on a key the CCADB does not list) whose pivot never ran;
- `small_count`: a trait Shodan counts on a few more hosts than the case holds
  (`case_hosts < shodan_hosts <= fan-out`), whose search never ran;
- `seed_lookup`: a seed with a free lookup, or an analyst-only one, never run.

Each lead has a class that says who can act on it: `free` and `needs_credit` (the planner may
plan them), `analyst_only` (the transform is `planner: never`: VirusTotal, active transforms;
listed for the analyst, never offered to the planner) and `no_key` (the source has no key).

Used by the stop guard (`AgentSession.stop_guard`), the run summary (`open_leads`) and the
reports. Computed from the graph as it is now, never stored as a truth.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.contracts.events import RunEventType
from tia.db.models import Case, Entity, Run, RunEvent
from tia.engine.census import count_spec, counted
from tia.engine.digest import (
    PRIVATE_ISSUER_PIVOT,
    Digest,
    pointless_pivot,
    private_issuer_token,
    public_value,
    token_roles,
)
from tia.engine.history import done_pairs
from tia.engine.noise.filter import NoiseFilter
from tia.engine.steering import SteeringState
from tia.engine.transforms.catalog import TransformSpec
from tia.feedback.corrections import NO_CORRECTIONS, Corrections, load_corrections
from tia.graph.store import case_host_counts
from tia.trust.injection import screened_line
from tia.trust.internal import internal_reason

LeadKind = Literal["recommended", "small_count", "seed_lookup"]
LeadClass = Literal["free", "needs_credit", "analyst_only", "no_key"]
KINDS: tuple[LeadKind, ...] = ("recommended", "small_count", "seed_lookup")
CLASSES: tuple[LeadClass, ...] = ("free", "needs_credit", "analyst_only", "no_key")
PLANNABLE: frozenset[str] = frozenset({"free", "needs_credit"})
# (ANALYST TUNING) How many leads a run summary, a report or the stop guard's note lists. The
# counts per class are always complete.
MAX_LEADS = 12
MAX_GUARD_LEADS = 8
# One page of results at most, like every paid search (`free_probe: count`).
ONE_PAGE = 100
MAX_REASON = 200
REASON_WITHHELD = "(reason withheld: flagged by the injection screen)"

KIND_TEXT: dict[str, str] = {
    "recommended": "recommended pivot never run",
    "small_count": "counted on a few more hosts than the case holds, never searched",
    "seed_lookup": "lookup on a seed never run",
}
CLASS_TEXT: dict[str, str] = {
    "free": "free",
    "needs_credit": "needs a credit or a quota request",
    "analyst_only": "analyst-only (never planned by the agent)",
    "no_key": "no API key for its source",
}


@dataclass(frozen=True)
class Lead:
    entity_id: uuid.UUID
    entity_type: str
    transform_id: str
    source: str
    kind: LeadKind
    lead_class: LeadClass
    credits: int = 0
    shodan_hosts: int | None = None
    case_hosts: int | None = None

    @property
    def key(self) -> str:
        """What identifies a lead in a checkpoint: ids only."""
        return f"{self.transform_id}|{self.entity_id}"

    def fact(self) -> str:
        """Why it is a lead, from its typed fields."""
        if self.kind == "small_count":
            return f"shodan_hosts={self.shodan_hosts}, case_hosts={self.case_hosts or 0}"
        return KIND_TEXT[self.kind]


def lead_class(
    spec: TransformSpec, available: Mapping[str, bool], *, allow_active: bool
) -> LeadClass | None:
    """Who can act on this transform. None: nobody in this deployment (an active transform while
    active transforms are off)."""
    if spec.opsec == "active" and not allow_active:
        return None
    if not available.get(spec.source, False):
        return "no_key"
    if spec.planner_policy == "never":
        return "analyst_only"
    if spec.cost.api_credits or spec.cost.quota_requests:
        return "needs_credit"
    return "free"


def _open(
    spec: TransformSpec,
    entity: Entity,
    as_dict: dict[str, Any],
    roles: frozenset[str],
    done: set[tuple[str, str]],
    noise: NoiseFilter,
) -> bool:
    """Same reading as the digest's options, without the budget: the pivot fits the entity, never
    ran for good, is not noise-blocked and its answer is not known in advance."""
    if spec.input.value != entity.type:
        return False
    if spec.input_role and roles and spec.input_role not in roles:
        return False
    if (spec.id, str(entity.id)) in done or noise.blocked(spec.id, as_dict):
        return False
    return not pointless_pivot(spec.id, entity.attributes or {}, noise)


def open_leads(
    entities: Sequence[Entity],
    specs: Mapping[str, TransformSpec],
    available: Mapping[str, bool],
    done: set[tuple[str, str]],
    noise: NoiseFilter,
    *,
    roles: Mapping[uuid.UUID, frozenset[str]],
    host_counts: Mapping[uuid.UUID, int],
    steering: SteeringState | None = None,
    corrections: Corrections = NO_CORRECTIONS,
    allow_active: bool = False,
) -> list[Lead]:
    """Every open lead of the case, actionable ones first. `done`: the (transform, entity) pairs
    executed or skipped for good (`tia.engine.history.done_pairs`). Hidden noise, internal
    values and what the analyst excluded or marked unrelated give no lead."""
    steer = steering or SteeringState()
    leads: dict[str, Lead] = {}

    def add(entity: Entity, spec: TransformSpec, kind: LeadKind, **facts: int | None) -> None:
        found = lead_class(spec, available, allow_active=allow_active)
        if found is None:
            return
        lead = Lead(
            entity.id,
            entity.type,
            spec.id,
            spec.source,
            kind,
            found,
            credits=spec.cost.api_credits,
            **facts,
        )
        leads.setdefault(lead.key, lead)  # the first kind wins: they are tried in `KINDS` order

    for entity in entities:
        attrs = entity.attributes or {}
        as_dict = {"type": entity.type, "value": entity.value, "attributes": attrs}
        if steer.is_excluded(str(entity.id), entity.value) or noise.hidden(as_dict):
            continue
        if corrections.excluded(str(entity.id), entity.type, entity.value):
            continue
        if internal_reason(entity.type, entity.value) is not None:
            continue
        entity_roles = roles.get(entity.id, frozenset())
        fitting = [
            spec
            for spec in specs.values()
            if _open(spec, entity, as_dict, entity_roles, done, noise)
        ]
        if not fitting:
            continue
        searches = [s for s in fitting if s.source == "shodan" and s.filter]
        # 1. What the digest recommends.
        if private_issuer_token(entity, entity_roles):
            for spec in fitting:
                if spec.id == PRIVATE_ISSUER_PIVOT:
                    add(entity, spec, "recommended")
        elif "spoofed_public_ca" in noise.categories(as_dict):
            for spec in searches:
                add(entity, spec, "recommended")
        # 2. A trait counted on a few more hosts than the case holds.
        total = counted(attrs)
        spec_counted = count_spec(entity, specs, entity_roles)
        if total is not None and spec_counted is not None and spec_counted in fitting:
            known = host_counts.get(entity.id, 0)
            if known < total <= min(spec_counted.fanout_threshold, ONE_PAGE):
                add(entity, spec_counted, "small_count", shodan_hosts=total, case_hosts=known)
        # 3. A seed's lookups nobody ran: the free ones, and the ones only the analyst may run.
        if attrs.get("seed") is True:
            for spec in fitting:
                free = not (spec.cost.api_credits or spec.cost.quota_requests)
                if free or spec.planner_policy == "never":
                    add(entity, spec, "seed_lookup")

    by_id = {entity.id: entity for entity in entities}
    return sorted(
        leads.values(),
        key=lambda lead: (
            CLASSES.index(lead.lead_class),
            KINDS.index(lead.kind),
            lead.shodan_hosts or 0,
            lead.entity_type,
            by_id[lead.entity_id].value,
            lead.transform_id,
        ),
    )


def plannable(leads: Sequence[Lead], digest: Digest) -> list[tuple[str, Lead]]:
    """(digest ref, lead) for the leads the planner may still plan this wave: an open option of
    an entity the digest shows. The digest already applied the budgets, the provider caps and the
    planner policy, so an analyst-only or keyless lead can never come back through here."""
    refs = {entity_id: ref for ref, entity_id in digest.refs.items()}
    out = []
    for lead in leads:
        ref = refs.get(lead.entity_id)
        if lead.lead_class not in PLANNABLE or ref is None:
            continue
        if lead.transform_id in digest.options.get(ref, []):
            out.append((ref, lead))
    return out[:MAX_GUARD_LEADS]


def guard_note(offered: Sequence[tuple[str, Lead]]) -> str:
    """What the stop guard tells the planner: ids, references, types, transform ids and counts.
    Built by code; the values stay in the digest's DATA block, behind their references."""
    lines = [
        f"- L{index}: {ref} ({lead.entity_type}) {lead.transform_id} "
        f"[{lead.credits}cr]: {lead.fact()}"
        for index, (ref, lead) in enumerate(offered, start=1)
    ]
    return (
        "You stopped, but the engine still counts these open leads in the digest:\n"
        + "\n".join(lines)
        + "\nPlan the ones worth their cost as steps of this wave. If you still stop, say why in "
        "`stop_reason`, and for each lead you decline add an `evaluation` entry whose `step` is "
        "the lead's id (for example `L1`), with your verdict and the reason in `note`. "
        "Return a full plan."
    )


def clean_reason(text: str) -> str:
    """A reason the planner gave for declining a lead, as the analyst may read it: one line,
    clipped, and withheld when the injection screen flags it. It is shown as plain text and
    never goes back into a prompt."""
    return screened_line(text, MAX_REASON, REASON_WITHHELD)


def summarise(
    leads: Sequence[Lead],
    values: Mapping[uuid.UUID, str],
    declined: Mapping[str, str] | None = None,
    limit: int = MAX_LEADS,
) -> dict[str, Any]:
    """The run summary's and the report's `open_leads`: complete counts per class, and the
    first `limit` leads. `values`: entity id -> `public_value` (the digest's gate)."""
    reasons = declined or {}
    by_class = {name: 0 for name in CLASSES}
    for lead in leads:
        by_class[lead.lead_class] += 1
    return {
        "total": len(leads),
        "by_class": by_class,
        "truncated": max(0, len(leads) - limit),
        "leads": [
            {
                "kind": lead.kind,
                "kind_label": KIND_TEXT[lead.kind],
                "class": lead.lead_class,
                "class_label": CLASS_TEXT[lead.lead_class],
                "entity_id": str(lead.entity_id),
                "entity_type": lead.entity_type,
                "value": values.get(lead.entity_id, ""),
                "transform_id": lead.transform_id,
                "source": lead.source,
                "credits": lead.credits,
                "shodan_hosts": lead.shodan_hosts,
                "case_hosts": lead.case_hosts,
                "why": lead.fact(),
                "declined": reasons.get(lead.key, ""),
            }
            for lead in leads[:limit]
        ],
    }


def leads_message(summary: Mapping[str, Any]) -> str:
    """One plain sentence for the run feed, from the counts."""
    total = int(summary.get("total") or 0)
    if not total:
        return "No open lead left: every recommended pivot, small count and seed lookup was tried"
    by_class = summary.get("by_class") or {}
    parts = [f"{by_class[name]} {CLASS_TEXT[name]}" for name in CLASSES if by_class.get(name)]
    return f"{total} lead(s) left open: " + ", ".join(parts)


async def load_open_leads(
    session: AsyncSession,
    case_id: uuid.UUID,
    entities: Sequence[Entity],
    specs: Mapping[str, TransformSpec],
    available: Mapping[str, bool],
    noise: NoiseFilter,
    *,
    steering: SteeringState | None = None,
    allow_active: bool = False,
) -> list[Lead]:
    """`open_leads` with the case's own facts read from the database (certificate roles, case
    hosts, the analyst's corrections, the pivots already run)."""
    return open_leads(
        entities,
        specs,
        available,
        await done_pairs(session, case_id),
        noise,
        roles=await token_roles(session, case_id),
        host_counts=await case_host_counts(session, case_id),
        steering=steering,
        corrections=await load_corrections(session, case_id),
        allow_active=allow_active,
    )


def public_summary(
    leads: Sequence[Lead], entities: Sequence[Entity], declined: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """`summarise` with each listed entity's value read through the digest's gate."""
    shown = {lead.entity_id for lead in leads[:MAX_LEADS]}
    values = {entity.id: public_value(entity) for entity in entities if entity.id in shown}
    return summarise(leads, values, declined)


async def latest_declined(session: AsyncSession, case_id: uuid.UUID) -> dict[str, str]:
    """Why the planner declined the leads the stop guard offered in the case's latest agent
    run, by `Lead.key`. Read from that run's closing event, clipped and screened again."""
    payload = await session.scalar(
        select(RunEvent.payload)
        .join(Run, Run.id == RunEvent.run_id)
        .where(
            Run.case_id == case_id,
            Run.mode == "agentic",
            RunEvent.event_type == RunEventType.RUN_COMPLETED.value,
        )
        .order_by(RunEvent.created_at.desc(), RunEvent.seq.desc())
        .limit(1)
    )
    guard = payload.get("stop_guard") if isinstance(payload, dict) else None
    declined = guard.get("declined") if isinstance(guard, dict) else None
    if not isinstance(declined, dict):
        return {}
    return {str(k): clean_reason(v) for k, v in declined.items() if isinstance(v, str)}


async def case_open_leads(
    session: AsyncSession,
    case: Case,
    entities: Sequence[Entity],
    specs: Mapping[str, TransformSpec],
    available: Mapping[str, bool],
    noise: NoiseFilter | None,
    *,
    allow_active: bool = False,
) -> dict[str, Any] | None:
    """`open_leads` of a pivot case for its reports, computed from the graph as it is now (a
    pivot run by hand after the agent closes its lead). None for the other case kinds, which
    take no pivot, and without a noise filter."""
    if case.kind != "pivot" or noise is None:
        return None
    leads = await load_open_leads(
        session, case.id, entities, specs, available, noise, allow_active=allow_active
    )
    return public_summary(leads, entities, await latest_declined(session, case.id))
