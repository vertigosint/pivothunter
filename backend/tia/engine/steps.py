"""Executable steps shared by every run mode (manual, query, agentic).

A step emits its own `pivot_planned` → (`pivot_skipped` | `pivot_executing` → `pivot_result` →
`injection_flagged`*) events, applies the noise gate, merges results into the case graph with
provenance and audit, and reports what it cost. Callers own the wave and budget events.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.contracts.events import RunEventType
from tia.contracts.sources import SourceQuery, SourceResult
from tia.contracts.transforms import TransformOutput
from tia.db.models import RelationshipRow
from tia.engine.digest import ROLE_EDGES
from tia.engine.pivot import execute_pivot
from tia.engine.transforms.catalog import TransformSpec, load_transform_specs
from tia.engine.transforms.runtime import CatalogTransform
from tia.gateway.sources.base import SourceQuotaError, trace_fetches
from tia.gateway.sources.censys.client import CensysSourceClient
from tia.gateway.sources.modat.client import MAX_PAGE_SIZE as MODAT_PAGE_SIZE
from tia.gateway.sources.modat.client import ModatSourceClient
from tia.gateway.sources.netlas.client import PAGE_SIZE as NETLAS_PAGE_SIZE
from tia.gateway.sources.netlas.client import NetlasSourceClient
from tia.gateway.sources.quota import release_requests, requests_today, reserve_requests
from tia.gateway.sources.shodan.client import ShodanSourceClient
from tia.gateway.sources.urlscan.client import UrlscanSourceClient
from tia.gateway.sources.zoomeye.client import PAGE_SIZE as ZOOMEYE_PAGE_SIZE
from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient
from tia.graph.store import merge_output
from tia.trust.internal import internal_reason

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps, EventLog

QUERY_TRANSFORM_ID = "shodan.query"
# Composite-query runs record their provenance under one pseudo-transform id per source.
QUERY_TRANSFORM_IDS = {
    "shodan": QUERY_TRANSFORM_ID,
    "censys": "censys.query",
    "urlscan": "urlscan.query",
    "modat": "modat.query",
    "netlas": "netlas.query",
    "zoomeye": "zoomeye.query",
}
SOURCE_LABELS = {
    "shodan": "Shodan",
    "censys": "Censys",
    "urlscan": "urlscan.io",
    "modat": "Modat",
    "netlas": "Netlas",
    "zoomeye": "ZoomEye",
}
# Censys charges 1 credit per search (no free count); urlscan spends one request of the daily
# quota instead (`urlscan_daily_search_budget`), never a credit; Modat one of the month's
# searches, capped per day (`modat_daily_search_budget`, T2.21).
# ZoomEye spends points (one per record), never a credit (T2.23.b).
PROBE_CREDITS = {"censys": 1, "urlscan": 0, "modat": 0, "netlas": 0, "zoomeye": 0}
PROBE_COST = {
    "censys": "1 credit",
    "urlscan": "1 request of the daily quota",
    "modat": "1 search of the daily budget",
    "netlas": "1 count, then 1 search within one page (a coin per result)",
    "zoomeye": "1 point for the probe, then 1 point per result within one page",
}
# The most hosts one probe may bring back, when the source caps it below the query page.
PROBE_PAGE_LIMIT = {
    "modat": MODAT_PAGE_SIZE,  # analyst 2026-11-21: 10 hosts per search
    "netlas": NETLAS_PAGE_SIZE,  # one Netlas page (20 documents)
    "zoomeye": ZOOMEYE_PAGE_SIZE,  # the fan-out (analyst 2026-11-28: 100 records)
}
# Requests one probe may spend, recorded at its worst case (Netlas: count + search;
# ZoomEye: one-record probe + search), as their catalog transforms do.
PROBE_REQUESTS = {"netlas": 2, "zoomeye": 2}

Gate = Callable[[], Awaitable[tuple[str, bool] | None]]
"""Called between `pivot_planned` and execution (T1.20 veto window): returns
(skip reason, retryable) to cancel the step, or None to run it."""
QUERY_SEARCH_LIMIT = 100  # one page = 1 credit (source-shodan credit policy, rule 2)


@dataclass
class StepResult:
    skipped_reason: str | None = None
    credits: int = 0
    summary: dict[str, int] = field(
        default_factory=lambda: {
            "new_entities": 0,
            "updated_entities": 0,
            "new_relationships": 0,
            "dropped_relationships": 0,
        }
    )
    total: int | None = None
    expanded: bool = False
    aggregated_types: tuple[str, ...] = ()
    facets: dict[str, Any] = field(default_factory=dict)  # top rows of a query's free count

    @property
    def skipped(self) -> bool:
        return self.skipped_reason is not None

    def line(self, label: str) -> str:
        """One-line outcome fed back to the planner for the wave evaluation."""
        return f"{label}: {self.outcome()}"

    def outcome(self) -> str:
        """What the step did, without its label: counts, or why it was skipped."""
        if self.skipped_reason:
            return f"skipped ({self.skipped_reason})"
        parts = [
            f"total={self.total if self.total is not None else '?'}",
            f"{self.summary['new_entities']} new entities",
            f"{self.summary['new_relationships']} new links",
        ]
        if self.aggregated_types:
            parts.append(f"aggregated {', '.join(self.aggregated_types)} (fan-out)")
        if not self.expanded:
            parts.append("not expanded")
        return ", ".join(parts)


async def emit_skip(
    events: EventLog, transform_id: str, entity_id: str | None, reason: str, **extra: Any
) -> None:
    await events.emit(
        RunEventType.PIVOT_SKIPPED,
        {
            "transform_id": transform_id,
            "entity_id": entity_id,
            "reason": reason,
            **extra,
            "message": f"Skipped {transform_id}: {reason}",
        },
    )


async def quota_used_today(deps: EngineDeps, source: str) -> int:
    """Requests already sent to `source` since 00:00 UTC (VirusTotal resets its daily quota then).
    Counted from `api_calls`, so the API and the worker share one counter across restarts."""
    async with deps.session_factory() as session:
        return await requests_today(session, source)


async def _live_quota_block(deps: EngineDeps, source: str, n: int) -> str | None:
    """The provider's own live counter, when the client exposes one (VirusTotal keys differ:
    1/day on the analyst's key)."""
    client = deps.sources.get(source)
    status_of = getattr(client, "quota_status", None)
    if status_of is not None:
        status = await status_of()
        if status is not None and status.remaining < n:
            return (
                f"{source} {status.window} quota reached "
                f"({status.used}/{status.allowed} requests for this key)"
            )
    return None


@dataclass(frozen=True)
class _Reserved:
    source: str
    ids: list[uuid.UUID]


async def _reserve_requests(
    deps: EngineDeps, case_id: uuid.UUID, spec_id: str, source: str, query: str, n: int
) -> _Reserved | str:
    """Hold `n` requests of `source`'s daily quota before they are sent, or say why not.

    Two checks: the provider's live counter, then the local daily cap from `api_calls`. The cap
    is checked and the rows written in one locked transaction (code review F-009), so two jobs
    cannot both take the last request of the day."""
    reason = await _live_quota_block(deps, source, n)
    if reason is not None:
        return reason
    limit = deps.daily_quotas.get(source)
    ids = await reserve_requests(
        deps.session_factory,
        source=source,
        n=n,
        limit=limit,
        case_id=case_id,
        transform_id=spec_id,
        query=query,
    )
    if ids is None:
        async with deps.session_factory() as session:
            used = await requests_today(session, source)
        return f"{source} daily quota reached ({used}/{limit} requests today, UTC)"
    return _Reserved(source, ids)


SELF_SIGNED_ISSUER_PRIOR = "medium"
_PRIOR_RANK = {"low": 0, "medium": 1, "high": 2}


async def effective_prior(
    session: AsyncSession, case_id: uuid.UUID, spec: TransformSpec, entity_id: str
) -> str:
    """The prior a pivot's links carry. An issuer search (`input_role: issuer`, a CA's name)
    whose input is the name of a self-signed certificate, the subject of its own certificate,
    finds hosts by a name the system generated (a Windows RDP certificate's `DESKTOP-…`), not by
    a CA: its prior is capped at `medium` (analyst 2026-11-28, HR-17 review of queue #63
    option B, which made the issuer search `high` for private CAs)."""
    prior = spec.pivot_strength_prior
    if spec.input_role != "issuer" or _PRIOR_RANK[prior] <= _PRIOR_RANK[SELF_SIGNED_ISSUER_PRIOR]:
        return prior
    try:
        target = uuid.UUID(entity_id)
    except ValueError:
        return prior
    rows = await session.scalars(
        select(RelationshipRow.attributes).where(
            RelationshipRow.case_id == case_id,
            RelationshipRow.dst_entity_id == target,
            RelationshipRow.type.in_(ROLE_EDGES),
        )
    )
    for attrs in rows:
        attrs = attrs or {}
        if attrs.get("self_issued") is True or attrs.get("role") == "subject":
            return SELF_SIGNED_ISSUER_PRIOR
    return prior


def _sent(fetched: list[bool]) -> bool:
    """False only when every fetch was a cache hit; a client that does not report (no trace)
    counts as sent, the safe side of a quota."""
    return not fetched or any(fetched)


# Requests a block spent per source (an agent run's per-provider budget, T2.26). Set by
# `track_requests`; the counter sees only requests the provider counted (sent, not cached).
_SPENT: ContextVar[dict[str, int] | None] = ContextVar("tia_requests_spent", default=None)


@contextmanager
def track_requests() -> Iterator[dict[str, int]]:
    """Count, per source, the quota requests the steps awaited inside the block kept."""
    spent: dict[str, int] = {}
    token = _SPENT.set(spent)
    try:
        yield spent
    finally:
        _SPENT.reset(token)


async def _settle_requests(deps: EngineDeps, held: _Reserved, *, sent: bool) -> None:
    """A sent request keeps its rows (failed ones too: the provider counted them); one served
    from the cache gives them back."""
    if not sent:
        await release_requests(deps.session_factory, held.ids)
        return
    spent = _SPENT.get()
    if spent is not None:
        spent[held.source] = spent.get(held.source, 0) + len(held.ids)
    spend = getattr(deps.sources.get(held.source), "spend", None)
    if spend is not None:
        spend(len(held.ids))


async def transform_step(
    *,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    transform: CatalogTransform,
    entity: dict[str, Any],
    entity_id: str,
    deps: EngineDeps,
    events: EventLog,
    wave: int,
    rationale: str,
    step_id: str | None = None,
    expected_value: str | None = None,
    stop_requested: bool = False,
    tolerate_errors: bool = False,
    planned_extra: dict[str, Any] | None = None,
    gate: Gate | None = None,
) -> StepResult:
    """`tolerate_errors` (agent waves): a source failure skips this step instead of failing
    the whole run; a manual pivot keeps failing loudly."""
    spec = transform.spec
    await events.emit(
        RunEventType.PIVOT_PLANNED,
        {
            "wave": wave,
            "step": step_id,
            "transform_id": spec.id,
            "source": spec.source,
            "entity_id": entity_id,
            "entity_type": entity["type"],
            "entity_value": entity["value"],
            "rationale": rationale,
            "expected_value": expected_value,
            "estimated_credits": spec.cost.api_credits,
            "pivot_strength_prior": spec.pivot_strength_prior,
            **(planned_extra or {}),
            "message": f"{spec.description} (on {entity['type']} {entity['value']})",
        },
    )
    # Internal network values (code review F-012) are final for this entity. A noise block is
    # not: it is recomputed from today's settings (a lifted warning list, a tuned policy), so
    # it is skipped as retryable and `done_pairs` offers the pivot again once lifted; the
    # digest, the enrichment and the assessment re-check `noise.blocked()` themselves.
    internal = internal_reason(entity["type"], entity["value"])
    noise_block = None if internal else deps.noise.blocked(spec.id, entity)
    reason = internal or noise_block
    if reason is None and stop_requested:
        reason = "stopped by the analyst before the query was sent"
    if reason is not None:
        # An analyst stop and a noise block are retryable; an internal value is not.
        await emit_skip(events, spec.id, entity_id, reason, retryable=internal is None)
        return StepResult(skipped_reason=reason)
    if gate is not None and (cancel := await gate()) is not None:
        await emit_skip(events, spec.id, entity_id, cancel[0], retryable=cancel[1], step=step_id)
        return StepResult(skipped_reason=cancel[0])

    quota = spec.cost.quota_requests
    if not quota and spec.source in deps.daily_quotas and not spec.cost.uncounted:
        # Sources with a configured daily cap (ipdb, T2.15) are capped and audited even when
        # their transforms stay planner-eligible (quota_requests == 0, analyst 2026-11-03).
        # An `uncounted` call (a Modat lookup) spends nothing the provider counts.
        quota = 1
    held: _Reserved | None = None
    if quota:
        reserved = await _reserve_requests(
            deps, case_id, spec.id, spec.source, f"{spec.id}({entity['value']})", quota
        )
        if isinstance(reserved, str):
            await emit_skip(events, spec.id, entity_id, reserved, retryable=True)
            return StepResult(skipped_reason=reserved)
        held = reserved

    await events.emit(
        RunEventType.PIVOT_EXECUTING,
        {
            "transform_id": spec.id,
            "source": spec.source,
            "entity_id": entity_id,
            "query": f"{spec.id}({entity['value']})",
            "message": f"Querying {spec.source} for {entity['type']} {entity['value']}",
        },
    )
    try:
        with trace_fetches() as fetched:
            outcome = await execute_pivot(transform, entity, entity_id, deps.noise)
    except Exception as exc:
        if held is not None:  # a failed request still counts against the provider's quota
            await _settle_requests(deps, held, sent=_sent(fetched))
        if isinstance(exc, SourceQuotaError):  # spent elsewhere (web UI, other tool): skip
            await emit_skip(events, spec.id, entity_id, str(exc)[:200], retryable=True)
            return StepResult(skipped_reason=str(exc)[:200])
        if not tolerate_errors:
            raise
        reason = f"{spec.source} unavailable ({type(exc).__name__})"
        await emit_skip(events, spec.id, entity_id, reason, retryable=True)
        return StepResult(skipped_reason=reason)
    if held is not None:  # served from the cache: nothing was sent, nothing counted
        await _settle_requests(deps, held, sent=_sent(fetched))
    async with deps.session_factory() as session:
        merged = await merge_output(
            session,
            case_id=case_id,
            output=outcome.output,
            source=spec.source,
            transform_id=spec.id,
            query=f"{spec.id}({entity['value']})",
            raw_blob_ref=outcome.raw_blob_ref,
            strength=await effective_prior(session, case_id, spec, entity_id),
        )
        await record_audit(
            session,
            category="run",
            action="pivot",
            case_id=case_id,
            payload={"run_id": str(run_id), "transform_id": spec.id, **merged.summary},
        )
        await session.commit()

    stats = _subject_stats(outcome.output.entities, entity)
    credits = int(stats.get("credits", 0)) if stats else 0
    total = stats.get("total") if stats else None
    await events.emit(
        RunEventType.PIVOT_RESULT,
        {
            "wave": wave,
            "step": step_id,
            "transform_id": spec.id,
            "entity_id": entity_id,
            **merged.summary,
            "new_entity_ids": [str(i) for i in merged.new_entity_ids],
            "new_relationship_ids": [str(i) for i in merged.new_relationship_ids],
            "expanded": outcome.expanded,
            "aggregated_types": list(outcome.aggregated_types),
            "fanout_total": total,
            "credits": credits,
            "message": _result_message(spec.id, merged.summary, outcome.aggregated_types, stats),
        },
    )
    for flagged in injection_flags(outcome.output.entities):
        await events.emit(RunEventType.INJECTION_FLAGGED, flagged)
    return StepResult(
        credits=credits,
        summary=merged.summary,
        total=total if isinstance(total, int) else None,
        expanded=outcome.expanded,
        aggregated_types=outcome.aggregated_types,
    )


async def query_step(
    *,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    resolved: list[list[Any]],
    rendered: str,
    facets: list[str],
    anchor_id: str | None,
    deps: EngineDeps,
    events: EventLog,
    wave: int,
    rationale: str,
    step_id: str | None = None,
    expected_value: str | None = None,
    stop_requested: bool = False,
    search_limit: int = QUERY_SEARCH_LIMIT,
    tolerate_errors: bool = False,
    planned_extra: dict[str, Any] | None = None,
    gate: Gate | None = None,
    source: str = "shodan",
    # T2.18.d (ADR-0006): origin of each literal (entity_ref / analyst / planner), aligned with
    # the resolved clauses; recorded in the event, never the raw text someone wrote.
    origins: list[dict[str, Any]] | None = None,
    # T2.17.d: stop after the free count (a hunt testing a signature).
    count_only: bool = False,
    # The query as events may show it, when `rendered` holds a withheld token (ADR-0006).
    display: str | None = None,
    # T2.25.e: Censys / Modat clauses kept on one service (`host.services: ( … )`,
    # `same_service( … )`).
    same_service: bool = False,
) -> StepResult:
    """Shodan: free count first; the 1-credit search only when 0 < total <= search_limit.
    Censys/urlscan (analyst query runs only, T2.07.b): see `_probe_query_step`."""
    from tia.engine.runs import RunError  # local: runs imports this module

    if source != "shodan":
        return await _probe_query_step(
            source=source,
            run_id=run_id,
            case_id=case_id,
            resolved=resolved,
            rendered=rendered,
            anchor_id=anchor_id,
            deps=deps,
            events=events,
            wave=wave,
            rationale=rationale,
            step_id=step_id,
            expected_value=expected_value,
            stop_requested=stop_requested,
            search_limit=search_limit,
            tolerate_errors=tolerate_errors,
            planned_extra=planned_extra,
            gate=gate,
            origins=origins,
            count_only=count_only,
            display=display,
            same_service=same_service,
        )
    if same_service:
        raise RunError("a one-service query is for Censys or Modat")
    client = deps.sources.get("shodan")
    if not isinstance(client, ShodanSourceClient) or not client.enabled:
        raise RunError("Shodan is not configured (missing API key?)")
    anchor: dict[str, Any] | None = None
    if anchor_id:
        from tia.db.models import Entity

        async with deps.session_factory() as session:
            row = await session.get(Entity, uuid.UUID(str(anchor_id)))
            if row is not None and row.case_id == case_id:
                anchor = {"type": row.type, "value": row.value}

    shown = display or rendered
    await events.emit(
        RunEventType.PIVOT_PLANNED,
        {
            "wave": wave,
            "step": step_id,
            "transform_id": QUERY_TRANSFORM_ID,
            "source": "shodan",
            "entity_id": anchor_id,
            "query": shown,
            **({"literals": origins} if origins is not None else {}),
            "estimated_credits": 0 if count_only else 1,
            "rationale": rationale,
            "expected_value": expected_value,
            **(planned_extra or {}),
            "message": f"Shodan query: {shown}",
        },
    )
    if stop_requested:
        reason = "stopped by the analyst before the query was sent"
        await emit_skip(events, QUERY_TRANSFORM_ID, anchor_id, reason)
        return StepResult(skipped_reason=reason)
    if gate is not None and (cancel := await gate()) is not None:
        await emit_skip(
            events, QUERY_TRANSFORM_ID, anchor_id, cancel[0], retryable=cancel[1], step=step_id
        )
        return StepResult(skipped_reason=cancel[0])

    await events.emit(
        RunEventType.PIVOT_EXECUTING,
        {
            "transform_id": QUERY_TRANSFORM_ID,
            "source": "shodan",
            "query": shown,
            "message": "Counting matches (free)",
        },
    )
    try:
        stats = await client.count_stats(resolved, facets)
    except Exception as exc:
        if not tolerate_errors:
            raise
        reason = f"shodan unavailable ({type(exc).__name__})"
        await emit_skip(events, QUERY_TRANSFORM_ID, anchor_id, reason, retryable=True)
        return StepResult(skipped_reason=reason)
    total = stats.get("total")
    top = {name: rows[:3] for name, rows in (stats.get("facets") or {}).items()}
    if not total or total > search_limit or count_only:
        if not total:
            reason = "no host matches"
        elif total > search_limit:
            reason = (
                f"{total} hosts: above {search_limit}; refine the query "
                "(search skipped, no credit spent)"
            )
        else:
            reason = f"{total} hosts counted (no search, no credit spent)"
        await emit_skip(
            events, QUERY_TRANSFORM_ID, anchor_id, reason, fanout_total=total, facets=top
        )
        return StepResult(
            skipped_reason=reason, total=total if isinstance(total, int) else None, facets=top
        )

    params: dict[str, Any] = {"op": "search", "filters": resolved}
    if anchor is not None:
        params["subject"] = anchor
    try:
        with trace_fetches() as fetched:
            result = await client.fetch(
                SourceQuery(source="shodan", normalised_key=f"query:{rendered}", params=params)
            )
    except Exception as exc:
        if not tolerate_errors:
            raise
        reason = f"shodan unavailable ({type(exc).__name__})"
        await emit_skip(events, QUERY_TRANSFORM_ID, anchor_id, reason, retryable=True)
        return StepResult(skipped_reason=reason)
    return await _merge_query_result(
        run_id=run_id,
        case_id=case_id,
        source="shodan",
        result=result,
        rendered=rendered,
        anchor_id=anchor_id,
        deps=deps,
        events=events,
        wave=wave,
        step_id=step_id,
        total=total,
        # A search served from the 24h cache spends no Shodan credit, so it charges none to the
        # run's budget (code review 2026-11-30); a client that does not report counts as sent.
        credits=1 if _sent(fetched) else 0,
        unit="hosts",
        facets=top,
        display=shown,
    )


async def _probe_query_step(
    *,
    source: str,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    resolved: list[list[Any]],
    rendered: str,
    anchor_id: str | None,
    deps: EngineDeps,
    events: EventLog,
    wave: int,
    rationale: str,
    step_id: str | None,
    expected_value: str | None,
    stop_requested: bool,
    search_limit: int,
    tolerate_errors: bool,
    planned_extra: dict[str, Any] | None,
    gate: Gate | None,
    origins: list[dict[str, Any]] | None = None,
    count_only: bool = False,
    display: str | None = None,
    same_service: bool = False,
) -> StepResult:
    """Censys, urlscan and Modat have no free count (T2.07.b): one probe, a search of one page,
    carries the total and the first page. It is merged only when 0 < total <= the page, the
    same rule as their catalog transforms; above it the probe is spent but nothing expands.
    `count_only` (a hunt counting a ZoomEye signature, T2.23.c): the one-record probe only,
    nothing merged. `display`: the query as events may show it (a withheld token, ADR-0006)."""
    from tia.engine.runs import RunError  # local: runs imports this module

    transform_id = QUERY_TRANSFORM_IDS[source]
    client = deps.sources.get(source)
    probe_clients = (
        CensysSourceClient
        | UrlscanSourceClient
        | ModatSourceClient
        | NetlasSourceClient
        | ZoomEyeSourceClient
    )
    if not isinstance(client, probe_clients) or not client.enabled:
        raise RunError(f"{source} is not configured (missing API key?)")
    if count_only and not isinstance(client, ZoomEyeSourceClient):
        raise RunError(f"{source} has no count: a hunt counts on Shodan or ZoomEye only")
    label = SOURCE_LABELS[source]
    cost = "1 point (count only)" if count_only else PROBE_COST[source]
    shown = display or rendered
    await events.emit(
        RunEventType.PIVOT_PLANNED,
        {
            "wave": wave,
            "step": step_id,
            "transform_id": transform_id,
            "source": source,
            "entity_id": anchor_id,
            "query": shown,
            **({"literals": origins} if origins is not None else {}),
            "estimated_credits": PROBE_CREDITS[source],
            "rationale": rationale,
            "expected_value": expected_value,
            **(planned_extra or {}),
            "message": f"{label} query: {shown}",
        },
    )
    if stop_requested:
        reason = "stopped by the analyst before the query was sent"
        await emit_skip(events, transform_id, anchor_id, reason)
        return StepResult(skipped_reason=reason)
    if gate is not None and (cancel := await gate()) is not None:
        await emit_skip(
            events, transform_id, anchor_id, cancel[0], retryable=cancel[1], step=step_id
        )
        return StepResult(skipped_reason=cancel[0])
    requests = 1 if count_only else PROBE_REQUESTS.get(source, 1)
    quota = requests if source in deps.daily_quotas else 0
    held: _Reserved | None = None
    if quota:
        reserved = await _reserve_requests(deps, case_id, transform_id, source, rendered, quota)
        if isinstance(reserved, str):
            await emit_skip(events, transform_id, anchor_id, reserved, retryable=True)
            return StepResult(skipped_reason=reserved)
        held = reserved

    size = min(search_limit, QUERY_SEARCH_LIMIT, PROBE_PAGE_LIMIT.get(source, QUERY_SEARCH_LIMIT))
    await events.emit(
        RunEventType.PIVOT_EXECUTING,
        {
            "transform_id": transform_id,
            "source": source,
            "query": shown,
            "message": (
                f"Counting on {label} ({cost})"
                if count_only
                else f"Searching {label}: total + first {size} results ({cost})"
            ),
        },
    )
    try:
        if isinstance(client, NetlasSourceClient):
            result, stats = await client.probe(resolved)  # count, then one page
        elif isinstance(client, ZoomEyeSourceClient):
            # 1 record, then a page (none when counting)
            result, stats = await client.probe(resolved, size=size, search=not count_only)
        elif isinstance(client, CensysSourceClient | ModatSourceClient):
            result, stats = await client.search_page(
                resolved, page_size=size, same_service=same_service
            )
        else:
            result, stats = await client.search_page(resolved, size=size)
    except Exception as exc:
        if held is not None:  # a failed request still counts against the provider's quota
            await _settle_requests(deps, held, sent=True)
        if isinstance(exc, SourceQuotaError):  # budget, wallet or plan limit: skip, retryable
            await emit_skip(events, transform_id, anchor_id, str(exc)[:200], retryable=True)
            return StepResult(skipped_reason=str(exc)[:200])
        if not tolerate_errors:
            raise
        reason = f"{source} unavailable ({type(exc).__name__})"
        await emit_skip(events, transform_id, anchor_id, reason, retryable=True)
        return StepResult(skipped_reason=reason)
    if held is not None:  # query runs are never cached: the request was sent
        await _settle_requests(deps, held, sent=True)

    credits = int(stats.get("credits") or 0)
    raw_total = stats.get("total")
    total = raw_total if isinstance(raw_total, int) and not isinstance(raw_total, bool) else None
    if count_only and total is not None:
        reason = f"{total} results counted (probe: 1 point; nothing added)"
        await emit_skip(events, transform_id, anchor_id, reason, fanout_total=total)
        return StepResult(skipped_reason=reason, total=total)
    if total is None or not 0 < total <= size:
        if total is None:  # fail closed: never expand a page whose size we cannot judge
            reason = f"the {label} response carried no total: nothing expanded"
        elif total == 0:
            reason = "no match"
        else:
            reason = (
                f"{total} results: above {size}; refine the query "
                f"(the probe was spent: {cost}; nothing expanded)"
            )
        await emit_skip(
            events, transform_id, anchor_id, reason, fanout_total=total, credits=credits
        )
        return StepResult(skipped_reason=reason, total=total, credits=credits)
    return await _merge_query_result(
        run_id=run_id,
        case_id=case_id,
        source=source,
        result=result,
        rendered=rendered,
        anchor_id=anchor_id,
        deps=deps,
        events=events,
        wave=wave,
        step_id=step_id,
        total=total,
        credits=credits,
        unit="results",
        facets={},
        display=display,
    )


_HOST_TYPES = frozenset({"ipv4", "ipv6", "domain", "url"})


def query_priors(output: TransformOutput, source: str, specs: Mapping[str, TransformSpec]) -> None:
    """Each query-result link gets the prior of the source's own transform from the trait it
    shares (code review F-019): a JARM link of a Shodan query is as strong as
    `shodan.jarm_to_hosts`, never a constant. A link whose trait no transform pivots on stays
    `medium`."""
    priors: dict[str, str] = {}
    rank = {"low": 1, "medium": 2, "high": 3}
    for spec in specs.values():
        if spec.source != source:
            continue
        current = priors.get(spec.input.value)
        if current is None or rank[spec.pivot_strength_prior] > rank[current]:
            priors[spec.input.value] = spec.pivot_strength_prior
    types = {str(e.get("value")): str(e.get("type")) for e in output.entities}
    for rel in output.relationships:
        ends = [types.get(str(rel.get(k)), "") for k in ("src", "dst")]
        traits = [t for t in ends if t and t not in _HOST_TYPES]
        found = [priors[t] for t in traits if t in priors]
        prior = max(found, key=lambda p: rank[p]) if found else "medium"
        attrs = rel.get("attributes")
        if not isinstance(attrs, dict):
            attrs = {}
            rel["attributes"] = attrs
        attrs["strength"] = prior


async def _merge_query_result(
    *,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    source: str,
    result: SourceResult,
    rendered: str,
    anchor_id: str | None,
    deps: EngineDeps,
    events: EventLog,
    wave: int,
    step_id: str | None,
    total: int,
    credits: int,
    unit: str,
    facets: dict[str, Any],
    display: str | None = None,
) -> StepResult:
    """Noise-annotate and merge one page of query results, with audit and events."""
    transform_id = QUERY_TRANSFORM_IDS[source]
    output = deps.noise.annotate(
        TransformOutput(entities=result.entities, relationships=result.relationships)
    )
    query_priors(output, source, load_transform_specs(deps.catalog_dir))
    async with deps.session_factory() as session:
        merged = await merge_output(
            session,
            case_id=case_id,
            output=output,
            source=source,
            transform_id=transform_id,
            query=rendered,
            raw_blob_ref=result.raw_blob_ref,
            strength=None,  # per link, from `query_priors` (F-019)
        )
        await record_audit(
            session,
            category="run",
            action="query",
            case_id=case_id,
            payload={
                "run_id": str(run_id),
                "source": source,
                "query": display or rendered,
                **merged.summary,
            },
        )
        await session.commit()
    await events.emit(
        RunEventType.PIVOT_RESULT,
        {
            "wave": wave,
            "step": step_id,
            "transform_id": transform_id,
            "entity_id": anchor_id,
            **merged.summary,
            "new_entity_ids": [str(i) for i in merged.new_entity_ids],
            "new_relationship_ids": [str(i) for i in merged.new_relationship_ids],
            "expanded": True,
            "aggregated_types": [],
            "fanout_total": total,
            "credits": credits,
            "facets": facets,
            "message": (
                f"{SOURCE_LABELS[source]} query: {total} {unit}, "
                f"{merged.summary['new_entities']} new entities, "
                f"{merged.summary['new_relationships']} new links"
            ),
        },
    )
    for flagged in injection_flags(output.entities):
        await events.emit(RunEventType.INJECTION_FLAGGED, flagged)
    return StepResult(
        credits=credits, summary=merged.summary, total=total, expanded=True, facets=facets
    )


def _subject_stats(entities: list[dict[str, Any]], entity: dict[str, Any]) -> dict[str, Any]:
    for e in entities:
        if e["type"] == entity["type"] and e["value"] == entity["value"]:
            stats = (e.get("attributes") or {}).get("pivot_stats")
            return stats if isinstance(stats, dict) else {}
    return {}


def injection_flags(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for e in entities:
        fields = (e.get("attributes") or {}).get("injection_flags")
        if fields:
            out.append(
                {
                    "entity_type": e["type"],
                    "entity_value": e["value"],
                    "fields": list(fields),
                    "message": (
                        f"Possible LLM-targeted content in {', '.join(fields)} of {e['type']} "
                        f"{e['value']} (quarantined, shown as text only)"
                    ),
                }
            )
    return out


def _result_message(
    transform_id: str, summary: dict[str, int], aggregated: tuple[str, ...], stats: dict[str, Any]
) -> str:
    parts = [
        f"{transform_id}: {summary['new_entities']} new entities, "
        f"{summary['new_relationships']} new links"
    ]
    if aggregated:
        parts.append(f"fan-out aggregated ({', '.join(aggregated)})")
    if stats and stats.get("expanded") is False:
        parts.append(str(stats.get("reason")))
    return "; ".join(parts)
