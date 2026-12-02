"""Trend snapshots of a trends case (T1.38, ADR-0013).

A snapshot reads the rules of the framework cases its trends case lists: every Shodan query of
their validated rules (T2.29, ADR-0017; one per alternative of an Athar rule). For each it runs:

1. a free `host/count` with the configured facets;
2. the hosts the case already holds for that rule (free);
3. a one-page search only when `0 < total <= search_max_total`, the total changed since the last
   snapshot that searched it, and the credit cap (`shodan_search_credits`, 10 by default) allows.

It then enriches the unique IPs (`tia.trends.metadata`). It is its own job (`trend_snapshots`),
not a run: a run's case is the case it writes to, and a snapshot writes to none. Status goes
queued -> running -> completed | failed only through `transition`. A failure keeps what was
gathered; `recover_orphaned_snapshots` closes a snapshot a dead worker left `running`.

Never here: an LLM, a graph write, a planner, or a query sent as stored (each validated rule is
converted by `tia.athar.convert` and re-rendered through the Shodan validators, ADR-0006).
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.kinds import CaseKind
from tia.contracts.sources import SourceQuery
from tia.db.models import (
    Case,
    CaseRule,
    CodeAnalysis,
    Entity,
    Observation,
    TrendHost,
    TrendSnapshot,
    TrendSnapshotHeuristic,
)
from tia.engine.runs import SessionFactory
from tia.gateway.sources.shodan.client import render_query
from tia.graph.vocabulary import EntityType
from tia.rules.athar import shodan_branches
from tia.trends.config import TrendsConfig
from tia.trends.frameworks import TrendError, selected_ids, tlp_rank
from tia.trends.metadata import canonical_ip, enrich, screened

log = structlog.get_logger(__name__)

ACTIVE = ("queued", "running")
TRANSITIONS: dict[str, frozenset[str]] = {
    "queued": frozenset({"running", "failed"}),
    "running": frozenset({"completed", "failed"}),
    "completed": frozenset(),
    "failed": frozenset(),
}
INTERRUPTED = "the worker stopped before the snapshot finished"
IP_TYPES = (EntityType.IPV4.value, EntityType.IPV6.value)

CreditProbe = Callable[[], Awaitable[int | None]]


__all__ = ["ACTIVE", "TrendError", "tlp_rank"]


def transition(snapshot: TrendSnapshot, status: str) -> None:
    if status not in TRANSITIONS.get(snapshot.status, frozenset()):
        raise TrendError(f"a {snapshot.status} snapshot cannot become {status}")
    snapshot.status = status
    if status in ("completed", "failed"):
        snapshot.finished_at = datetime.now(UTC)


@dataclass(frozen=True)
class SnapshotRequest:
    """The framework cases to read (never empty: no list means nothing to read) and the highest
    TLP read, the trends case's own."""

    case_ids: tuple[uuid.UUID, ...]
    max_tlp: str


@dataclass(frozen=True)
class Heuristic:
    """One Shodan query a snapshot reads: from one alternative of a validated rule."""

    id: uuid.UUID
    name: str
    clauses: list[list[Any]]


@dataclass(frozen=True)
class Selection:
    pairs: list[tuple[Case, Heuristic]]
    above_tlp: int  # framework cases left out because of their TLP

    @property
    def cases(self) -> int:
        return len({case.id for case, _ in self.pairs})


def heuristic_id(rule: CaseRule, index: int) -> uuid.UUID:
    """One Shodan query of one version of a rule: an edit starts a new history."""
    return uuid.uuid5(rule.id, f"v{rule.version}:{index}")


def heuristics(rule: CaseRule) -> list[Heuristic]:
    """A validated rule's Shodan queries (clauses rendered by the Shodan validators later)."""
    try:
        branches = shodan_branches(rule.yaml or "")
    except Exception:  # noqa: BLE001 - a rule a newer Athar refuses is skipped, not fatal
        log.info("trends.rule_unreadable")
        return []
    many = len(branches) > 1
    return [
        Heuristic(
            id=heuristic_id(rule, i),
            name=(f"{rule.name} (alternative {i + 1})" if many else rule.name)[:120],
            clauses=clauses,
        )
        for i, clauses in enumerate(branches)
        if clauses
    ]


async def select_heuristics(session: AsyncSession, request: SnapshotRequest) -> Selection:
    """The Shodan queries of the listed framework cases' validated rules, within the
    request's TLP."""
    if not request.case_ids:
        return Selection(pairs=[], above_tlp=0)
    cases = list(
        await session.scalars(
            select(Case).where(Case.kind == CaseKind.FRAMEWORK.value, Case.id.in_(request.case_ids))
        )
    )
    ceiling = tlp_rank(request.max_tlp)
    kept = [c for c in cases if tlp_rank(c.tlp) <= ceiling]
    by_id = {c.id: c for c in kept}
    pairs: list[tuple[Case, Heuristic]] = []
    if by_id:
        rules = await session.scalars(
            select(CaseRule)
            .where(CaseRule.case_id.in_(list(by_id)), CaseRule.status == "validated")
            .order_by(CaseRule.created_at)
        )
        pairs = [(by_id[r.case_id], h) for r in rules for h in heuristics(r)]
    return Selection(pairs=pairs, above_tlp=len(cases) - len(kept))


def max_credits(selection: Selection, config: TrendsConfig) -> int:
    """Worst case: every heuristic needs its one-page search, up to the cap."""
    return min(config.shodan_search_credits, len(selection.pairs))


async def request_for(session: AsyncSession, case: Case) -> SnapshotRequest:
    """What a snapshot of this trends case reads now."""
    return SnapshotRequest(case_ids=tuple(await selected_ids(session, case)), max_tlp=case.tlp)


async def estimate(session: AsyncSession, case: Case, config: TrendsConfig) -> dict[str, Any]:
    request = await request_for(session, case)
    selection = await select_heuristics(session, request)
    without_rules = len(request.case_ids) - selection.above_tlp - selection.cases
    return {
        "frameworks": len(request.case_ids),
        "cases": selection.cases,
        "heuristics": len(selection.pairs),
        "cases_above_tlp": selection.above_tlp,
        "cases_without_rules": max(0, without_rules),
        "max_shodan_credits": max_credits(selection, config),
        "credit_cap": config.shodan_search_credits,
        "ipdb_cap": config.ipdb_per_snapshot,
        "facets": list(config.facets),
        "message": (
            f"{len(selection.pairs)} Shodan rules in {selection.cases} framework cases: free "
            f"counts, then at most {max_credits(selection, config)} Shodan search credits"
        ),
    }


async def create_snapshot(
    session: AsyncSession,
    case: Case,
    config: TrendsConfig,
    *,
    credits_confirmed: bool,
    user_id: uuid.UUID | None,
) -> TrendSnapshot:
    busy = await session.scalar(select(TrendSnapshot.id).where(TrendSnapshot.status.in_(ACTIVE)))
    if busy is not None:
        raise TrendError("A snapshot is already queued or running.")
    request = await request_for(session, case)
    if not request.case_ids:
        raise TrendError("Add framework cases to this trends case first.")
    selection = await select_heuristics(session, request)
    if not selection.pairs:
        raise TrendError(
            "No rule to read: validate a rule in the framework cases' Rules tab first."
        )
    worst = max_credits(selection, config)
    if worst and not credits_confirmed:
        raise TrendError(f"This snapshot may spend up to {worst} Shodan credits: confirm first.")
    snapshot = TrendSnapshot(
        case_id=case.id,
        status="queued",
        params={
            "case_ids": [str(c) for c in request.case_ids],
            "max_tlp": request.max_tlp,
            "facets": list(config.facets),
            "max_credits": worst,
        },
        progress={"message": "Queued"},
        baseline={},
        tlp=max((c.tlp for c, _ in selection.pairs), key=tlp_rank),
        user_id=user_id,
    )
    session.add(snapshot)
    await session.flush()
    await record_audit(
        session,
        category="trends",
        action="snapshot_create",
        case_id=case.id,
        payload={
            "snapshot_id": str(snapshot.id),
            "cases": selection.cases,
            "heuristics": len(selection.pairs),
            "max_credits": worst,
            "max_tlp": request.max_tlp,
        },
    )
    await session.commit()
    return snapshot


# --- execution --------------------------------------------------------------------------------


def _clip_facets(raw: Mapping[str, Any], top: int) -> dict[str, list[dict[str, Any]]]:
    """Facet buckets -> [{value, count, flagged}], values screened like other source text."""
    out: dict[str, list[dict[str, Any]]] = {}
    for name, rows in raw.items():
        kept = []
        for row in (rows or [])[:top]:
            if not isinstance(row, dict) or not isinstance(row.get("count"), int):
                continue
            value = facet_value(str(name), str(row.get("value") or ""))
            if not value:
                continue
            flagged = bool(screened({"v": value}).get("injection_flags"))
            kept.append({"value": value, "count": row["count"], "flagged": flagged})
        out[str(name)] = kept
    return out


def facet_value(facet: str, value: str) -> str:
    """Shodan answers ASNs as `as16509`: the dashboard shows `AS16509`."""
    value = value.strip()[:200]
    if facet == "asn" and value.lower().startswith("as") and value[2:].isdigit():
        return f"AS{int(value[2:])}"
    return value


async def default_credit_probe() -> int | None:
    """Live Shodan query credits from `/api-info` (free), or None when unknown."""
    from tia.gateway.sources.accounts import TIMEOUT_S, check_shodan
    from tia.secrets.store import get_secret_store

    key = get_secret_store().get_secret("shodan")
    if not key:
        return None
    async with httpx.AsyncClient(timeout=TIMEOUT_S, follow_redirects=False) as http:
        try:
            check = await check_shodan(http, key)
        except ConnectionError:
            return None
    remaining = check.quota.get("remaining")
    return remaining if isinstance(remaining, int) else None


async def _save_progress(factory: SessionFactory, snapshot_id: uuid.UUID, **changes: Any) -> None:
    async with factory() as session:
        row = await session.get(TrendSnapshot, snapshot_id)
        if row is None:
            return
        for key, value in changes.items():
            if key == "progress":
                row.progress = {**(row.progress or {}), **value}
            else:
                setattr(row, key, value)
        await session.commit()


async def _claim(factory: SessionFactory, snapshot_id: uuid.UUID) -> bool:
    async with factory() as session:
        claimed = await session.execute(
            update(TrendSnapshot)
            .where(TrendSnapshot.id == snapshot_id, TrendSnapshot.status == "queued")
            .values(status="running")
        )
        await session.commit()
        return bool(getattr(claimed, "rowcount", 0))


async def _baseline(client: Any, config: TrendsConfig) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for baseline in config.baselines:
        facets = [f"{f}:100" for f in baseline.facets]
        try:
            stats = await client.count_stats([list(c) for c in baseline.query], facets)
        except Exception as exc:  # noqa: BLE001 - no baseline only means no lift
            log.info("trends.baseline_failed", error=type(exc).__name__)
            continue
        total = stats.get("total")
        if not isinstance(total, int) or total <= 0:
            continue
        clipped = _clip_facets(stats.get("facets") or {}, 100)
        for facet in baseline.facets:
            out[facet] = {
                "total": total,
                "values": {r["value"]: r["count"] for r in clipped.get(facet, [])},
            }
    return out


async def _known_hosts(factory: SessionFactory, case_id: uuid.UUID, rendered: str) -> set[str]:
    """IPs the case already holds from this exact rule (free): its Shodan observations."""
    async with factory() as session:
        rows = await session.execute(
            select(Entity.value)
            .join(Observation, Observation.entity_id == Entity.id)
            .where(
                Entity.case_id == case_id,
                Entity.type.in_(IP_TYPES),
                Observation.case_id == case_id,
                Observation.source == "shodan",
                Observation.query == rendered,
            )
        )
        out: set[str] = set()
        for (value,) in rows:
            try:
                out.add(canonical_ip(str(value)))
            except ValueError:
                continue
        return out


async def _last_search(
    factory: SessionFactory, rule_id: uuid.UUID, snapshot_id: uuid.UUID
) -> tuple[int | None, set[str]]:
    """The total and hosts of the last completed snapshot that searched this query."""
    async with factory() as session:
        row = await session.scalar(
            select(TrendSnapshotHeuristic)
            .join(TrendSnapshot, TrendSnapshot.id == TrendSnapshotHeuristic.snapshot_id)
            .where(
                TrendSnapshotHeuristic.rule_id == rule_id,
                TrendSnapshotHeuristic.outcome.in_(("searched", "unchanged")),
                TrendSnapshot.status == "completed",
                TrendSnapshot.id != snapshot_id,
            )
            .order_by(TrendSnapshotHeuristic.created_at.desc())
            .limit(1)
        )
        if row is None:
            return None, set()
        hosts = await session.scalars(
            select(TrendHost).where(TrendHost.snapshot_id == row.snapshot_id)
        )
        return row.total, {h.ip for h in hosts if str(row.id) in (h.heuristic_ids or [])}


async def _commits(factory: SessionFactory, case_id: uuid.UUID) -> list[str]:
    async with factory() as session:
        shas = await session.scalars(
            select(CodeAnalysis.commit_sha)
            .where(CodeAnalysis.case_id == case_id, CodeAnalysis.commit_sha.is_not(None))
            .order_by(CodeAnalysis.created_at)
        )
        return [s for s in dict.fromkeys(shas) if s][:10]


async def _search_ips(client: Any, resolved: list[Any], rendered: str) -> set[str]:
    result = await client.fetch(
        SourceQuery(
            source="shodan",
            normalised_key=f"trends:{rendered}",
            params={"op": "search", "filters": resolved},
        )
    )
    out: set[str] = set()
    for entity in result.entities:
        if entity.get("type") in IP_TYPES:
            try:
                out.add(canonical_ip(str(entity.get("value"))))
            except ValueError:
                continue
    return out


async def execute_snapshot(
    snapshot_id: uuid.UUID,
    *,
    factory: SessionFactory,
    sources: Mapping[str, Any],
    daily_quotas: Mapping[str, int],
    config: TrendsConfig,
    credit_probe: CreditProbe = default_credit_probe,
) -> str:
    """Run one queued snapshot to the end. Returns its final status."""
    if not await _claim(factory, snapshot_id):
        return "skipped"
    try:
        await _run(
            snapshot_id,
            factory=factory,
            sources=sources,
            daily_quotas=daily_quotas,
            config=config,
            credit_probe=credit_probe,
        )
    except BaseException as exc:
        await _finish(factory, snapshot_id, "failed", f"Snapshot failed ({type(exc).__name__})")
        if not isinstance(exc, Exception):
            raise  # cancellation: closed as failed, then propagate
        log.warning("trends.snapshot_failed", error=type(exc).__name__)
        return "failed"
    await _finish(factory, snapshot_id, "completed", None)
    return "completed"


async def _finish(
    factory: SessionFactory, snapshot_id: uuid.UUID, status: str, message: str | None
) -> None:
    async with factory() as session:
        row = await session.get(TrendSnapshot, snapshot_id)
        if row is None or row.status != "running":
            return
        transition(row, status)
        if message:
            row.progress = {**(row.progress or {}), "message": message}
        await record_audit(
            session,
            category="trends",
            action=f"snapshot_{status}",
            case_id=row.case_id,
            payload={
                "snapshot_id": str(snapshot_id),
                "credits_used": row.credits_used,
                "ipdb_requests": row.ipdb_requests,
                "heuristics": (row.progress or {}).get("heuristics_done", 0),
                "unique_ips": (row.progress or {}).get("unique_ips", 0),
            },
            user_id=row.user_id,
        )
        await session.commit()


async def _run(
    snapshot_id: uuid.UUID,
    *,
    factory: SessionFactory,
    sources: Mapping[str, Any],
    daily_quotas: Mapping[str, int],
    config: TrendsConfig,
    credit_probe: CreditProbe,
) -> None:
    async with factory() as session:
        snapshot = await session.get(TrendSnapshot, snapshot_id)
        assert snapshot is not None
        params = dict(snapshot.params or {})
        request = SnapshotRequest(
            case_ids=tuple(uuid.UUID(c) for c in params.get("case_ids") or []),
            max_tlp=str(params.get("max_tlp") or "CLEAR"),
        )
        selection = await select_heuristics(session, request)
        work = [(c.id, c.title, c.tlp, h.id, h.name, h.clauses) for c, h in selection.pairs]

    shodan = sources.get("shodan")
    if shodan is None or not getattr(shodan, "enabled", False):
        raise TrendError("Shodan is not configured (no key)")

    await _save_progress(
        factory,
        snapshot_id,
        progress={"message": "Counting the baseline (free)", "heuristics": len(work)},
    )
    await _save_progress(factory, snapshot_id, baseline=await _baseline(shodan, config))

    credits_left = min(config.shodan_search_credits, int(params.get("max_credits") or 0))
    probed = False
    credits_used = 0
    hosts: dict[str, dict[str, set[str]]] = {}
    facets = [f"{f}:{config.top_values}" for f in config.facets]

    for index, (case_id, title, tlp, sig_id, name, clauses) in enumerate(work, start=1):
        await _save_progress(
            factory,
            snapshot_id,
            progress={"message": f"Rule {index} of {len(work)}", "heuristics_done": index - 1},
        )
        row = TrendSnapshotHeuristic(
            snapshot_id=snapshot_id,
            case_id=case_id,
            rule_id=sig_id,
            name=name[:120],
            case_title=title[:500],
            case_tlp=tlp,
            commits=await _commits(factory, case_id),
            facets={},
            outcome="counted",
            credits=0,
        )
        found: dict[str, str] = {}
        try:
            resolved_list = [list(c) for c in clauses]
            rendered = render_query(resolved_list)
            row.query = rendered
            stats = await shodan.count_stats(resolved_list, facets)
        except ValueError as exc:
            row.outcome = "error"
            row.query = row.query or ""
            log.info("trends.heuristic_invalid", error=type(exc).__name__)
        except Exception as exc:  # noqa: BLE001 - a failed count skips this heuristic only
            row.outcome = "error"
            log.info("trends.count_failed", error=type(exc).__name__)
        else:
            total = stats.get("total") if isinstance(stats.get("total"), int) else None
            row.total = total
            row.facets = _clip_facets(stats.get("facets") or {}, config.top_values)
            for ip in await _known_hosts(factory, case_id, rendered):
                found[ip] = "case"
            if not total:
                row.outcome = "no_match"
            elif total > config.search_max_total:
                row.outcome = "too_many"
            else:
                last_total, last_hosts = await _last_search(factory, sig_id, snapshot_id)
                if last_total == total and last_hosts:
                    row.outcome = "unchanged"
                    for ip in last_hosts:
                        found.setdefault(ip, "search")
                else:
                    if not probed:
                        probed = True
                        live = await credit_probe()
                        if live is not None:
                            credits_left = min(credits_left, live)
                    if credits_left <= 0:
                        row.outcome = "capped"
                    else:
                        credits_left -= 1
                        credits_used += 1
                        row.credits = 1
                        try:
                            ips = await _search_ips(shodan, resolved_list, rendered)
                        except Exception as exc:  # noqa: BLE001 - the credit may be spent
                            row.outcome = "error"
                            log.info("trends.search_failed", error=type(exc).__name__)
                        else:
                            row.outcome = "searched"
                            for ip in ips:
                                found.setdefault(ip, "search")
        async with factory() as session:
            session.add(row)
            await session.commit()
            row_id = str(row.id)
        for ip, origin in found.items():
            entry = hosts.setdefault(ip, {"heuristics": set(), "origins": set()})
            entry["heuristics"].add(row_id)
            entry["origins"].add(origin)
        await _save_progress(factory, snapshot_id, credits_used=credits_used)

    async with factory() as session:
        for ip, entry in sorted(hosts.items()):
            session.add(
                TrendHost(
                    snapshot_id=snapshot_id,
                    ip=ip,
                    heuristic_ids=sorted(entry["heuristics"]),
                    origins=sorted(entry["origins"]),
                )
            )
        await session.commit()

    to_enrich = sorted(hosts)[: config.max_ips]
    await _save_progress(
        factory,
        snapshot_id,
        progress={
            "message": f"Reading metadata for {len(to_enrich)} IPs (RIPEstat, ip-db.com)",
            "heuristics_done": len(work),
            "unique_ips": len(hosts),
            "ips_over_cap": max(0, len(hosts) - len(to_enrich)),
        },
    )
    stats = await enrich(
        to_enrich,
        factory=factory,
        sources=sources,
        daily_quotas=daily_quotas,
        cache_days=config.metadata_cache_days,
        ipdb_cap=config.ipdb_per_snapshot,
    )
    await _save_progress(
        factory,
        snapshot_id,
        ipdb_requests=stats.ipdb_requests,
        progress={
            "message": "Snapshot complete",
            "ripestat_requests": stats.ripestat_requests,
            "metadata_failures": stats.failures,
            "metadata_pending": len(stats.pending),
            **({"metadata_note": stats.ipdb_stopped} if stats.ipdb_stopped else {}),
        },
    )


async def recover_orphaned_snapshots(factory: SessionFactory) -> int:
    """At worker start, a snapshot still `running` was left by a dead worker: close it."""
    async with factory() as session:
        rows = list(
            await session.scalars(select(TrendSnapshot).where(TrendSnapshot.status == "running"))
        )
        for row in rows:
            transition(row, "failed")
            row.progress = {**(row.progress or {}), "message": f"Snapshot failed: {INTERRUPTED}"}
        await session.commit()
    return len(rows)
