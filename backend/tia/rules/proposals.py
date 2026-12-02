"""The rules TIA proposes for a case, computed on read (T2.29, ADR-0017).

Like the scores, a proposal is a pure function of what the case holds today, so it always
matches the latest analysis or graph; only the analyst's decisions are stored (`CaseRule`).

- framework case: the Athar family rule and its variants of the latest completed analysis of
  each repository (`tia.athar.produce.framework_rules`, the T2.25.d producer); an analysis the
  repository qualification stopped (T2.28) proposes nothing;
- pivot case: the Athar rules of each scored cluster, one per service
  (`tia.athar.produce.attach_to_outcome`, the outcome's producer). A trait Shodan counted on
  more hosts than the prevalence threshold makes no rule, and each rule is counted for free
  (cached per process): one whose every Shodan query is above the threshold is `too_broad`,
  listed apart with its counts instead of being proposed (T2.25.j, measure 3 of T2.25.i).

Every rule is written by code from typed values; the LLM never writes one (spec §9.2). A key
names a proposal stably while its inputs do not change: `code:<analysis run>:<rule id>` or
`cluster:<cluster key>:<rule id>`.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Case, CodeAnalysis, Run

log = structlog.get_logger(__name__)


def _proposal(
    *,
    key: str,
    origin: str,
    origin_ref: str,
    source: str,
    context: dict[str, Any],
    item: dict[str, Any],
) -> dict[str, Any]:
    return {
        "key": key,
        "origin": origin,
        "origin_ref": origin_ref,
        "source": source,  # code-written label: where the proposal comes from
        # T2.32: the same origin as typed facts (a cluster's computed confidence and size, an
        # analysis's repository and commit) and the title without the prefix its siblings share.
        "context": context,
        "summary": item.get("summary"),
        "kind": item["kind"],
        "title": item["title"],
        "yaml": item["yaml"],
        "verified": item["verified"],
        "engines": item["engines"],
    }


async def framework_proposals(session: AsyncSession, case: Case) -> list[dict[str, Any]]:
    from tia.athar.produce import framework_rules, shadow_json, tlp_tag
    from tia.codeanalysis.extraction import Trait

    rows = (
        await session.execute(
            select(CodeAnalysis, Run)
            .join(Run, Run.id == CodeAnalysis.run_id)
            .where(CodeAnalysis.case_id == case.id, Run.status == "completed")
            .order_by(CodeAnalysis.created_at.desc())
        )
    ).all()
    latest: dict[tuple[str, str], CodeAnalysis] = {}
    for row, _run in rows:
        latest.setdefault((row.owner.lower(), row.repo.lower()), row)
    fields = set(Trait.__dataclass_fields__)
    out: list[dict[str, Any]] = []
    for row in latest.values():
        if (row.flags or {}).get("not_analysed") is True or not row.traits:
            continue
        try:
            produced = framework_rules(
                [Trait(**{k: v for k, v in t.items() if k in fields}) for t in row.traits],
                framework=f"{row.owner}/{row.repo}",
                repository=f"https://github.com/{row.owner}/{row.repo}",
                commit=row.commit_sha or "",
                tlp=tlp_tag(case.tlp),
                date=row.created_at.date().isoformat(),
            )
            items = shadow_json(produced)
        except Exception:  # noqa: BLE001 - one bad analysis never hides the others
            log.warning("rules.framework_proposal_failed")
            continue
        sha = (row.commit_sha or "")[:12]
        repository = f"{row.owner}/{row.repo}"
        label = f"Code analysis of {repository}" + (f" at {sha}" if sha else "")
        for item in items:
            out.append(
                _proposal(
                    key=f"code:{row.run_id}:{item['id']}",
                    origin="code_analysis",
                    origin_ref=str(row.run_id),
                    source=label,
                    context={
                        "kind": "code_analysis",
                        "repository": repository,
                        "commit": sha,
                        "short": str(item["title"]).removeprefix(f"{repository} - "),
                    },
                    item=item,
                )
            )
    return out


async def cluster_proposals(session: AsyncSession, case: Case, deps: Any) -> list[dict[str, Any]]:
    from tia.athar.produce import attach_to_outcome, tlp_tag
    from tia.engine.digest import token_roles
    from tia.engine.outcome import build_outcome, prevalence_threshold
    from tia.feedback.corrections import load_corrections
    from tia.graph.store import case_graph, edge_provenance
    from tia.scoring.service import score_rows

    entities, relationships = await case_graph(session, case.id)
    if not relationships:
        return []
    provenance = await edge_provenance(session, case.id)
    scored = score_rows(entities, relationships, provenance, deps.specs(), deps.scoring)
    if not scored.clusters:
        return []
    roles = await token_roles(session, case.id)
    corrections = await load_corrections(session, case.id)
    above = prevalence_threshold(deps.scoring)
    outcome = build_outcome(
        entities, relationships, scored.clusters, roles, None, corrections, above
    )
    try:
        attach_to_outcome(
            outcome,
            entities,
            relationships,
            scored.clusters,
            roles,
            corrections,
            case_id=str(case.id),
            tlp=tlp_tag(case.tlp),
            date=datetime.now(UTC).date().isoformat(),
            prevalent_above=above,
        )
    except Exception:  # noqa: BLE001 - no proposal beats a failed rules tab
        log.warning("rules.cluster_proposal_failed")
        return []
    by_label = {c.id: c for c in scored.clusters}
    out: list[dict[str, Any]] = []
    for cluster in outcome.get("clusters", []):
        scored_cluster = by_label.get(cluster["cluster_id"])
        if scored_cluster is None:
            continue
        label = f"Cluster {scored_cluster.id} ({scored_cluster.confidence} confidence, computed)"
        prefix = f"PivotHunter cluster {str(scored_cluster.key)[:12]} - "  # `produce.cluster_rules`
        for item in cluster.get("athar") or []:
            out.append(
                _proposal(
                    key=f"cluster:{scored_cluster.key}:{item['id']}",
                    origin="cluster",
                    origin_ref=str(scored_cluster.key),
                    source=label,
                    context={
                        "kind": "cluster",
                        "cluster_id": str(scored_cluster.id),
                        "confidence": str(scored_cluster.confidence),  # computed, indicative
                        "hosts": int(cluster.get("hosts") or 0),
                        "members": int(cluster.get("members") or 0),
                        "short": str(item["title"]).removeprefix(prefix),
                    },
                    item=item,
                )
            )
    await _rate(out, deps, above)
    return out


MAX_NEW_COUNTS = 8  # uncached free counts per read of the rules tab (one request per second)


async def _rate(items: list[dict[str, Any]], deps: Any, above: int | None) -> None:
    """Each cluster proposal's free Shodan counts (`counts`) and whether it is `too_broad`.
    Without a Shodan key, or past the read's budget, a rule stays proposed, uncounted."""
    from tia.rules.athar import CountBudget, cached_free_counts, too_broad

    sources = getattr(deps, "sources", None)
    client = sources.get("shodan") if sources is not None else None
    budget = CountBudget(MAX_NEW_COUNTS)
    for item in items:
        try:
            totals = await cached_free_counts(item["yaml"], client, budget)
        except Exception:  # noqa: BLE001 - an uncounted rule stays proposed
            log.warning("rules.cluster_count_failed")
            totals = None
        item["counts"] = totals
        item["too_broad"] = too_broad(totals, above)


async def proposals(session: AsyncSession, case: Case, deps: Any) -> list[dict[str, Any]]:
    """Every rule TIA proposes for the case today (none for a trends case)."""
    if case.kind == "framework":
        return await framework_proposals(session, case)
    if case.kind == "pivot":
        return await cluster_proposals(session, case, deps)
    return []


def find(items: Sequence[dict[str, Any]], key: str) -> dict[str, Any] | None:
    return next((p for p in items if p["key"] == key), None)
