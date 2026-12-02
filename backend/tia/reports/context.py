"""Report context for `infra_*` templates: plain data built from the case, its graph, the
deterministic scores and the latest accepted assessments. The variable schema is documented in
`templates/reports/README.md`; keep both in sync.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession

from tia import __version__
from tia.assessment.service import assessments_by_key
from tia.cases.verdict import pivot_case_verdict
from tia.contracts.sources import SourceClient
from tia.db.models import Assessment, Case, Entity
from tia.engine.leads import case_open_leads
from tia.engine.noise.filter import NoiseFilter
from tia.graph.store import case_graph, edge_provenance
from tia.graph.vocabulary import EntityType
from tia.scoring.config import ScoringSettings
from tia.scoring.engine import ClusterScore
from tia.scoring.service import score_rows

MAX_KEY_LINKS = 15
MAX_MEMBERS = 200
MAX_FILE_URLS = 20

# (ANALYST TUNING) A URL whose path ends in one of these extensions serves a file worth naming in
# the reports, whether or not it joined a cluster: an executable, a script, an installer, an
# archive or a macro document is how a payload is delivered (analyst 2026-11-28, HR-17 review:
# "Une URL est pertinente surtout si elle pointe vers un fichier malveillant").
FILE_URL_EXTENSIONS = frozenset(
    {
        # executables and libraries
        "exe", "dll", "scr", "pif", "cpl", "sys", "elf", "bin", "so", "dylib", "apk",
        "msi", "msix", "appx", "dmg", "pkg", "deb", "rpm", "jar",
        # scripts and shortcuts
        "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "jse", "wsf", "hta", "lnk", "sh",
        "py", "pl", "reg",
        # archives and disk images
        "zip", "rar", "7z", "tar", "gz", "tgz", "cab", "iso", "img", "vhd", "vhdx",
        # documents with macros, and other lure formats
        "docm", "xlsm", "pptm", "dotm", "xlam", "one", "chm",
    }
)  # fmt: skip
# Left out: `js`, `xml`, `svg`, `php`, `html`: every web page serves them, so a scan of a site
# would list its assets. Add one here when a case needs it.


def file_extension(url: str) -> str | None:
    """The lower-case extension of the last path segment of a URL, when it is one of
    `FILE_URL_EXTENSIONS` (`http://h:8000/files/ovl.exe` -> `exe`)."""
    try:
        path = urlsplit(url).path
    except ValueError:
        return None
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return None
    ext = name.rsplit(".", 1)[-1].lower()
    return ext if ext in FILE_URL_EXTENSIONS else None


def _file_urls(entities: list[Entity]) -> list[dict[str, Any]]:
    """URL entities that serve a file (`file_extension`), seeds first, then by value."""
    rows = [
        {**_entity(e), "extension": ext}
        for e in entities
        if e.type == EntityType.URL.value and (ext := file_extension(e.value))
    ]
    rows.sort(key=lambda r: (not r["seed"], r["value"]))
    return rows[:MAX_FILE_URLS]


def _entity(entity: Entity) -> dict[str, Any]:
    return {
        "id": str(entity.id),
        "type": entity.type,
        "value": entity.value,
        "seed": (entity.attributes or {}).get("seed") is True,
    }


def _evidence_line(item: Mapping[str, Any]) -> str:
    """'E:7 | link | E:3 x E:4 | strength …' -> 'link · E:3 x E:4 · strength …'."""
    parts = str(item.get("line", "")).split(" | ")
    return " · ".join(parts[1:] if parts[0].startswith("E:") else parts)


def _judged(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    return [
        {"id": str(item.get("id", "")), "why": str(item.get("why", ""))}
        for item in raw[:5]
        if isinstance(item, dict)
    ]


def _alternative(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict) or not str(raw.get("explanation") or "").strip():
        return None
    return {
        "explanation": str(raw.get("explanation") or ""),
        "rule_out": str(raw.get("rule_out") or ""),
    }


def _assessment(row: Assessment) -> dict[str, Any]:
    attrs = row.attributes or {}
    evidence = attrs.get("evidence") or {}
    cited = set(attrs.get("cited") or [])
    return {
        "id": str(row.id),
        "summary": attrs.get("summary") or "",
        "narrative": row.narrative,
        "likelihood": attrs.get("likelihood"),
        "confidence_computed": row.confidence_computed,
        "confidence_llm": row.confidence_llm,
        "justification": attrs.get("justification") or "",
        "gaps": list(attrs.get("gaps") or []),
        "next_steps": list(attrs.get("next_steps") or []),
        # ADR-0007: the assessment's own reading of what ties the cluster and what does not.
        "decisive": _judged(attrs.get("decisive")),
        "generic": _judged(attrs.get("generic")),
        # T2.31.k: the competing explanation and what would rule it out, or None.
        "alternative": _alternative(attrs.get("alternative")),
        "warnings": list(attrs.get("warnings") or []),
        "models": list(attrs.get("models") or []),
        "prompt": attrs.get("prompt"),
        "written_at": row.created_at.isoformat() if row.created_at else None,
        # Only the cited items: the appendix resolves every citation, nothing more.
        "evidence": [
            {"id": f"E:{eid}", "line": _evidence_line(item)}
            for eid, item in sorted(evidence.items(), key=lambda kv: int(kv[0]))
            if int(eid) in cited
        ],
    }


def _cluster(
    cluster: ClusterScore,
    entities: Mapping[str, Entity],
    assessment: Assessment | None,
    outdated: bool,
) -> dict[str, Any]:
    members = [entities[m] for m in cluster.members if m in entities]
    return {
        "id": cluster.id,
        "key": cluster.key,
        "size": len(members),
        "confidence": cluster.confidence,
        "metrics": dict(cluster.metrics),
        "types": dict(Counter(m.type for m in members).most_common()),
        "members": [_entity(m) for m in members[:MAX_MEMBERS]],
        "members_truncated": max(0, len(members) - MAX_MEMBERS),
        "seeds": [_entity(entities[s]) for s in cluster.seeds if s in entities],
        "assessment": _assessment(assessment) if assessment else None,
        # An accepted assessment written for an earlier member set of this cluster label.
        "has_outdated_assessment": outdated and assessment is None,
    }


async def build_infra_context(
    session: AsyncSession,
    case_id: uuid.UUID,
    *,
    specs: Mapping[str, Any],
    settings: ScoringSettings,
    sources: Mapping[str, SourceClient],
    now: datetime | None = None,
    noise: NoiseFilter | None = None,
    allow_active: bool = False,
) -> dict[str, Any]:
    """`allow_active`: active transforms are enabled in this deployment (`EngineDeps`), so an
    active lookup never run may be listed among the open leads, as analyst-only."""
    case = await session.get(Case, case_id)
    if case is None:
        raise LookupError("case not found")
    entities, relationships = await case_graph(session, case_id)
    provenance = await edge_provenance(session, case_id)
    scored = score_rows(entities, relationships, provenance, specs, settings, now)
    by_id = {str(e.id): e for e in entities}
    accepted = await assessments_by_key(session, case_id, accepted_only=True)
    current_keys = {c.key for c in scored.clusters}
    stale_labels = {
        (a.attributes or {}).get("cluster_label")
        for key, a in accepted.items()
        if key not in current_keys
    }

    links: list[dict[str, Any]] = []
    rel_by_id = {str(r.id): r for r in relationships}
    for rid, score in sorted(scored.links.items(), key=lambda kv: -kv[1].strength):
        if score.band != "strong" or len(links) >= MAX_KEY_LINKS:
            continue
        rel = rel_by_id[rid]
        src, dst = by_id.get(str(rel.src_entity_id)), by_id.get(str(rel.dst_entity_id))
        if src is None or dst is None:
            continue
        links.append(
            {
                "src": _entity(src),
                "type": rel.type,
                "dst": _entity(dst),
                "strength": score.strength,
                "band": score.band,
                "credibility": score.credibility,
                "reliability": score.reliability,
                "sources": list(score.source_groups),
            }
        )

    used = Counter(s for p in provenance.values() for s in p.get("sources") or [])
    source_rows = [
        {
            "name": name,
            "reliability": settings.sources.rating(name),
            "note": entry.note if (entry := settings.sources.sources.get(name)) else "",
            "links": used.get(name, 0),
            "configured": bool(getattr(sources.get(name), "enabled", False)),
        }
        for name in sorted(set(used) | set(sources))
    ]

    clusters = [
        _cluster(c, by_id, accepted.get(c.key), c.id in stale_labels) for c in scored.clusters
    ]
    # T2.27: the hunt outcome, computed by code (None outside pivot cases).
    verdict = await pivot_case_verdict(
        session, case, entities, relationships, scored.clusters, settings=settings, noise=noise
    )
    # T2.31.b: what nobody tried yet, counted by code from the graph (None outside pivot cases).
    open_leads = await case_open_leads(
        session,
        case,
        entities,
        specs,
        {name: bool(getattr(client, "enabled", False)) for name, client in sources.items()},
        noise,
        allow_active=allow_active,
    )
    return {
        "case": {
            "id": str(case.id),
            "title": case.title,
            "tlp": case.tlp,
            "tags": list(case.tags or []),
            "status": case.status,
        },
        "generated_at": (now or datetime.now(UTC)).isoformat(timespec="seconds"),
        "tool": {"name": "PivotHunter", "version": __version__},
        "stats": {
            "entities": len(entities),
            "relationships": len(relationships),
            "clusters": len(clusters),
            "assessed": sum(1 for c in clusters if c["assessment"]),
            "types": dict(Counter(e.type for e in entities).most_common()),
        },
        "seeds": [_entity(e) for e in entities if (e.attributes or {}).get("seed") is True],
        "file_urls": _file_urls(entities),
        "clusters": clusters,
        "verdict": verdict,
        "open_leads": open_leads,
        "key_links": links,
        "sources": source_rows,
        "unconfigured_sources": [s["name"] for s in source_rows if not s["configured"]],
    }
