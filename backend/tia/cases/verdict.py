"""Hunt outcome of a pivot case (T2.27): did the seeds lead to infrastructure at all?

A case that found nothing used to read like a case not finished yet ("Clusters 0, None yet",
a report asking to assess clusters that do not exist). The analyst needs the outcome said
plainly, for a true positive as for a false one (analyst 2026-11-30, case "Test Nico").

The verdict is a pure function of typed facts, like the scores (spec §9.2 rule 2, ADR-0007):
the seeds, the entity types linked to each seed, the transforms run on each seed, the clusters,
and the MISP warning-list blocks recomputed from today's settings. No LLM text and no
third-party free text goes in, so a hostile source cannot talk the verdict into anything.
It is labelled indicative wherever it is shown: absence in passive sources is not proof.

Per seed, its *footprint*:
- `infrastructure`: linked to a host, a certificate, a scan, a fingerprint, another domain or
  URL (anything outside `CONTEXT_TYPES`);
- `context_only`: linked only to registration or routing context (registrar, name servers,
  registrant, ASN, netblock): a registered domain nobody saw serving anything, an IP with
  routing data only;
- `none`: linked to nothing.
A URL seed and the host imported with it (`from_seed_url`) count as one seed.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Case, Entity, RelationshipRow, Run
from tia.engine.history import done_pairs
from tia.engine.noise.filter import NoiseFilter
from tia.engine.noise.warninglists import WARNINGLIST_CATEGORY
from tia.graph.vocabulary import EntityType
from tia.scoring.config import ScoringSettings
from tia.scoring.engine import ClusterScore

Footprint = Literal["infrastructure", "context_only", "none"]
VerdictKind = Literal[
    "pending",
    "known_benign",
    "no_infrastructure",
    "registration_only",
    "infrastructure",
    "clusters",
]
Tone = Literal["neutral", "positive", "weak", "negative"]

# (ANALYST TUNING) Linked types that say a value exists, not that it serves anything.
CONTEXT_TYPES = frozenset(
    {
        EntityType.REGISTRAR.value,
        EntityType.NAMESERVER.value,
        EntityType.REGISTRANT_ORG.value,
        EntityType.EMAIL.value,
        EntityType.MX.value,
        EntityType.ASN.value,
        EntityType.NETBLOCK.value,
    }
)

# Headline and explanation per verdict, written by code (ANALYST TUNING: wording).
TEXT: dict[str, tuple[str, str, Tone]] = {
    "pending": (
        "Not hunted yet",
        "No transform has run on the seeds. Start the agent, a playbook or a transform: the "
        "outcome is computed from what the sources return.",
        "neutral",
    ),
    "known_benign": (
        "Known benign or shared: false positive",
        "Every seed is on a blocking MISP warning list (a public resolver, a CDN, a popular "
        "service…). It is not adversary infrastructure; pivots on it are blocked.",
        "negative",
    ),
    "no_infrastructure": (
        "No infrastructure found: likely false positive",
        "No source consulted ties the seeds to any infrastructure: no registration, "
        "resolution, certificate, host or scan. The indicator is probably not a real one "
        "(a typo, a benign artefact, a value never deployed). Do not block or hunt on it "
        "without other evidence; absence in passive sources is not proof.",
        "negative",
    ),
    "registration_only": (
        "Registered, nothing served: weak indicator",
        "The seeds exist (registration or routing data) but no host, certificate or scan was "
        "seen. Parked, inactive or not used yet: keep it as a weak indicator and watch it.",
        "weak",
    ),
    "infrastructure": (
        "Infrastructure found, no strong cluster: real indicator",
        "The seeds lead to infrastructure (hosts, certificates, scans), but no cluster reaches "
        "moderate confidence: a low-confidence cluster groups entities by rule, not by "
        "operator. The indicator is real; who operates it is still open.",
        "positive",
    ),
    "clusters": (
        "Linked infrastructure found: true positive",
        "The seeds are tied to infrastructure and strong links group it into clusters. "
        "The clusters and their assessments say how strongly and by whom.",
        "positive",
    ),
}

# The next step each verdict calls for (ANALYST TUNING: wording). Passive steps only.
NEXT_STEP: dict[str, str] = {
    "pending": "Run the agent or the enrichment playbook on the seeds.",
    "known_benign": "Close the case as a false positive, or lift the warning list on a seed "
    "(inspector) if the analyst has a reason to keep hunting it.",
    "no_infrastructure": "Close the case as a likely false positive, or check the indicator's "
    "origin (typo, defanging error, report context) before hunting it further.",
    "registration_only": "Watch the seeds: re-run the enrichment later, or pivot on the "
    "registration data (name servers, registrar) if they look operator-specific.",
    "infrastructure": "Pivot further on what the seeds lead to (certificates, fingerprints) "
    "to find links strong enough to form a cluster.",
    "clusters": "Assess the clusters (Clusters panel) and review their hunting rules.",
}

FOOTPRINT_LABEL = {
    "infrastructure": "infrastructure",
    "context_only": "registration or routing only",
    "none": "nothing found",
}


@dataclass(frozen=True)
class SeedFacts:
    """What the verdict needs to know about one seed (with its URL host, if any)."""

    id: str
    type: str
    value: str
    entity_ids: tuple[str, ...]  # the seed and the host imported with it
    lookups: int  # transforms run or skipped as done on those entities
    linked: Mapping[str, int]  # linked entity type -> count (derived links left out)
    blocked: bool  # on a blocking warning list today
    host: str | None = None  # the URL's host, when it was imported with it
    shared: bool = False  # an address in a cloud or CDN range (noise filter, today's ranges)


@dataclass
class SeedVerdict:
    id: str
    type: str
    value: str
    footprint: Footprint
    checked: bool
    blocked: bool
    linked: dict[str, int]
    lookups: int = 0
    host: str | None = None
    shared: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "value": self.value,
            "host": self.host,
            "footprint": self.footprint,
            "footprint_label": FOOTPRINT_LABEL[self.footprint],
            "checked": self.checked,
            "lookups": self.lookups,
            "blocked": self.blocked,
            "shared": self.shared,
            "linked": dict(self.linked),
        }


@dataclass
class CaseVerdict:
    kind: VerdictKind
    seeds: list[SeedVerdict] = field(default_factory=list)
    clusters: int = 0
    top_confidence: str | None = None
    lookups: int = 0
    runs_completed: int = 0

    def as_dict(self) -> dict[str, Any]:
        headline, explanation, tone = TEXT[self.kind]
        counts: Counter[str] = Counter(s.footprint for s in self.seeds)
        # A URL seed whose host is not in the case (imported before T2.27): its registration,
        # DNS and certificates were never looked at, so "nothing found" is not established.
        hostless = sum(1 for s in self.seeds if s.type == EntityType.URL.value and not s.host)
        shared = sum(1 for s in self.seeds if s.shared)
        caveat = (
            f"The host of {hostless} URL seed(s) was never checked (registration, DNS, "
            "certificates): add the host as a seed and run the enrichment before closing."
            if hostless and self.kind in {"no_infrastructure", "registration_only"}
            else f"{shared} seed address(es) belong to a cloud or CDN provider: what they serve "
            "today may be another tenant's (an address reassigned since the report). Check the "
            "dates before pivoting on what they host."
            if shared and self.kind in {"infrastructure", "clusters"}
            else None
        )
        return {
            "kind": self.kind,
            "headline": headline,
            "explanation": explanation,
            "next_step": NEXT_STEP[self.kind],
            "caveat": caveat,
            "tone": tone,
            "indicative": True,
            "clusters": self.clusters,
            "top_confidence": self.top_confidence,
            "lookups": self.lookups,
            "runs_completed": self.runs_completed,
            "seeds_total": len(self.seeds),
            "seeds_unchecked": sum(1 for s in self.seeds if not s.checked and not s.blocked),
            "footprints": {k: counts.get(k, 0) for k in FOOTPRINT_LABEL},
            "seeds": [s.as_dict() for s in self.seeds],
        }


def footprint(linked: Mapping[str, int]) -> Footprint:
    types = {t for t, n in linked.items() if n > 0}
    if not types:
        return "none"
    return "context_only" if types <= CONTEXT_TYPES else "infrastructure"


_RANK = {"high": 3, "moderate": 2, "low": 1}

# (ANALYST TUNING) The computed confidence a cluster needs before the case reads "true positive"
# (ruled 2026-12-01, queue #80): a low cluster is links by rule, often a seed and what it serves
# today, and on a reassigned cloud address that is someone else's infrastructure.
MIN_CLUSTER_CONFIDENCE = "moderate"

# Noise categories of shared address space: a seed there may serve another tenant today.
SHARED_CATEGORIES = frozenset({"cloud", "cdn"})


def compute_verdict(
    seeds: Sequence[SeedFacts],
    cluster_confidences: Sequence[str],
    *,
    runs_completed: int = 0,
) -> CaseVerdict:
    """The case outcome from typed facts only (pure, ordered rules)."""
    rows = [
        SeedVerdict(
            id=s.id,
            type=s.type,
            value=s.value,
            host=s.host,
            footprint=footprint(s.linked),
            checked=s.lookups > 0,
            lookups=s.lookups,
            blocked=s.blocked,
            linked={k: v for k, v in sorted(s.linked.items()) if v > 0},
            shared=s.shared,
        )
        for s in seeds
    ]
    lookups = sum(s.lookups for s in seeds)
    top = max(cluster_confidences, key=lambda c: _RANK.get(c, 0), default=None)
    verdict = CaseVerdict(
        kind="pending",
        seeds=rows,
        clusters=len(cluster_confidences),
        top_confidence=top,
        lookups=lookups,
        runs_completed=runs_completed,
    )
    if rows and all(r.blocked for r in rows):
        verdict.kind = "known_benign"
    elif _RANK.get(top or "", 0) >= _RANK[MIN_CLUSTER_CONFIDENCE]:
        verdict.kind = "clusters"
    elif any(r.footprint == "infrastructure" for r in rows):
        verdict.kind = "infrastructure"
    elif lookups == 0:
        verdict.kind = "pending"
    elif any(r.footprint == "context_only" for r in rows):
        verdict.kind = "registration_only"
    else:
        verdict.kind = "no_infrastructure"
    return verdict


def seed_facts(
    entities: Sequence[Entity],
    relationships: Iterable[RelationshipRow],
    done: Iterable[tuple[str, str]],
    *,
    derived: Iterable[str] = (),
    blocked: Callable[[Entity], bool] = lambda _e: False,
    shared: Callable[[Entity], bool] = lambda _e: False,
) -> list[SeedFacts]:
    """One `SeedFacts` per seed; a URL seed absorbs the host imported with it."""
    by_id = {str(e.id): e for e in entities}
    seeds = [e for e in entities if (e.attributes or {}).get("seed") is True]
    hosts = {
        (e.type, e.normalised_value): e
        for e in seeds
        if (e.attributes or {}).get("from_seed_url") is True
    }
    absorbed: set[str] = set()
    groups: list[tuple[Entity, list[Entity], str | None]] = []
    for e in seeds:
        if e.type != EntityType.URL.value:
            continue
        host_value = (e.attributes or {}).get("host")
        members = [e]
        host_name: str | None = None
        for t in (EntityType.DOMAIN.value, EntityType.IPV4.value, EntityType.IPV6.value):
            host = hosts.get((t, host_value)) if isinstance(host_value, str) else None
            if host is not None:
                members.append(host)
                absorbed.add(str(host.id))
                host_name = host.value
        groups.append((e, members, host_name))
    for e in seeds:
        if e.type != EntityType.URL.value and str(e.id) not in absorbed:
            groups.append((e, [e], None))
    groups.sort(key=lambda g: (g[0].created_at is None, g[0].created_at, str(g[0].id)))

    skip = set(derived)
    neighbours: dict[str, set[str]] = {}
    for r in relationships:
        if r.type in skip:
            continue
        src, dst = str(r.src_entity_id), str(r.dst_entity_id)
        neighbours.setdefault(src, set()).add(dst)
        neighbours.setdefault(dst, set()).add(src)
    lookups = Counter(eid for _tid, eid in done)

    out: list[SeedFacts] = []
    for head, members, host_name in groups:
        ids = {str(m.id) for m in members}
        linked = Counter(
            by_id[n].type
            for m in ids
            for n in neighbours.get(m, set())
            if n not in ids and n in by_id
        )
        out.append(
            SeedFacts(
                id=str(head.id),
                type=head.type,
                value=head.value,
                entity_ids=tuple(sorted(ids)),
                lookups=sum(lookups.get(m, 0) for m in ids),
                linked=dict(linked),
                blocked=all(blocked(m) for m in members),
                host=host_name,
                shared=any(
                    shared(m)
                    for m in members
                    if m.type in {EntityType.IPV4.value, EntityType.IPV6.value}
                ),
            )
        )
    return out


def shared_address(noise: NoiseFilter | None) -> Callable[[Entity], bool]:
    """Whether an entity sits in a cloud or CDN range (`SHARED_CATEGORIES`), from today's
    ranges: what it serves may be another tenant's."""
    if noise is None:
        return lambda _e: False

    def shared(entity: Entity) -> bool:
        view = {"type": entity.type, "value": entity.value, "attributes": entity.attributes or {}}
        return any(t.category in SHARED_CATEGORIES for t in noise.classify(view))

    return shared


def warninglist_blocked(noise: NoiseFilter | None) -> Callable[[Entity], bool]:
    """Whether a warning list blocks an entity, recomputed from today's lists and settings
    (never read from a stored tag), the analyst's lift included."""
    if noise is None:
        return lambda _e: False

    def blocked(entity: Entity) -> bool:
        view = {"type": entity.type, "value": entity.value, "attributes": entity.attributes or {}}
        return any(t.category == WARNINGLIST_CATEGORY for t in noise.classify(view))

    return blocked


async def runs_completed(session: AsyncSession, case_id: uuid.UUID) -> int:
    count = await session.scalar(
        select(func.count())
        .select_from(Run)
        .where(Run.case_id == case_id, Run.status == "completed", Run.mode != "assessment")
    )
    return int(count or 0)


async def case_verdict(
    session: AsyncSession,
    case_id: uuid.UUID,
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    cluster_confidences: Sequence[str],
    *,
    derived: Iterable[str] = (),
    blocked: Callable[[Entity], bool] = lambda _e: False,
    shared: Callable[[Entity], bool] = lambda _e: False,
) -> CaseVerdict:
    """Load the run history the verdict needs, then compute it (`compute_verdict`)."""
    done = await done_pairs(session, case_id)
    facts = seed_facts(
        entities, relationships, done, derived=derived, blocked=blocked, shared=shared
    )
    return compute_verdict(
        facts, cluster_confidences, runs_completed=await runs_completed(session, case_id)
    )


async def pivot_case_verdict(
    session: AsyncSession,
    case: Case,
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    clusters: Sequence[ClusterScore],
    *,
    settings: ScoringSettings,
    noise: NoiseFilter | None,
) -> dict[str, Any] | None:
    """The verdict as a dict for a pivot case (the graph view and the reports), else None:
    framework and trends cases take no seeds."""
    if case.kind != "pivot":
        return None
    verdict = await case_verdict(
        session,
        case.id,
        entities,
        relationships,
        [c.confidence for c in clusters],
        derived=settings.scoring.confidence.derived_relationships,
        blocked=warninglist_blocked(noise),
        shared=shared_address(noise),
    )
    return verdict.as_dict()
