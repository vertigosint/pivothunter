"""Deterministic scoring (spec §6.5, HR-14): link strength, credibility, clusters, confidence.

Pure functions over a typed snapshot of the case graph, so the same graph and configuration
always give the same scores. Nothing here reads free text: attacker-controlled strings cannot
move a score (spec §9.2 rule 2).

- **Link strength** (0-1) = transform prior × relationship cap × fan-out × noise × temporal
  overlap × corroboration, then a band (strong / medium / weak).
- **Credibility** (Admiralty 1-6) per link, from the independent source groups behind it, their
  reliability (A-F) and recency.
- **Clusters**: connected components over strong, temporally coherent links.
- **Confidence** (low / moderate / high) per cluster, from the first rule level that holds; the
  full rule trace is returned so the analyst sees why a level was or was not reached.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tia.graph.vocabulary import EntityType
from tia.scoring.config import RELIABILITY_RANK, Condition, ScoringSettings

STRONG, MEDIUM, WEAK = "strong", "medium", "weak"
LEVELS = ("low", "moderate", "high")


@dataclass(frozen=True)
class ScoreNode:
    id: str
    type: str
    noise: tuple[str, ...] = ()
    seed: bool = False
    # A pivot from this node whose result was counted (Shodan `count`): its transform and total.
    pivot_transform: str | None = None
    pivot_total: int | None = None
    # How many hosts the source counted with this trait (Shodan's free count, `shodan_count`).
    host_count: int | None = None


@dataclass(frozen=True)
class ScoreEdge:
    id: str
    type: str
    src: str
    dst: str
    prior: str | None
    sources: tuple[str, ...]
    transforms: tuple[str, ...]
    # Only when the source dated the link (first/last seen, certificate validity).
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @property
    def dated(self) -> bool:
        return self.first_seen is not None or self.last_seen is not None

    def window(self) -> tuple[datetime, datetime] | None:
        start = self.first_seen or self.last_seen
        end = self.last_seen or self.first_seen
        return None if start is None or end is None else (min(start, end), max(start, end))


@dataclass(frozen=True)
class LinkScore:
    strength: float
    band: str
    factors: dict[str, float]
    reliability: str
    credibility: int
    source_groups: tuple[str, ...]
    fanout: int
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "strength": self.strength,
            "band": self.band,
            "factors": self.factors,
            "reliability": self.reliability,
            "credibility": self.credibility,
            "source_groups": list(self.source_groups),
            "fanout": self.fanout,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ClusterScore:
    id: str
    key: str
    members: tuple[str, ...]
    seeds: tuple[str, ...]
    links: tuple[str, ...]
    metrics: dict[str, Any]
    confidence: str
    trace: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": self.key,
            "members": list(self.members),
            "seeds": list(self.seeds),
            "links": list(self.links),
            "metrics": self.metrics,
            "confidence": self.confidence,
            "trace": self.trace,
        }


@dataclass(frozen=True)
class ScoredGraph:
    links: dict[str, LinkScore]
    clusters: list[ClusterScore]

    def cluster_of(self) -> dict[str, str]:
        return {member: c.id for c in self.clusters for member in c.members}


# -- link strength -------------------------------------------------------------------------


def _gap_days(a: tuple[datetime, datetime], b: tuple[datetime, datetime]) -> float:
    seconds = max(0.0, (b[0] - a[1]).total_seconds(), (a[0] - b[1]).total_seconds())
    return seconds / 86400


def _fanout_factor(n: int, threshold: int, settings: ScoringSettings) -> float:
    cfg = settings.scoring.link_strength.fanout
    free = max(1.0, cfg.free_ratio * threshold)  # a single link is never fan-out
    if n <= free:
        return 1.0
    if n > threshold:
        return cfg.beyond
    span = threshold - free
    return 1.0 - (1.0 - cfg.at_threshold) * ((n - free) / span if span > 0 else 1.0)


def _temporal_factor(gap: float | None, settings: ScoringSettings) -> float:
    cfg = settings.scoring.link_strength.temporal
    if gap is None or gap <= cfg.slack_days:
        return 1.0
    return max(cfg.floor, 1.0 - (gap - cfg.slack_days) / cfg.decay_days)


def _credibility(
    groups: int, best: str, last_seen: datetime | None, now: datetime, stale: int
) -> int:
    rank = RELIABILITY_RANK[best]
    if rank == RELIABILITY_RANK["F"]:
        return 6
    if groups >= 2:
        level = 1 if rank <= RELIABILITY_RANK["B"] else 2
    elif rank <= RELIABILITY_RANK["B"]:
        level = 2
    elif rank <= RELIABILITY_RANK["D"]:
        level = 3
    else:
        level = 4
    if last_seen is not None and (now - last_seen).days > stale and level < 4:
        level += 1
    return level


def score_links(
    nodes: Mapping[str, ScoreNode],
    edges: Sequence[ScoreEdge],
    settings: ScoringSettings,
    thresholds: Mapping[str, int],
    now: datetime,
) -> dict[str, LinkScore]:
    cfg = settings.scoring.link_strength
    degree: dict[tuple[str, str], int] = defaultdict(int)
    incident: dict[str, list[ScoreEdge]] = defaultdict(list)
    for edge in edges:
        degree[(edge.src, edge.type)] += 1
        degree[(edge.dst, edge.type)] += 1
        incident[edge.src].append(edge)
        incident[edge.dst].append(edge)

    priors = {str(k): v for k, v in cfg.prior.items()}
    out: dict[str, LinkScore] = {}
    for edge in edges:
        notes: list[str] = []
        prior = priors.get(edge.prior or "", priors["medium"])
        cap = cfg.relationship_cap.get(edge.type, 1.0)
        if cap < 1.0:
            notes.append(f"{edge.type} links are capped at {cap:g}")

        ends = [nodes[n] for n in (edge.src, edge.dst) if n in nodes]
        n = max(degree[(edge.src, edge.type)], degree[(edge.dst, edge.type)])
        for node in ends:
            if node.pivot_total and node.pivot_transform in edge.transforms:
                n = max(n, node.pivot_total)
        known = [thresholds[t] for t in edge.transforms if t in thresholds]
        threshold = min(known) if known else cfg.fanout.default_threshold
        fanout = _fanout_factor(n, threshold, settings)
        if fanout < 1.0:
            notes.append(f"fan-out {n} for a threshold of {threshold}")

        noise = 1.0
        for node in ends:
            for tag in node.noise:
                if tag in cfg.noise and cfg.noise[tag] < noise:
                    noise = cfg.noise[tag]
                    notes.append(f"endpoint tagged {tag}")
        # HR-14, analyst 2026-11-16: a trait the source counted on more hosts than the threshold
        # (a default header hash on 5M hosts) ties nothing, whatever the case holds.
        if (prevalence := cfg.prevalence) is not None:
            for node in ends:
                if node.host_count is not None and node.host_count > prevalence.count_above:
                    noise = min(noise, prevalence.factor)
                    notes.append(f"endpoint counted on {node.host_count} hosts")

        temporal, gap = 1.0, None
        window = edge.window()
        if window is not None:
            neighbours = {o.id: o for end in (edge.src, edge.dst) for o in incident[end]}
            neighbours.pop(edge.id, None)
            gaps = [
                _gap_days(window, w) for o in neighbours.values() if (w := o.window()) is not None
            ]
            gap = min(gaps) if gaps else None
            temporal = _temporal_factor(gap, settings)
            if temporal < 1.0:
                notes.append(f"{gap:.0f} days apart from the nearest dated link")

        groups = tuple(sorted({settings.sources.group(s) for s in edge.sources}))
        corroboration = (
            cfg.corroboration.multi_group if len(groups) >= 2 else cfg.corroboration.single_group
        )
        ratings = [settings.sources.rating(s) for s in edge.sources] or ["F"]
        best = min(ratings, key=lambda r: RELIABILITY_RANK[r])

        strength = round(min(prior, cap) * fanout * noise * temporal * corroboration, 3)
        band = (
            STRONG
            if strength >= cfg.bands.strong
            else MEDIUM
            if strength >= cfg.bands.medium
            else WEAK
        )
        if band == STRONG and not _corroborated(edge, groups, cfg.bands):
            # F-019: one source group and an ordinary prior never make a strong link.
            band = MEDIUM
            notes.append("one source group and no high prior: medium at most")
        out[edge.id] = LinkScore(
            strength=strength,
            band=band,
            factors={
                "prior": prior,
                "cap": cap,
                "fanout": round(fanout, 3),
                "noise": noise,
                "temporal": round(temporal, 3),
                "corroboration": corroboration,
            },
            reliability=best,
            credibility=_credibility(
                len(groups), best, edge.last_seen, now, settings.scoring.credibility.stale_days
            ),
            source_groups=groups,
            fanout=n,
            notes=tuple(dict.fromkeys(notes)),
        )
    return out


# -- clusters and confidence ---------------------------------------------------------------


def _components(members: Sequence[str], pairs: Sequence[tuple[str, str]]) -> list[list[str]]:
    parent = {m: m for m in members}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra
    groups: dict[str, list[str]] = defaultdict(list)
    for m in members:  # keeps input order inside each component
        groups[find(m)].append(m)
    return list(groups.values())


def _check(key: str, bound: float | int | str, metrics: Mapping[str, Any]) -> dict[str, Any]:
    prefix, _, metric = key.partition("_")
    actual = metrics.get(metric)
    if actual is None:
        ok = False
    elif metric == "reliability":
        a, b = RELIABILITY_RANK[str(actual)], RELIABILITY_RANK[str(bound)]
        ok = a <= b if prefix == "max" else a >= b  # A is the best rating
    else:
        ok = actual >= bound if prefix == "min" else actual <= bound
    return {"condition": key, "required": bound, "actual": actual, "ok": ok}


def _all(cond: Condition, metrics: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [_check(k, v, metrics) for k, v in cond.items()]


def _corroborated(edge: ScoreEdge, groups: tuple[str, ...], bands: Any) -> bool:
    """Whether a link may be strong (F-019): enough independent source groups, or a prior at
    least `strong_without_corroboration`. Unset rules keep the number alone."""
    needed = bands.strong_min_source_groups
    if needed is None or len(groups) >= needed:
        return True
    floor = bands.strong_without_corroboration
    if floor is None:
        return False
    rank = {"low": 1, "medium": 2, "high": 3}
    return rank.get(edge.prior or "medium", 2) >= rank[floor]


def assess_confidence(
    metrics: Mapping[str, Any], settings: ScoringSettings
) -> tuple[str, list[dict[str, Any]]]:
    """The highest level whose rules hold, else `low`; with the trace of every level. Levels
    are tried from the highest down whatever their order in the file (F-019)."""
    trace: list[dict[str, Any]] = []
    chosen = "low"
    rank = {name: i for i, name in enumerate(LEVELS)}
    ordered = sorted(settings.scoring.confidence.levels, key=lambda lv: -rank.get(lv.level, -1))
    for level in ordered:
        required = _all(level.all, metrics)
        alternatives = [_all(c, metrics) for c in level.any]
        met = all(c["ok"] for c in required) and (
            not alternatives or any(all(c["ok"] for c in alt) for alt in alternatives)
        )
        trace.append({"level": level.level, "met": met, "all": required, "any": alternatives})
        if met and chosen == "low":
            chosen = level.level
    return chosen, trace


def _cluster_metrics(
    members: set[str],
    nodes: Mapping[str, ScoreNode],
    internal: Sequence[ScoreEdge],
    links: Mapping[str, LinkScore],
    settings: ScoringSettings,
) -> dict[str, Any]:
    derived = set(settings.scoring.confidence.derived_relationships)
    internal = [e for e in internal if e.type not in derived]  # ties, not evidence (ADR-0008)
    strong = [e for e in internal if links[e.id].band == STRONG]
    supporting = [e for e in internal if links[e.id].band != WEAK]
    dated = [e for e in strong if e.dated]
    ratings = [links[e.id].reliability for e in supporting]
    return {
        "size": len(members),
        "strong_links": len(strong),
        "medium_links": sum(1 for e in internal if links[e.id].band == MEDIUM),
        "pivot_families": len({settings.scoring.confidence.family(e.type) for e in strong}),
        "source_groups": len({g for e in supporting for g in links[e.id].source_groups}),
        "noise_members": sum(1 for m in members if nodes[m].noise),
        "temporal_coherence": (
            round(sum(1 for e in dated if links[e.id].factors["temporal"] >= 1.0) / len(dated), 3)
            if dated
            else None
        ),
        "reliability": min(ratings, key=lambda r: RELIABILITY_RANK[r]) if ratings else None,
    }


def score_graph(
    nodes: Sequence[ScoreNode],
    edges: Sequence[ScoreEdge],
    settings: ScoringSettings,
    thresholds: Mapping[str, int],
    now: datetime,
) -> ScoredGraph:
    """`nodes` in a stable order (creation order): it fixes cluster numbering."""
    by_id = {n.id: n for n in nodes}
    edges = [e for e in edges if e.src in by_id and e.dst in by_id]
    links = score_links(by_id, edges, settings, thresholds, now)

    cfg = settings.scoring.clustering
    eligible = [n.id for n in nodes if n.type != EntityType.CLUSTER.value]
    allowed = set(eligible)
    unclustered = set(cfg.unclustered_transforms)
    pairs = [
        (e.src, e.dst)
        for e in edges
        if links[e.id].band == STRONG
        and links[e.id].factors["temporal"] >= cfg.min_temporal_factor
        and not (e.transforms and set(e.transforms) <= unclustered)
        and e.src in allowed
        and e.dst in allowed
    ]
    order = {n.id: i for i, n in enumerate(nodes)}
    components = [c for c in _components(eligible, pairs) if len(c) >= cfg.min_size]
    components.sort(key=lambda c: (-len(c), order[c[0]]))

    clusters: list[ClusterScore] = []
    for index, component in enumerate(components, 1):
        members = set(component)
        internal = [e for e in edges if e.src in members and e.dst in members]
        metrics = _cluster_metrics(members, by_id, internal, links, settings)
        level, trace = assess_confidence(metrics, settings)
        clusters.append(
            ClusterScore(
                id=f"C{index}",
                key=hashlib.sha256("|".join(sorted(component)).encode()).hexdigest()[:16],
                members=tuple(component),
                seeds=tuple(m for m in component if by_id[m].seed),
                links=tuple(sorted(e.id for e in internal)),
                metrics=metrics,
                confidence=level,
                trace=trace,
            )
        )
    return ScoredGraph(links=links, clusters=clusters)
