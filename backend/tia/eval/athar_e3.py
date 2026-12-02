"""E3 (ADR-0016): hosts, not strings. For a replayed infra case, the world's hosts today's Shodan
outcome rules find, against the hosts the Athar path's Shodan queries find (the same clusters'
traits, one Athar rule per service, converted by TIA). Both run on the frozen world's own
matcher, so a filter the world does not model (`hash`, `ssl` full text) misses on both paths.

Recall is over the case's expected IPs; precision over every IP the case knows (expected,
stretch, known, seeds). Free: no request leaves the process.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from tia.athar.convert import convert
from tia.athar.produce import cluster_rules
from tia.engine.outcome import MAX_TRAITS, build_outcome, shared_traits
from tia.eval.case import EvalCase
from tia.eval.world import World

IP_TYPES = ("ipv4", "ipv6")


def _ips(entries: Sequence[Any]) -> set[str]:
    return {e.value.lower() for e in entries if e.type in IP_TYPES}


def _metrics(hits: set[str], expected: set[str], relevant: set[str]) -> dict[str, Any]:
    return {
        "hits": len(hits),
        "recall": round(len(hits & expected) / len(expected), 3) if expected else None,
        "precision": round(len(hits & relevant) / len(hits), 3) if hits else None,
    }


def e3(
    case: EvalCase,
    world: World,
    entities: Sequence[Any],
    relationships: Sequence[Any],
    clusters: Sequence[Any],
    roles: Mapping[Any, frozenset[str]],
) -> dict[str, Any]:
    outcome = build_outcome(entities, relationships, clusters, roles)
    by_id = {str(e.id): e for e in entities}
    scored = {c.id: c for c in clusters}
    direct: set[str] = set()
    athar: set[str] = set()
    direct_queries: list[str] = []
    athar_queries: list[str] = []
    for item in outcome["clusters"]:
        for rule in item["rules"]:
            if rule["tool"] == "shodan" and rule.get("query"):
                direct_queries.append(rule["query"])
                direct |= world.shodan_hits(rule["query"])
        cluster = scored.get(item["cluster_id"])
        if cluster is None:
            continue
        traits = shared_traits(cluster, by_id, relationships, roles)
        for produced in cluster_rules(
            cluster,
            traits,
            by_id,
            relationships,
            roles,
            case_id=case.id,
            tlp="clear",
            date="1970-01-01",
            max_traits=MAX_TRAITS,
        ):
            for query in convert(produced.rule, ["shodan"]).engines["shodan"].queries:
                athar_queries.append(query)
                athar |= world.shodan_hits(query)
    expected = _ips(case.expected)
    relevant = expected | _ips(case.stretch) | _ips(case.known) | {s.lower() for s in case.seeds}
    return {
        "direct": _metrics(direct, expected, relevant) | {"queries": len(direct_queries)},
        "athar": _metrics(athar, expected, relevant) | {"queries": len(athar_queries)},
    }
