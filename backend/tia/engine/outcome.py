"""Run outcome statement (T1.30, HR-13 change 2, analyst 2026-11-10).

When a run ends, the analyst sees what it concluded: the clusters the scoring engine found, and
for each a **candidate hunting rule** written in each tool's syntax (Shodan, Censys, FOFA,
VirusTotal, urlscan, Modat, Netlas).

- Clusters and confidence come from `tia.scoring` (pure function of the graph), never from an
  LLM. No LLM is called here.
- A rule is built from the cluster's *shared* fingerprints: typed values seen on at least two of
  its hosts (one host when the cluster has a single one). A certificate's CN and O count for the
  hosts presenting that certificate. Noise-tagged values are left out, and so are pivot tokens
  the gate has not cleared (`token_cleared`), the same rule as the digest.
- A *distinctive* trait is kept even on one host, and goes first: the issuer CN of a private CA
  (cleared, not a public CA), which names the operator's own machine (mkcert `user@host`). The
  TraderTraitor real case (HR-17, 2026-11-11) lost exactly that pivot to a bare JARM.
- Up to `MAX_TRAITS` traits per rule, then the most durable (`PREFERENCE`): a hash of what the
  server serves outlives an exact certificate, which goes last.
- The API counts each Shodan rule for free (`rate_breadth`): a rule matching more hosts than a
  hunt can read is marked too broad instead of being offered as the answer.
- A trait Shodan already counted on more hosts than the noise policy's prevalence threshold
  (`shodan_count`, the census or a pivot's free count) is left out like noise (T2.25.j, measure
  3 of T2.25.i: a default page's body hash on 1,009,048 hosts made a 75,623-host rule); the
  cluster says how many (`broad_traits`) and the next trait fills in.
- Since T2.25.e (HR-44 decision 2, ADR-0016) an engine's rule is the **Athar selection** of
  the cluster's main service (the most durable trait's; `tia.athar.produce.main_service`)
  converted by `tia.athar.convert`, through each engine's own validator: Shodan, Censys, Modat,
  Netlas, ZoomEye and FOFA. Per engine only conditions it can take whole go in (`_usable`), so
  the next trait fills in. VirusTotal and urlscan have no Athar backend and keep their mappers.
  When a tool has no field for a trait, the rule says so instead of guessing one. The cluster's
  other services are Athar rules of their own (`athar` in the API, `attach_to_outcome`).
- The analyst's wrong-field corrections (T1.35) key on the engine field the converter renders:
  such a trait leaves that engine's selection.
- A rule an earlier (larger) cluster already shows is not repeated: the cluster names it in
  `repeats` instead (#56, analyst 2026-11-16).
- Computed on read (like scores), so it is never stored and no event carries a token's text.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from typing import Any

from tia.athar.convert import ConvertError
from tia.athar.produce import (
    branch_rules,
    condition_fields,
    main_service,
    selection_conversion,
    service_groups,
    trait_conditions,
)
from tia.db.models import Entity, RelationshipRow
from tia.engine.census import counted
from tia.engine.digest import TOKEN_VALUE_TYPES, token_cleared
from tia.engine.query import QueryError, render
from tia.feedback.corrections import NO_CORRECTIONS, Corrections
from tia.gateway.sources.fofa import syntax as fofa
from tia.gateway.sources.virustotal import intel_syntax as vt
from tia.graph.vocabulary import EntityType
from tia.scoring.engine import ClusterScore

# (ANALYST TUNING) How rules are built.
MAX_CLUSTERS = 5
MAX_TRAITS = 3
# Most durable trait first. An exact certificate finds the same servers again rather than new
# ones, so it is the last resort.
PREFERENCE = (
    EntityType.BANNER_HASH.value,
    EntityType.HTTP_BODY_HASH.value,
    EntityType.HTTP_HEADERS_FP.value,
    EntityType.FAVICON_MMH3.value,
    EntityType.CERT_CN.value,
    EntityType.CERT_OU.value,
    EntityType.HTTP_HEADER.value,
    EntityType.CERT_ORG.value,
    EntityType.JARM.value,
    EntityType.X509_CERTIFICATE.value,
)
HOST_TYPES = (EntityType.IPV4.value, EntityType.IPV6.value)
CERT_TOKEN_TYPES = (EntityType.CERT_CN.value, EntityType.CERT_ORG.value, EntityType.CERT_OU.value)
# (ANALYST TUNING) Breadth of a rule from its free Shodan count: up to HUNTABLE hosts it reads in
# one page (the paid-search rule in AGENTS.md); above the noise policy's prevalence threshold
# (config/noise/policy.yaml, HR-29) it matches a shared template, not one operator.
HUNTABLE = 100
TOOLS = ("shodan", "censys", "modat", "netlas", "zoomeye", "fofa", "virustotal", "urlscan")
# Tools whose rule can be saved as a TIA signature (and, for Shodan, counted for free).
QUERY_SOURCES = ("shodan", "censys", "modat", "netlas", "zoomeye", "urlscan")
Clause = tuple[str, str]


def _issuer_only(roles: frozenset[str] | None) -> bool:
    return bool(roles) and roles == frozenset({"issuer"})


def _sha1(entity: Entity) -> str | None:
    sha1 = (entity.attributes or {}).get("sha1")
    return sha1 if isinstance(sha1, str) and sha1 else None


def _server_header(entity: Entity) -> str | None:
    name, sep, value = entity.value.partition(":")
    return value.strip() if sep and name.strip().lower() == "server" and value.strip() else None


def _virustotal(entity: Entity, roles: frozenset[str] | None) -> Clause | None:
    t = entity.type
    if t == EntityType.JARM.value:
        return "jarm", entity.value
    if t == EntityType.X509_CERTIFICATE.value and (sha1 := _sha1(entity)):
        return "ssl_thumbprint", sha1
    if t in (EntityType.CERT_CN.value, EntityType.CERT_ORG.value, EntityType.CERT_OU.value):
        return ("ssl_issuer" if _issuer_only(roles) else "ssl_subject"), entity.value
    if t == EntityType.HTTP_HEADER.value and (server := _server_header(entity)):
        return "port_banner", server
    return None


def _urlscan(entity: Entity, roles: frozenset[str] | None) -> Clause | None:
    return None  # urlscan indexes pages and resources (domains, IPs, file SHA-256), not servers


# VirusTotal and urlscan have no Athar backend (ADR-0016 §2): their own mappers stay.
MAPPERS: dict[str, Callable[[Entity, frozenset[str] | None], Clause | None]] = {
    "virustotal": _virustotal,
    "urlscan": _urlscan,
}
# Since T2.25.e (HR-44 decision 2): every other engine's rule is the Athar selection converted.
ATHAR_TOOLS = tuple(t for t in TOOLS if t not in MAPPERS)
NO_FIELD_NOTE = {
    "urlscan": "urlscan indexes pages and their resources, not server fingerprints.",
    "netlas": "Certificate fields need a paid Netlas plan; a free key gets 403.",
    "zoomeye": "Certificate O / OU and body hashes have no ZoomEye field on this plan.",
    "fofa": "Only fields confirmed by your own FOFA queries are used.",
}
SYNTAX_NOTE = {
    "fofa": f"FOFA syntax from {fofa.VERIFIED_BY}, {fofa.VERIFIED_ON}.",
    "virustotal": f"VirusTotal Intelligence modifiers ({vt.DOC}, {vt.VERIFIED_ON}); "
    "needs a key with Intelligence search.",
}
# The converter's notes for a value the engine's validator refused (`tia.athar.convert`).
REFUSED_NOTES = ("validator", "could not be rendered")


def _render(tool: str, clauses: list[Clause]) -> str:
    if tool == "virustotal":
        return vt.render_query(clauses)
    return render([(f, v, "eq") for f, v in clauses], tool)


def _after(created: datetime | None, since: datetime) -> bool:
    """`created >= since`, also when one side lost its time zone (SQLite in tests)."""
    if created is None:
        return False
    if (created.tzinfo is None) != (since.tzinfo is None):
        created, since = created.replace(tzinfo=None), since.replace(tzinfo=None)
    return created >= since


@dataclass(frozen=True)
class Trait:
    entity: Entity
    hosts: int  # cluster hosts it is seen on


def distinctive(entity: Entity, roles: frozenset[str] | None) -> bool:
    """A private CA's issuer CN: names the machine that issued the certificate, so one host is
    enough. Public CAs carry `noise` (CCADB) and are never distinctive."""
    attrs = entity.attributes or {}
    return (
        entity.type == EntityType.CERT_CN.value
        and _issuer_only(roles)
        and not attrs.get("noise")
        and token_cleared(attrs)
    )


def prevalence_threshold(scoring: Any) -> int | None:
    """HR-14's `link_strength.prevalence.count_above` (equal to the noise policy's, a test
    keeps them so), or None when the scoring settings set none."""
    prevalence = getattr(getattr(getattr(scoring, "scoring", None), "link_strength", None),
                         "prevalence", None)  # fmt: skip
    above = getattr(prevalence, "count_above", None)
    return above if isinstance(above, int) else None


def prevalent(entity: Entity, above: int | None) -> bool:
    """Shodan counted the trait on more hosts than `above` (the noise policy's prevalence
    threshold): a shared template, weak like noise (AGENTS.md, scoring). Unknown when uncounted."""
    total = counted(entity.attributes or {})
    return above is not None and total is not None and total > above


def shared_traits(
    cluster: ClusterScore,
    entities: Mapping[str, Entity],
    relationships: Sequence[RelationshipRow],
    roles: Mapping[uuid.UUID, frozenset[str]] | None = None,
    corrections: Corrections = NO_CORRECTIONS,
    prevalent_above: int | None = None,
) -> list[Trait]:
    """Fingerprints linked to at least two of the cluster's hosts (one if it has one), or
    distinctive on one, distinctive first, then in preference order. A certificate's CN and O
    count for the hosts that present it. Noise and uncleared tokens are left out, and so are
    traits Shodan counted on more than `prevalent_above` hosts (T2.25.j)."""
    roles = roles or {}
    hosts = {m for m in cluster.members if m in entities and entities[m].type in HOST_TYPES}
    neighbours: dict[str, set[str]] = {}
    for rel in relationships:
        src, dst = str(rel.src_entity_id), str(rel.dst_entity_id)
        if src in entities and dst in entities:
            neighbours.setdefault(src, set()).add(dst)
            neighbours.setdefault(dst, set()).add(src)
    seen: dict[str, set[str]] = {}
    for host in hosts:
        for other in neighbours.get(host, ()):
            seen.setdefault(other, set()).add(host)
            if entities[other].type == EntityType.X509_CERTIFICATE.value:
                for token in neighbours.get(other, ()):
                    if entities[token].type in CERT_TOKEN_TYPES:
                        seen.setdefault(token, set()).add(host)
    needed = min(2, len(hosts))
    traits = []
    for entity_id, on in seen.items():
        entity = entities[entity_id]
        attrs = entity.attributes or {}
        if entity.type not in PREFERENCE or attrs.get("noise"):
            continue
        if prevalent(entity, prevalent_above):
            continue
        if corrections.is_generic(entity.type, entity.value):
            continue  # the analyst called it generic (T1.35)
        if entity.type in TOKEN_VALUE_TYPES and not token_cleared(attrs):
            continue
        if len(on) < needed and not distinctive(entity, roles.get(entity.id)):
            continue
        traits.append(Trait(entity, len(on)))
    traits.sort(
        key=lambda t: (
            not distinctive(t.entity, roles.get(t.entity.id)),
            PREFERENCE.index(t.entity.type),
            -t.hosts,
            t.entity.value,
        )
    )
    return traits


def rate_breadth(total: int | None, prevalent_above: int) -> dict[str, Any]:
    """(ANALYST TUNING) What a rule's free Shodan count says about it."""
    if total is None:
        return {"total": None, "breadth": "unknown", "note": "Shodan count unavailable."}
    if total == 0:
        return {
            "total": 0,
            "breadth": "none",
            "note": "Shodan indexes no host for it today; other tools or history may.",
        }
    if total <= HUNTABLE:
        return {"total": total, "breadth": "huntable", "note": f"{total} hosts: one page."}
    if total <= prevalent_above:
        return {
            "total": total,
            "breadth": "wide",
            "note": f"{total} hosts: add a trait before searching.",
        }
    return {
        "total": total,
        "breadth": "too_broad",
        "note": f"{total:,} hosts: a shared template, not one operator. Not a hunting rule.",
    }


def tool_rule(
    tool: str,
    traits: Sequence[Trait],
    roles: Mapping[uuid.UUID, frozenset[str]],
    corrections: Corrections = NO_CORRECTIONS,
) -> dict[str, Any]:
    """VirusTotal's or urlscan's rule from the traits it can express (the most durable
    first); the other engines' come from `athar_tool_rules`."""
    mapper = MAPPERS[tool]
    used: list[tuple[Trait, Clause]] = []
    for trait in traits:
        clause = mapper(trait.entity, roles.get(trait.entity.id))
        if clause is not None and corrections.blocks(tool, clause[0], trait.entity.type):
            continue  # the analyst called this field wrong for this trait (T1.35)
        if clause is not None and clause[0] not in {c[0] for _, c in used}:
            used.append((trait, clause))
            if len(used) == 1 and distinctive(trait.entity, roles.get(trait.entity.id)):
                break  # a private CA's issuer CN is the rule: ANDing more would lose hosts
        if len(used) == MAX_TRAITS:
            break
    wanted = [t.entity.type for t in traits[: len(used) if _alone(used, roles) else MAX_TRAITS]]
    missing = sorted({t for t in wanted if t not in {u.entity.type for u, _ in used}})
    out: dict[str, Any] = {
        "tool": tool,
        "query": None,
        "clauses": [],
        "uses": [str(t.entity.id) for t, _ in used],
        "missing": missing,
        "coverage": "none",
        "note": SYNTAX_NOTE.get(tool, ""),
    }
    if not used:
        out["note"] = " ".join(x for x in (NO_FIELD_NOTE.get(tool, ""), out["note"]) if x) or (
            f"{tool} has no field for these fingerprints."
        )
        return out
    try:
        out["query"] = _render(tool, [c for _, c in used])
    except (QueryError, ValueError) as exc:
        out["note"] = f"Not rendered: {exc}"
        return out
    out["clauses"] = [{"field": f, "op": "eq", "value": v} for _, (f, v) in used]
    out["coverage"] = "partial" if missing else "full"
    return out


def _alone(used: Sequence[tuple[Trait, Clause]], roles: Mapping[uuid.UUID, frozenset[str]]) -> bool:
    return len(used) == 1 and distinctive(used[0][0].entity, roles.get(used[0][0].entity.id))


@lru_cache(maxsize=4096)
def _refused(tool: str, key: str, value: str) -> bool:
    """The engine has a field for the condition but its validator refuses the value."""
    try:
        conversion = selection_conversion({key: value}, tool)
    except ConvertError:
        return False
    return not conversion.branches and any(r in n for r in REFUSED_NOTES for n in conversion.notes)


def _usable(
    tool: str, by_id: Mapping[str, Entity], corrections: Corrections
) -> Callable[[tuple[str, str, str]], bool]:
    """Whether a condition `(trait id, key, value)` goes into this engine's selection: the
    engine expresses it, and the analyst did not call its field wrong for that trait (T1.35)."""

    def keep(condition: tuple[str, str, str]) -> bool:
        tid, key, value = condition
        fields = condition_fields(tool, key, value)
        kind = by_id[tid].type if tid in by_id else ""
        if (
            key == "tls.cert.sha1"
            and tid in by_id
            and keep((tid, "tls.cert.sha256", by_id[tid].value))
        ):
            return False  # the same certificate: its SHA-256 is enough where the engine has it
        return bool(fields) and not any(corrections.blocks(tool, f, kind) for f in fields)

    return keep


def _empty(tool: str, missing: list[str], note: str = "") -> dict[str, Any]:
    default = " ".join(x for x in (NO_FIELD_NOTE.get(tool, ""), SYNTAX_NOTE.get(tool, "")) if x)
    return {
        "tool": tool,
        "query": None,
        "clauses": [],
        "uses": [],
        "missing": missing,
        "coverage": "none",
        "note": note or default or f"{tool} has no field for these fingerprints.",
    }


def athar_tool_rules(
    tool: str,
    cluster: ClusterScore,
    traits: Sequence[Trait],
    by_id: Mapping[str, Entity],
    relationships: Sequence[RelationshipRow],
    roles: Mapping[uuid.UUID, frozenset[str]],
    corrections: Corrections = NO_CORRECTIONS,
) -> list[dict[str, Any]]:
    """One engine's rule since T2.25.e: the Athar selection of the cluster's main service
    (`tia.athar.produce.main_service`, the most durable trait's) converted for the engine. The
    selection holds only conditions the engine expresses and the analyst did not call a wrong
    field (`_usable`), so the next trait takes the place of one it cannot use, as the
    per-engine mappers did; `missing` names the leading traits it could not use."""
    keep = _usable(tool, by_id, corrections)
    groups = service_groups(cluster, traits, by_id, relationships, roles, MAX_TRAITS, keep)
    chosen = main_service(groups, traits)
    unusable = {
        str(t.entity.id)
        for t in traits
        if not any(
            keep((str(t.entity.id), k, v))
            for k, v in trait_conditions(t.entity, roles.get(t.entity.id))
        )
    }
    alone = any(
        distinctive(by_id[c[0]], roles.get(by_id[c[0]].id))
        for c in (chosen or [])[:1]
        if c[0] in by_id
    )
    lost = (
        set()
        if alone
        else {t.entity.type for t in traits[:MAX_TRAITS] if str(t.entity.id) in unusable}
    )
    if not chosen:
        refused = any(
            _refused(tool, k, v)
            for t in traits
            for k, v in trait_conditions(t.entity, roles.get(t.entity.id))
        )
        note = f"Not rendered: {tool}'s validator refuses these values." if refused else ""
        return [_empty(tool, sorted(lost), note)]
    selection = {key: value for _, key, value in chosen}
    lookup = {(key.partition("|")[0], value): tid for tid, key, value in chosen}
    wanted = list(dict.fromkeys(tid for tid, _, _ in chosen))
    try:
        conversion = selection_conversion(selection, tool)
    except ConvertError as exc:
        return [_empty(tool, sorted(lost), f"Not rendered: {exc}")]
    out = []
    for rule in branch_rules(tool, conversion, lookup):
        uses = [str(u) for u in rule["uses"]]
        missing = sorted({by_id[t].type for t in wanted if t not in uses and t in by_id} | lost)
        # the converter's own notes (catalog text) say why a render is not exact
        why = list(conversion.notes) if rule["fidelity"] != "exact" else []
        note = " ".join(x for x in (SYNTAX_NOTE.get(tool, ""), *why) if x)
        out.append(
            rule
            | {
                "uses": uses,
                "missing": missing,
                "coverage": "partial" if missing else "full",
                "note": note,
            }
        )
    if not out:
        return [_empty(tool, sorted({by_id[t].type for t in wanted if t in by_id} | lost))]
    return out


def _unique_rules(
    rules: list[dict[str, Any]], cluster_id: str, shown: dict[tuple[str, str], str]
) -> tuple[list[dict[str, Any]], list[str]]:
    """#56 (analyst 2026-11-16): two clusters split by a capped link can share every trait, so
    they would show the same rule twice. A rule an earlier cluster already shows is left out and
    that cluster is named in `repeats`; when nothing rendered is left, neither are the notes."""
    repeats = list(
        dict.fromkeys(shown[k] for r in rules if (k := (r["tool"], r["query"])) in shown)
    )
    fresh = [r for r in rules if (r["tool"], r["query"]) not in shown]
    if repeats and not any(r["query"] for r in fresh):
        fresh = []
    for rule in fresh:
        if rule["query"]:
            shown.setdefault((rule["tool"], rule["query"]), cluster_id)
    return fresh, repeats


def build_outcome(
    entities: Sequence[Entity],
    relationships: Sequence[RelationshipRow],
    clusters: Sequence[ClusterScore],
    roles: Mapping[uuid.UUID, frozenset[str]],
    since: datetime | None = None,
    corrections: Corrections = NO_CORRECTIONS,
    prevalent_above: int | None = None,
) -> dict[str, Any]:
    """The clusters (largest first, as scored) with their candidate rule per tool. The
    analyst's corrections (T1.35) drop generic traits and wrong fields; a trait counted on more
    than `prevalent_above` hosts makes no rule (`broad_traits` counts them)."""
    by_id = {str(e.id): e for e in entities}
    shown: dict[tuple[str, str], str] = {}  # (tool, canonical query) -> first cluster showing it
    out = []
    for cluster in clusters[:MAX_CLUSTERS]:
        members = [by_id[m] for m in cluster.members if m in by_id]
        traits = shared_traits(cluster, by_id, relationships, roles, corrections, prevalent_above)
        broad = (
            len(shared_traits(cluster, by_id, relationships, roles, corrections)) - len(traits)
            if prevalent_above is not None
            else 0
        )
        new = sum(1 for e in members if _after(e.created_at, since)) if since else None
        rules, repeats = _unique_rules(
            [
                rule
                for tool in TOOLS
                for rule in (
                    [tool_rule(tool, traits, roles, corrections)]
                    if tool in MAPPERS
                    else athar_tool_rules(
                        tool, cluster, traits, by_id, relationships, roles, corrections
                    )
                )
            ]
            if traits
            else [],
            cluster.id,
            shown,
        )
        out.append(
            {
                "cluster_id": cluster.id,
                "key": cluster.key,
                "confidence": cluster.confidence,
                "members": len(members),
                "hosts": sum(1 for e in members if e.type in HOST_TYPES),
                "new_members": new,
                "traits": [
                    {
                        "entity_id": str(t.entity.id),
                        "type": t.entity.type,
                        "value": t.entity.value,
                        "hosts": t.hosts,
                    }
                    for t in traits
                ],
                "rules": rules,
                "repeats": repeats,
                "broad_traits": broad,
            }
        )
    return {"clusters": out, "query_sources": list(QUERY_SOURCES)}
