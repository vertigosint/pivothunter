"""Hunt agent (T2.17.d, ADR-0005 decision 3): a confirmed cluster's fingerprints → signatures.

Once the pivot agent stops, `hunt_agent` looks for more servers of a cluster the scoring engine
already trusts. It only proposes: each signature is Shodan or (T2.23.c) ZoomEye native syntax,
parsed and validated like a planner query, then run by the deterministic `execute` node through
`query_step`. So a hunt has the same gates, budgets and events as a pivot, and the count always
comes first: Shodan's is free, ZoomEye's is a one-record probe (one point, its daily cap).

- Which cluster: `confidence` comes from `tia.scoring` (pure function of the graph), never from
  the LLM. Nothing here writes a score.
- Refining: a signature is `count` (free, nothing added to the graph) or `search` (one credit,
  only when the count fits one reviewable page). The outcome line gives the total and typed
  facets, which is what the next round refines on.
- What the model reads: a brief built from the digest (same references, same `public_value`
  gate) and facet values that pass a per-facet validator. Text facets (org, certificate names)
  are not even requested, so third-party text cannot come back that way.
- A signature must use one of the brief's fingerprints, by reference or by its exact value (live
  2026-11-06: models copy the hash they just read). That ties the hits to the cluster in the
  graph, and a hunt cannot drift into an unrelated query.
- Cluster-only fingerprints (T2.24, analyst 2026-11-29): when Shodan counts a fingerprint on no
  more hosts than the case already ties to it, every Shodan signature that requires it can only
  return known hosts. The brief says so, and a paid Shodan search requiring one is refused (a free
  count stays allowed, an exclusion `-filter:@E3` too). Same rule as a transform's pivot
  (`total <= known_hosts`: no search, analyst 2026-11-12). Live 2026-11-29: the agent spent its
  credits ANDing the cluster's body hash or certificate into every search, and missed the rotated
  servers. Trade-off: the case hosts are assumed to be the ones Shodan sees with it; a count still
  shows the total, and the analyst can run the search by hand.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field
from sqlalchemy import select

from tia.db.models import Entity, RelationshipRow
from tia.engine.census import counted
from tia.engine.digest import TOKEN_VALUE_TYPES, WITHHELD, Digest, public_value
from tia.engine.planner import (
    PLAN_SCHEMA,
    Evaluation,
    Plan,
    PlanStep,
    Text,
    ValidatedPlan,
    query_key,
    validate_plan,
)
from tia.engine.query import ZOOMEYE_ATHAR_ONLY, CompositeQuery, QueryError, entity_fields
from tia.engine.transforms.catalog import TransformSpec
from tia.graph.store import case_graph, edge_provenance
from tia.graph.vocabulary import EntityType
from tia.scoring.config import ScoringSettings
from tia.scoring.engine import LEVELS, ClusterScore
from tia.scoring.service import score_rows

# (ANALYST TUNING) What makes a cluster worth hunting, and how much of it the agent sees.
MIN_CONFIDENCE = "moderate"  # `low`, `moderate` or `high` (config/scoring.yaml decides the level)
MAX_CLUSTERS = 3
MAX_FINGERPRINTS = 20

# Types that describe how a server presents itself. Hosts, domains and networks say where it is,
# which is what a hunt looks for, not what it searches on.
FINGERPRINT_TYPES = frozenset(
    {
        EntityType.JARM.value,
        EntityType.X509_CERTIFICATE.value,
        EntityType.FAVICON_MMH3.value,
        EntityType.HTTP_BODY_HASH.value,
        EntityType.HTTP_HEADERS_FP.value,
        EntityType.BANNER_HASH.value,
        EntityType.CERT_CN.value,
        EntityType.CERT_ORG.value,
        EntityType.CERT_OU.value,
        EntityType.HTTP_HEADER.value,
    }
)
HOST_TYPES = (EntityType.IPV4.value, EntityType.IPV6.value)
# T2.23.c (analyst 2026-11-28): the sources a signature may name, in the brief's order. ZoomEye
# has no facets and no free count: its "count" is a one-record probe.
HUNT_SOURCES = ("shodan", "zoomeye")
HuntSource = Literal["shodan", "zoomeye"]
# The certificate filters that hold one role only; `ssl` (any certificate text) holds both.
ROLE_FIELDS = {"ssl.cert.subject.cn": "subject", "ssl.cert.issuer.cn": "issuer"}

# Typed facets only: reflex 8 of the course notes (a text rule becomes a hash rule through its
# facets). Each one has a validator below; a value that fails it never reaches the model.
HUNT_FACETS = ["http.headers_hash:3", "http.html_hash:3", "ssl.jarm:3", "port:3", "asn:3"]
_INT_HASH = re.compile(r"-?[0-9]{1,12}")
_FACET_VALUES: dict[str, re.Pattern[str]] = {
    "http.headers_hash": _INT_HASH,
    "http.html_hash": _INT_HASH,
    "ssl.jarm": re.compile(r"[0-9a-f]{62}"),
    "port": re.compile(r"[0-9]{1,5}"),
    "asn": re.compile(r"AS[0-9]{1,10}", re.IGNORECASE),
}

# Strict JSON schema like PLAN_SCHEMA: same head, `signatures` instead of `steps`.
HUNT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        **{k: v for k, v in PLAN_SCHEMA["properties"].items() if k != "steps"},
        "signatures": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "enum": list(HUNT_SOURCES)},
                    "query": {"type": "string"},
                    "search": {"type": "boolean"},
                    "rationale": {"type": "string"},
                    "expected_value": {"type": "string", "enum": ["low", "medium", "high"]},
                },
                "required": ["source", "query", "search", "rationale", "expected_value"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["evaluation", "hypothesis", "confidence", "stop", "stop_reason", "signatures"],
    "additionalProperties": False,
}


class Signature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Default for answers recorded before T2.23.c (the eval replays them): they were Shodan.
    source: HuntSource = "shodan"
    query: Annotated[str, BeforeValidator(lambda v: v[:500] if isinstance(v, str) else v)]
    search: bool
    rationale: Text = ""
    expected_value: Literal["low", "medium", "high"] = "medium"


class HuntPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evaluation: list[Evaluation] = Field(default_factory=list, max_length=20)
    hypothesis: Text
    confidence: Literal["low", "moderate", "high"]
    stop: bool
    stop_reason: Text = ""
    signatures: list[Signature] = Field(default_factory=list, max_length=10)

    def as_plan(self) -> Plan:
        return Plan(
            evaluation=self.evaluation,
            hypothesis=self.hypothesis,
            confidence=self.confidence,
            stop=self.stop,
            stop_reason=self.stop_reason,
            steps=[
                PlanStep(
                    kind="query",
                    query=s.query,
                    rationale=s.rationale,
                    expected_value=s.expected_value,
                )
                for s in self.signatures
            ],
        )


@dataclass(frozen=True)
class HuntTarget:
    cluster: ClusterScore
    fingerprints: tuple[Entity, ...]
    hosts: int


@dataclass(frozen=True)
class HuntBrief:
    text: str
    fingerprints: frozenset[uuid.UUID]
    # Exact values of the typed fingerprints. Tokens are left out: by reference only.
    values: Mapping[str, uuid.UUID] = field(default_factory=dict)
    # Fingerprints Shodan counts on no more hosts than the case holds (T2.24) -> their ref.
    cluster_only: Mapping[uuid.UUID, str] = field(default_factory=dict)
    # T2.25.f (hunt_agent@v3): the fingerprints themselves and their certificate roles, for
    # code to derive their Athar conditions (`tia.engine.hunt_athar`).
    entities: Mapping[uuid.UUID, Entity] = field(default_factory=dict)
    roles: Mapping[uuid.UUID, frozenset[str]] = field(default_factory=dict)


def _targets(
    entities: list[Entity], relationships: list[RelationshipRow], clusters: list[ClusterScore]
) -> list[HuntTarget]:
    """Fingerprints of a cluster: its own, and those one link away. A JARM or a header seen on
    many hosts rarely gets a strong link, yet it is exactly what a hunt starts from."""
    by_id = {str(e.id): e for e in entities}
    neighbours: dict[str, set[str]] = {}
    for rel in relationships:
        src, dst = str(rel.src_entity_id), str(rel.dst_entity_id)
        neighbours.setdefault(src, set()).add(dst)
        neighbours.setdefault(dst, set()).add(src)
    targets = []
    for cluster in clusters:
        around = set(cluster.members)
        for member in cluster.members:
            around |= neighbours.get(member, set())
        found = [
            by_id[i]
            for i in sorted(around)
            if i in by_id
            and by_id[i].type in FINGERPRINT_TYPES
            and not (by_id[i].attributes or {}).get("noise")
        ]
        if found:
            hosts = sum(by_id[m].type in HOST_TYPES for m in cluster.members if m in by_id)
            targets.append(HuntTarget(cluster, tuple(found), hosts))
    return targets[:MAX_CLUSTERS]


async def hunt_targets(
    session_factory: Any,
    case_id: uuid.UUID,
    specs: Mapping[str, TransformSpec],
    settings: ScoringSettings,
) -> list[HuntTarget]:
    """The clusters worth hunting now, largest first (the order `score_graph` gives them)."""
    async with session_factory() as session:
        entities, relationships = await case_graph(session, case_id)
        provenance = await edge_provenance(session, case_id)
    scored = score_rows(entities, relationships, provenance, specs, settings)
    floor = LEVELS.index(MIN_CONFIDENCE)
    confirmed = [c for c in scored.clusters if LEVELS.index(c.confidence) >= floor]
    return _targets(entities, relationships, confirmed)


def _fields_for(entity: Entity, roles: frozenset[str] | None, source: str = "shodan") -> list[str]:
    """Filters a fingerprint can fill, so the brief never invites an empty or refused query:
    a certificate token seen only as an issuer cannot fill the subject CN filter, and the
    reverse (T2.19.a); a certificate known by its SHA-256 alone cannot fill the SHA-1
    filter (T2.19.b: the model put the SHA-256 there). ZoomEye uses the same field names for
    both (its certificate fingerprint is the SHA-1 too, T2.23.a)."""
    fields = set(entity_fields(entity.type, source))
    if not isinstance((entity.attributes or {}).get("sha1"), str):
        fields.discard("ssl.cert.fingerprint")
    if roles:
        return sorted(f for f in fields if ROLE_FIELDS.get(f, "") in roles or f not in ROLE_FIELDS)
    return sorted(fields)


def _server_value(entity: Entity) -> str | None:
    """`Server: nginx/1.18` -> `nginx/1.18`, the value ZoomEye's `http.header.server` holds."""
    from tia.engine.query import FIELD_MAPS

    try:
        return FIELD_MAPS["zoomeye"]["http.header.server"][1]["http_header"](entity)
    except (QueryError, ValueError):
        return None


def _fill_column(entity: Entity, roles: frozenset[str] | None, sources: tuple[str, ...]) -> str:
    """One source: the field list as before T2.23.c. Several: `shodan: …; zoomeye: …`."""
    if sources == ("shodan",):
        return ", ".join(_fields_for(entity, roles))
    parts = [f"{s}: {', '.join(_fields_for(entity, roles, s)) or '-'}" for s in sources]
    return "; ".join(parts)


def build_brief(
    targets: list[HuntTarget],
    digest: Digest,
    sources: tuple[str, ...] = ("shodan",),
    *,
    athar: bool = False,
) -> HuntBrief | None:
    """The targets as the digest shows them: only what the wave may see, by reference.
    `sources`: the hunt sources available this run, in `HUNT_SOURCES` order. `athar`
    (hunt_agent@v3, T2.25.f): each fingerprint's Athar conditions and the engines that take
    them whole, instead of the native filters."""
    refs = {entity_id: ref for ref, entity_id in digest.refs.items()}
    column = "Athar condition | engines" if athar else "filters it can fill"
    lines = ["cluster | confidence | hosts", f"ref | type | value | {column}"]
    entities: dict[uuid.UUID, Entity] = {}
    roles: dict[uuid.UUID, frozenset[str]] = {}
    usable: set[uuid.UUID] = set()
    values: dict[str, uuid.UUID] = {}
    cluster_only: dict[uuid.UUID, str] = {}
    for target in targets:
        shown = [
            e for e in target.fingerprints if e.id in refs and refs[e.id] not in digest.excluded
        ][:MAX_FINGERPRINTS]
        if not shown:
            continue
        lines.append(f"{target.cluster.id} | {target.cluster.confidence} | {target.hosts}")
        if athar:
            # v3: the hosts a signature's `check_host` may name (references only, T2.25.f)
            hosts = sorted(
                (refs[uuid.UUID(m)] for m in target.cluster.members if _host_ref(m, refs, digest)),
                key=lambda r: int(r[1:]) if r[1:].isdigit() else 0,
            )
            if hosts:
                lines.append(f"hosts (check_host): {', '.join('@' + r for r in hosts)}")
        for entity in shown:
            ref = refs[entity.id]
            role = digest.roles.get(ref)
            entities[entity.id] = entity
            if role is not None:
                roles[entity.id] = role
            if athar:
                from tia.engine.hunt_athar import brief_line_conditions, brief_line_engines

                fields = (
                    f"{brief_line_conditions(entity, role)} | "
                    f"{brief_line_engines(entity, role, sources)}"
                )
            else:
                fields = _fill_column(entity, role, sources)
            line = f"{ref} | {entity.type} | {public_value(entity)} | {fields}"
            note = _cluster_only_note(entity, digest.case_hosts.get(ref))
            if note:
                cluster_only[entity.id] = ref
                line += f" | {note}"
            lines.append(line)
            usable.add(entity.id)
            # A cleared token is shown by value, so the model may copy it, as the prompt allows
            # (T2.19.b). A withheld one can only be named by reference: its value never showed.
            if entity.type not in TOKEN_VALUE_TYPES or public_value(entity) != WITHHELD:
                values[entity.value] = entity.id
                sha1 = (entity.attributes or {}).get("sha1")  # what Shodan knows a certificate by
                if isinstance(sha1, str):
                    values[sha1] = entity.id
                if "zoomeye" in sources and entity.type == EntityType.HTTP_HEADER.value:
                    server = _server_value(entity)  # ZoomEye matches the header's value
                    if server:
                        values[server] = entity.id
    if not usable:
        return None
    if cluster_only:
        lines[1] += " | note"
    return HuntBrief("\n".join(lines), frozenset(usable), values, cluster_only, entities, roles)


def _host_ref(member: str, refs: Mapping[uuid.UUID, str], digest: Digest) -> bool:
    """A cluster member the digest shows as a host (an IP the wave may name by reference)."""
    try:
        entity_id = uuid.UUID(member)
    except ValueError:
        return False
    ref = refs.get(entity_id)
    return ref is not None and digest.types.get(ref) in HOST_TYPES and ref not in digest.excluded


def _cluster_only_note(entity: Entity, case_hosts: int | None) -> str | None:
    """Code-made fact (ADR-0007): counts only. None when Shodan's count is unknown or larger."""
    total = counted(entity.attributes or {})
    if total is None or case_hosts is None or total > case_hosts:
        return None
    return (
        f"cluster-only: Shodan counts {total} host(s) with it, the case holds {case_hosts};"
        " a Shodan search that requires it finds nothing new"
    )


def _fingerprint_of(query: CompositeQuery, brief: HuntBrief) -> uuid.UUID | None:
    for clause in query.clauses:
        if clause.entity_id in brief.fingerprints:
            return clause.entity_id
        if clause.op in ("eq", "exact") and str(clause.value) in brief.values:
            return brief.values[str(clause.value)]
    return None


def _cluster_only_in(query: CompositeQuery, brief: HuntBrief) -> str | None:
    """The ref of a cluster-only fingerprint the query requires (an exclusion does not count)."""
    for clause in query.clauses:
        if clause.op == "neq":
            continue
        entity_id = clause.entity_id
        if entity_id is None and clause.value is not None:
            entity_id = brief.values.get(str(clause.value))
        if entity_id is not None and entity_id in brief.cluster_only:
            return brief.cluster_only[entity_id]
    return None


def validate_hunt(
    hunt: HuntPlan,
    digest: Digest,
    brief: HuntBrief,
    *,
    wave: int,
    max_steps: int,
    searched: list[str],
    sources: tuple[str, ...] = ("shodan",),
    athar_built: bool = False,
) -> ValidatedPlan:
    """The planner's validation, then what is specific to a hunt. `searched`: signatures this
    run already sent to the paid search, which would spend a credit to learn nothing.
    `sources`: the hunt sources available this run; a signature naming another is refused.
    `athar_built` (hunt_agent@v3): code wrote the signatures from Athar conditions, so the
    ZoomEye fields kept out of the v2 brief (`ZOOMEYE_ATHAR_ONLY`) are allowed."""
    validated = validate_plan(
        hunt.as_plan(),
        digest,
        wave=wave,
        max_steps=max_steps,
        query_available=True,
        query_sources={i: s.source for i, s in enumerate(hunt.signatures, start=1)},
        dedupe_queries=False,  # count vs search of the same clauses; `searched` judges repeats
    )
    steps = []
    for step in validated.steps:
        signature = hunt.signatures[int(step.step_id.rsplit("S", 1)[1]) - 1]
        if step.query is None:  # validate_plan always sets it for query steps
            continue
        if signature.source not in sources:
            validated.rejected.append((step.step_id, f"{signature.source} is not available"))
            continue
        hidden = sorted({c.field for c in step.query.clauses} & ZOOMEYE_ATHAR_ONLY)
        if signature.source == "zoomeye" and hidden and not athar_built:
            reason = f"{', '.join(hidden)} is not a hunt field (use the fields the prompt lists)"
            validated.rejected.append((step.step_id, reason))
            validated.parse_errors.append(reason)  # the model can fix it: one repair turn
            continue
        fingerprint = _fingerprint_of(step.query, brief)
        if fingerprint is None:
            reason = "a signature must use a fingerprint of the brief"
            validated.rejected.append((step.step_id, reason))
            validated.parse_errors.append(reason)  # the model can fix it: one repair turn
            continue
        step.entity_id = step.entity_id or fingerprint
        # Typed facets are Shodan's; a ZoomEye probe returns none (T2.23.c).
        facets = list(HUNT_FACETS) if signature.source == "shodan" else []
        step.query = step.query.model_copy(update={"facets": facets})
        if signature.search and signature_key(step.query) in searched:
            validated.rejected.append((step.step_id, "this signature was already searched"))
            continue
        only = _cluster_only_in(step.query, brief) if signature.search else None
        if only is not None and signature.source == "shodan":
            reason = (
                f"{only} is cluster-only: a Shodan search requiring it finds nothing new"
                " (count it, or drop it from the search)"
            )
            validated.rejected.append((step.step_id, reason))
            validated.parse_errors.append(reason)  # the model can fix it: one repair turn
            continue
        step.hunt_mode = "search" if signature.search else "count"
        steps.append(step)
    validated.steps = steps
    return validated


def signature_key(query: Any) -> str:
    """Clauses only: entity ids and literals the model wrote, never a resolved value. A ZoomEye
    signature is keyed with its source (a Shodan key stays as it was before T2.23.c)."""
    return query_key(query)


ClauseKeys = frozenset[tuple[str, str, str]]


def clause_keys(query: Any) -> ClauseKeys:
    """A query's clauses as a set (field, op, entity id or literal): a query holding every
    clause of another is narrower (AND), so it can only count fewer hosts (T2.25.f)."""
    return frozenset(
        (
            c.field,
            c.op,
            str(c.entity_id) if c.entity_id is not None else repr(c.values or c.value),
        )
        for c in query.clauses
    )


def typed_facets(facets: Mapping[str, Any]) -> str:
    """`http.headers_hash -870841360 (12), port 7443 (9)`: only values that pass their validator,
    so what the source returned cannot carry anything else to the model."""
    out = []
    for name, pattern in _FACET_VALUES.items():
        for row in facets.get(name) or []:
            value = str(row.get("value")) if isinstance(row, dict) else ""
            count = row.get("count") if isinstance(row, dict) else None
            if pattern.fullmatch(value) and isinstance(count, int):
                out.append(f"{name} {value} ({count})")
    return ", ".join(out)


async def known_servers(session_factory: Any, case_id: uuid.UUID) -> int:
    """Hosts of the case that are not shared infrastructure: what a signature can add."""
    async with session_factory() as session:
        rows = await session.scalars(
            select(Entity).where(Entity.case_id == case_id, Entity.type.in_(HOST_TYPES))
        )
        return sum(not (row.attributes or {}).get("noise") for row in rows)
