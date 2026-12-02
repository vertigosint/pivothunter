"""Planner digest (spec §6.4 rule 4, §9.2): the case graph as compact typed facts.

The privileged planner never sees raw source text. Each entity becomes a reference (`E12`) with
its type, its validated value, its tags and the pivot options still open on it. Types whose value
is free text chosen by a third party (registrar names, titles) are withheld: the planner can
still pivot on them by reference, it just never reads the text.

Pivot tokens (ADR-0006: certificate CN/O, header values) are shown JSON-quoted once cleared:
by the rules, and by the LLM classifier when the rules alone cannot clear them. Until then (or
if the classifier was unavailable) they are withheld like free text.

Every other value is shown only in its type's shape (code review F-005): URLs and e-mail
addresses JSON-quoted with an adversary-chosen path or local part withheld unless clean, and
typed values as one run of value characters. See `public_value`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Entity, RelationshipRow
from tia.engine.noise.filter import CA_CATEGORIES, NoiseFilter
from tia.engine.noise.warninglists import WARNINGLIST_CATEGORY, lifted
from tia.engine.steering import SteeringState
from tia.engine.transforms.catalog import TransformSpec
from tia.feedback.corrections import NO_CORRECTIONS, Corrections
from tia.graph.vocabulary import RELATIONSHIP_TYPES, EntityType, RelationshipType
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect, screen

TEXT_VALUE_TYPES = frozenset({"registrar", "registrant_org", "html_title", "opencti_object"})
# Noise categories rendered from what the filter computes now, not from the stored tags.
_COMPUTED_TAGS = CA_CATEGORIES | {WARNINGLIST_CATEGORY}
TOKEN_VALUE_TYPES = frozenset({"cert_cn", "cert_org", "cert_ou", "http_header"})
MAX_DIGEST_ENTITIES = 200
MAX_VALUE_CHARS = 100
MAX_PATH_CHARS = 48
WITHHELD = "<text withheld>"
PATH_WITHHELD = "<path withheld>"
# --- (ANALYST TUNING, ADR-0018 decision 2, review queue #87) -----------------------------------
# The `links:` column of the digest at planner context 6: at most this many links per entity...
MAX_LINKS_PER_ENTITY = 6
# ...taken in this order of relationship types (what an analyst reads first to see which trait
# sits on which host; registration context last). Types not listed follow, by name.
LINK_ORDER: tuple[str, ...] = (
    RelationshipType.PRESENTS_CERTIFICATE.value,
    RelationshipType.RESOLVES_TO.value,
    RelationshipType.HISTORICAL_RESOLVES_TO.value,
    RelationshipType.CERT_SAN_CONTAINS.value,
    RelationshipType.SHARES_CERT_CN.value,
    RelationshipType.SHARES_CERT_ORG.value,
    RelationshipType.SHARES_CERT_OU.value,
    RelationshipType.SHARES_JARM.value,
    RelationshipType.SHARES_JA4X.value,
    RelationshipType.SHARES_FAVICON_MMH3.value,
    RelationshipType.SHARES_HTTP_BODY_HASH.value,
    RelationshipType.SHARES_HTTP_HEADERS_FP.value,
    RelationshipType.SHARES_HTTP_HEADER.value,
    RelationshipType.SHARES_BANNER_HASH.value,
    RelationshipType.SHARES_SSH_HOST_KEY_FP.value,
    RelationshipType.SHARES_HTML_TITLE.value,
    RelationshipType.HOSTED_IN_ASN.value,
    RelationshipType.IN_NETBLOCK.value,
    RelationshipType.USES_NAMESERVER.value,
    RelationshipType.REGISTERED_WITH.value,
    RelationshipType.REGISTRANT_OF.value,
    RelationshipType.SUBDOMAIN_OF.value,
)
# Never listed: a fan-out aggregate's link (the aggregate already says `cluster of N <type>`).
LINKS_EXCLUDED = frozenset({RelationshipType.MEMBER_OF_CLUSTER.value})
# ------------------------------------------------------------------------------------------------
_LINK_RANK = {name: rank for rank, name in enumerate(LINK_ORDER)}
Link = tuple[uuid.UUID, uuid.UUID, str]  # source entity, destination entity, relationship type
LOCAL_WITHHELD = "<local part withheld>"
# Typed values (IP, domain, hash, fingerprint, serial, ASN, CIDR, UUID…): one run of these
# characters. No space, quote, `|` or bracket, so a value cannot fake a digest column.
_TYPED_VALUE_RE = re.compile(r"[A-Za-z0-9._:/@+=\-]{1,512}")
_HOST_RE = re.compile(r"[A-Za-z0-9_\-]{1,63}(?:\.[A-Za-z0-9_\-]{1,63})*\.?")
_LOCAL_PART_RE = re.compile(r"[A-Za-z0-9._+\-]{1,64}")
# RFC 3986 path and query characters, minus the quote, `|` and the brackets.
_PATH_RE = re.compile(r"[A-Za-z0-9._~/?&=%:@!$+,;\-]+")
_URL_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})


@dataclass
class Digest:
    text: str
    refs: dict[str, uuid.UUID] = field(default_factory=dict)  # "E3" -> entity id
    options: dict[str, list[str]] = field(default_factory=dict)  # "E3" -> open transform ids
    types: dict[str, str] = field(default_factory=dict)  # "E3" -> entity type
    excluded: set[str] = field(default_factory=set)  # refs the analyst excluded (T1.20)
    roles: dict[str, frozenset[str]] = field(default_factory=dict)  # "E3" -> certificate roles
    case_hosts: dict[str, int] = field(default_factory=dict)  # "E3" -> case hosts tied to it

    def entity_id(self, ref: str) -> uuid.UUID | None:
        return self.refs.get(ref)


def token_cleared(attributes: Mapping[str, Any]) -> bool:
    """A pivot token the planner may read: a `token` verdict, and no LLM check outstanding."""
    check = attributes.get("token_check")
    return (
        isinstance(check, dict)
        and check.get("kind") == "token"
        and check.get("llm") in (None, "clean")
    )


def _clip(value: str) -> str:
    return value if len(value) <= MAX_VALUE_CHARS else value[: MAX_VALUE_CHARS - 1] + "…"


def _host(host: str) -> str | None:
    """A URL or e-mail host as the planner may read it: an IP literal or a DNS name."""
    bare = host.strip("[]")
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        return host if _HOST_RE.fullmatch(host) and not is_suspect(host) else None
    return host


def _url_value(value: str) -> str:
    """Scheme and validated host; the path and query only when they read as a short, clean
    token. An adversary chooses a scanned page's path (code review F-005)."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return WITHHELD
    host = _host(parts.hostname or "")
    if parts.scheme.lower() not in _URL_SCHEMES or host is None:
        return WITHHELD
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    rest = parts.path + (f"?{parts.query}" if parts.query else "")
    clean = (
        len(rest) <= MAX_PATH_CHARS
        and _PATH_RE.fullmatch(rest) is not None
        and screen(unquote(rest)).kind == "token"
        and not is_injection_suspect(unquote(rest))
    )
    shown = rest if rest in ("", "/") or clean else "/" + PATH_WITHHELD
    return json.dumps(f"{parts.scheme.lower()}://{netloc}{shown}", ensure_ascii=False)


def _email_value(value: str) -> str:
    """The domain part validated; the local part (sender-chosen text) only when it is clean."""
    local, sep, domain = value.rpartition("@")
    host = _host(domain)
    if not sep or host is None:
        return WITHHELD
    clean = (
        _LOCAL_PART_RE.fullmatch(local) is not None
        and not is_suspect(local)
        and not is_injection_suspect(local)
    )
    return json.dumps(f"{local if clean else LOCAL_WITHHELD}@{host}", ensure_ascii=False)


def public_value(entity: Entity) -> str:
    """The value as the planner may read it: the single gate for the digest, the agent tools,
    the hunt brief and the evidence pack (ADR-0006). Free-text types and uncleared tokens never
    leave as text. Every other value must have its type's shape (code review F-005): a URL shows
    its host and only a clean short path, an e-mail its domain and only a clean local part, and
    anything else must be one run of value characters (no space, quote or column separator)
    that the token screener does not flag. A value that fails is withheld."""
    if entity.type in TEXT_VALUE_TYPES:
        return WITHHELD
    if entity.type in TOKEN_VALUE_TYPES:
        if not token_cleared(entity.attributes or {}):
            return WITHHELD
        return json.dumps(entity.value[:MAX_VALUE_CHARS], ensure_ascii=False)
    if entity.type == EntityType.URL.value:
        return _url_value(entity.value)
    if entity.type == EntityType.EMAIL.value:
        return _email_value(entity.value)
    value = entity.value
    if not _TYPED_VALUE_RE.fullmatch(value) or is_suspect(value):
        return WITHHELD
    return _clip(value)


def public_stats(attrs: Mapping[str, Any]) -> list[str]:
    out = []
    stats = attrs.get("pivot_stats")
    if isinstance(stats, dict) and stats.get("transform_id"):
        out.append(f"last {stats['transform_id']}: total={stats.get('total')}")
    # ADR-0007 facts: how widely the trait is shared (free Shodan count of the census or of a
    # pivot), and for a certificate, its CA's key id and its SAN count. Counts and hex only.
    census = attrs.get("shodan_count")
    if isinstance(census, dict) and isinstance(census.get("total"), int):
        out.append(f"shodan_hosts={census['total']}")
    aki = attrs.get("authority_key_id")
    if isinstance(aki, str) and aki:
        out.append(f"ca_key_id={aki[:16]}")
    if attrs.get("kind") == "fanout":
        out.append(f"cluster of {attrs.get('count')} {attrs.get('member_type')}")
    shodan = attrs.get("shodan")
    if isinstance(shodan, dict) and shodan.get("ports"):
        out.append("ports=" + ",".join(str(p) for p in list(shodan["ports"])[:8]))
    return out


CERT_ROLES = frozenset({"subject", "issuer"})
_ROLE_EDGES = (
    RelationshipType.SHARES_CERT_CN.value,
    RelationshipType.SHARES_CERT_ORG.value,
    RelationshipType.SHARES_CERT_OU.value,
)
ROLE_EDGES = _ROLE_EDGES  # certificate -> name token edges that carry a `role`


CRT_SH_FINGERPRINT = "crtsh.cert_fingerprint"


def pointless_pivot(transform_id: str, attrs: Mapping[str, Any], noise: NoiseFilter) -> bool:
    """A pivot whose answer is known in advance (analyst 2026-11-12: two crt.sh lookups took
    ~30 s each and returned nothing on the TraderTraitor case).

    `crtsh.cert_fingerprint` only fetches the certificate's SHA-1 from Certificate Transparency.
    It is pointless when the SHA-1 is already known, and when a private CA issued the
    certificate: CT logs only hold certificates of publicly trusted CAs. An issuer is public when
    the noise filter lists it (`public_ca`, CCADB); an unknown issuer keeps the option."""
    if transform_id != CRT_SH_FINGERPRINT:
        return False
    if attrs.get("sha1"):
        return True
    untrusted = attrs.get("untrusted")
    issuer = untrusted.get("issuer_cn") if isinstance(untrusted, Mapping) else None
    if not isinstance(issuer, str) or not issuer.strip():
        return False
    return noise.issuer_kind(issuer, _aki(attrs)) != "public_ca"


PRIVATE_ISSUER_PIVOT = "shodan.cert_issuer_cn_to_hosts"


def private_issuer_token(entity: Entity, roles: frozenset[str]) -> bool:
    """A cleared, non-noise cert_cn seen only as an issuer: a private CA names the machine that
    issued the certificate (public CAs carry `noise:public_ca`)."""
    attrs = entity.attributes or {}
    return (
        entity.type == EntityType.CERT_CN.value
        and roles == frozenset({"issuer"})
        and not attrs.get("noise")
        and token_cleared(attrs)
    )


def _private_issuer(entity: Entity, roles: frozenset[str], options: list[str]) -> bool:
    """`private_issuer_token` whose issuer search is still an open option."""
    return private_issuer_token(entity, roles) and PRIVATE_ISSUER_PIVOT in options


def issuer_fact(kind: str | None) -> str | None:
    """`issuer=public_ca`, `issuer=self_signed` or `issuer=private` (F-015: a public CA's name
    with a key the CCADB does not list is a private CA)."""
    if kind is None:
        return None
    if kind in ("public_ca", "self_signed"):
        return f"issuer={kind}"
    return "issuer=private"


def _issuer_kind(etype: str, attrs: Mapping[str, Any], noise: NoiseFilter) -> str | None:
    """A certificate's issuer as a fact (`issuer_fact`). The issuer's name itself reaches the
    planner only as a cleared cert_cn token."""
    if etype != EntityType.X509_CERTIFICATE.value:
        return None
    return issuer_fact(noise.certificate_issuer(attrs))


def _aki(attrs: Mapping[str, Any]) -> str | None:
    aki = attrs.get("authority_key_id")
    return aki if isinstance(aki, str) and aki else None


async def token_roles(session: AsyncSession, case_id: uuid.UUID) -> dict[uuid.UUID, frozenset[str]]:
    """Certificate token -> the roles (`subject`, `issuer`) the normalisers put on its edges. A
    token can be both: a self-signed certificate repeats its subject as its issuer."""
    rows = await session.execute(
        select(RelationshipRow.dst_entity_id, RelationshipRow.attributes).where(
            RelationshipRow.case_id == case_id, RelationshipRow.type.in_(_ROLE_EDGES)
        )
    )
    roles: dict[uuid.UUID, set[str]] = {}
    for target, attrs in rows:
        attrs = attrs or {}
        found = {str(attrs.get("role"))} | (
            {"issuer"} if attrs.get("self_issued") is True else set()
        )
        if found & CERT_ROLES:
            roles.setdefault(target, set()).update(found & CERT_ROLES)
    return {target: frozenset(found) for target, found in roles.items()}


def link_columns(
    links: Sequence[Link], refs: Mapping[uuid.UUID, str], limit: int = MAX_LINKS_PER_ENTITY
) -> dict[uuid.UUID, str]:
    """Entity id -> its `links:` column (ADR-0018): `presents_certificate>E12; resolves_to<E3,E9;
    +2`. `>` is an outgoing link, `<` an incoming one. Only links between two entities the
    digest shows (`refs`) are named or counted, so hidden noise and entities past the digest
    cap never appear. Type names are the vocabulary's; anything else is ignored."""
    found: dict[uuid.UUID, set[tuple[int, str, str, int]]] = {}
    for src, dst, rel_type in links:
        if rel_type in LINKS_EXCLUDED or rel_type not in RELATIONSHIP_TYPES or src == dst:
            continue
        if src not in refs or dst not in refs:
            continue
        rank = _LINK_RANK.get(rel_type, len(LINK_ORDER))
        found.setdefault(src, set()).add((rank, rel_type, ">", int(refs[dst][1:])))
        found.setdefault(dst, set()).add((rank, rel_type, "<", int(refs[src][1:])))
    columns: dict[uuid.UUID, str] = {}
    for entity_id, items in found.items():
        ordered = sorted(items)
        groups: dict[tuple[str, str], list[str]] = {}
        for _, rel_type, direction, number in ordered[:limit]:
            groups.setdefault((rel_type, direction), []).append(f"E{number}")
        parts = [f"{t}{d}{','.join(others)}" for (t, d), others in groups.items()]
        if len(ordered) > limit:
            parts.append(f"+{len(ordered) - limit}")
        columns[entity_id] = "; ".join(parts)
    return columns


def build_digest(
    entities: list[Entity],
    specs: Mapping[str, TransformSpec],
    available: Mapping[str, bool],
    done: set[tuple[str, str]],
    noise: NoiseFilter,
    budget_credits: int,
    steering: SteeringState | None = None,
    token_roles: Mapping[uuid.UUID, frozenset[str]] | None = None,
    host_counts: Mapping[uuid.UUID, int] | None = None,
    corrections: Corrections = NO_CORRECTIONS,
    source_left: Mapping[str, int] | None = None,
    prefer: str | None = None,
    links: Sequence[Link] | None = None,
    clusters: Mapping[uuid.UUID, tuple[str, int]] | None = None,
) -> Digest:
    """`done`: (transform_id, entity_id) pairs already executed or skipped in this case.
    `source_left`: what each provider the analyst capped has left for this run (T2.26; Censys in
    credits, the others in requests): a transform it cannot pay for is not offered.
    `prefer`: the analyst's preferred search provider; its transforms are listed first.
    `steering`: analyst pins (listed first, tagged `pinned`) and exclusions (no options).
    `token_roles`: certificate token -> the roles it has on its certificates (`token_roles`).
    `corrections`: the analyst's feedback (T1.35): generic traits and unrelated entities keep
    no option, with a tag that says why.
    `links` (ADR-0018, planner context 6): the case's relationships; the digest then gets a
    `links:` column (`link_columns`). None: no column, the digest is as it always was.
    `clusters` (same): entity -> (cluster id, size) from `tia.scoring`, shown as `cluster=C2/5`
    in the stats: that the rules group these entities, never how sure the rules are."""
    steer = steering or SteeringState()
    roles_of = token_roles or {}
    # Hidden noise (public-CA names, T2.18.b) stays out of the planner's view unless pinned.
    visible = [
        e
        for e in entities
        if str(e.id) in steer.pinned
        or not noise.hidden({"type": e.type, "value": e.value, "attributes": e.attributes or {}})
    ]
    ordered = sorted(
        visible,
        key=lambda e: (
            str(e.id) not in steer.pinned,
            not (e.attributes or {}).get("seed"),
            -e.created_at.timestamp(),
            # Entities merged in one step share a timestamp: break ties on the typed value so
            # the E-references are stable from one run to the next (eval replay, T1.28).
            e.type,
            e.value,
        ),
    )[:MAX_DIGEST_ENTITIES]
    digest = Digest(text="")
    lines = []
    shown_links = (
        link_columns(links, {e.id: f"E{i}" for i, e in enumerate(ordered, start=1)})
        if links is not None
        else None
    )
    for index, entity in enumerate(ordered, start=1):
        ref = f"E{index}"
        attrs = entity.attributes or {}
        as_dict = {"type": entity.type, "value": entity.value, "attributes": attrs}
        options = []
        roles = roles_of.get(entity.id, frozenset())
        excluded = steer.is_excluded(str(entity.id), entity.value)
        corrected = corrections.excluded(str(entity.id), entity.type, entity.value)
        for spec in specs.values() if not (excluded or corrected) else ():
            if spec.input.value != entity.type or not available.get(spec.source, False):
                continue
            if spec.input_role and roles and spec.input_role not in roles:
                continue  # a subject filter on an issuer name finds nothing (T2.19.a)
            if (spec.id, str(entity.id)) in done or noise.blocked(spec.id, as_dict):
                continue
            if spec.planner_policy == "never":
                # Active transforms (2026-10-31) and VirusTotal's 1 request/day (T2.02) stay
                # analyst-only. `approval` ones (urlscan: 2026-11-04) are offered, and
                # the engine holds each such pivot until the analyst approves it.
                continue
            if spec.cost.api_credits > budget_credits:
                continue
            if source_left and spec.source in source_left:
                cost = spec.cost
                unit = cost.api_credits if spec.source == "censys" else cost.quota_requests
                if unit > source_left[spec.source]:
                    continue
            if pointless_pivot(spec.id, attrs, noise):
                continue
            options.append(spec.id)
        if prefer:  # stable: the catalog order holds within each group (T2.26)
            options.sort(key=lambda tid: specs[tid].source != prefer)
        tags = []
        if attrs.get("seed"):
            tags.append("seed")
        if excluded:
            tags.append("excluded-by-analyst")
            digest.excluded.add(ref)
        elif str(entity.id) in steer.pinned:
            tags.append("pinned-by-analyst")
        if corrected:
            tags.append(corrected)
        categories = noise.categories(
            {"type": entity.type, "value": entity.value, "attributes": attrs}
        )
        for tag in attrs.get("noise") or []:
            if isinstance(tag, dict) and tag.get("category") not in _COMPUTED_TAGS:
                tags.append(f"noise:{tag.get('category')}")
        tags.extend(f"noise:{c}" for c in sorted(categories & CA_CATEGORIES))
        if WARNINGLIST_CATEGORY in categories:
            # T1.46 (ADR-0014): a MISP warning list blocks it, unless the analyst lifted it.
            tags.append(
                "warninglist-lifted-by-analyst"
                if lifted(attrs)
                else f"noise:{WARNINGLIST_CATEGORY}"
            )
        # Context only (llm-council 2026-11-28): a `warn` list on a discovered entity too (a
        # Tor exit, a URL shortener, a top site); no block, no score factor.
        warn_lists = sorted({h.list for h in noise.warnings(as_dict) if h.effect == "warn"})
        tags.extend(f"warninglist:{name}" for name in warn_lists[:3])
        if _private_issuer(entity, roles, options):
            # ADR-0007: a recommendation the planner weighs, not a forced step (HR-17 case).
            tags.append("recommended:private-ca-issuer")
        elif "spoofed_public_ca" in categories:
            # F-015: a public CA's name on a key the CCADB does not list: likely a private CA.
            tags.append("recommended:spoofed-public-ca")
        if attrs.get("injection_flags"):
            tags.append("suspicious-text")
        option_text = ", ".join(
            f"{o}[{specs[o].cost.api_credits}cr,{specs[o].pivot_strength_prior}"
            f"{',approval' if specs[o].planner_policy == 'approval' else ''}]"
            for o in options
        )
        stats = public_stats(attrs)
        if host_counts is not None and entity.id in host_counts:
            stats.append(f"case_hosts={host_counts[entity.id]}")
            digest.case_hosts[ref] = host_counts[entity.id]
        issuer = _issuer_kind(entity.type, attrs, noise)
        if issuer:
            stats.append(issuer)
        if roles:
            stats.insert(0, "role=" + ",".join(sorted(roles)))
            digest.roles[ref] = roles
        if clusters is not None and entity.id in clusters:
            cluster_id, size = clusters[entity.id]
            stats.append(f"cluster={cluster_id}/{size}")
        parts = [
            ref,
            entity.type,
            public_value(entity),
            " ".join(tags) or "-",
            "; ".join(stats) or "-",
        ]
        if shown_links is not None:
            parts.append(f"links: {shown_links.get(entity.id) or 'none'}")
        lines.append(" | ".join(parts) + f" | options: {option_text or 'none'}")
        digest.refs[ref] = entity.id
        digest.options[ref] = options
        digest.types[ref] = entity.type
    header = (
        "ref | type | value | tags | stats | options"
        if shown_links is None
        else "ref | type | value | tags | stats | links | options"
    )
    truncated = len(visible) > len(ordered)
    note = f"\n({len(visible) - len(ordered)} older entities not shown)" if truncated else ""
    digest.text = "\n".join([header, *lines]) + note
    return digest
