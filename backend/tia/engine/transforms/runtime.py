"""Catalog transforms implementing the frozen `Transform` contract (spec §6.3).

A transform is deterministic and typed: it checks its input type, calls one source client
through `SourceQuery` (the clients validate values and render queries), and checks that every
emitted entity type was declared in the catalog. Search transforms follow the Shodan credit
policy: a free count first; the paid search only when the fan-out is small enough. Otherwise the
result stays aggregated on the input entity (`pivot_stats`), which the engine reports as a
skipped expansion rather than flooding the graph.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from tia.contracts.sources import SourceClient, SourceQuery, SourceResult
from tia.contracts.transforms import TransformInput, TransformOutput
from tia.engine.transforms.catalog import TransformSpec, load_transform_specs
from tia.graph.vocabulary import RELATIONSHIP_TYPES

# One search page = 100 results = 1 credit (source-shodan credit policy, rule 2).
SEARCH_PAGE_SIZE = 100
_CRTSH_ID_RE = re.compile(r"^crtsh:([0-9]{1,15})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

EntityLookup = Callable[[str], Awaitable[Mapping[str, Any] | None]]
# entity id -> hosts of the case already tied to it (`tia.graph.store.known_hosts`).
HostCount = Callable[[str], Awaitable[int]]
"""entity_id -> attributes of that entity in the case graph (None when unknown)."""


class TransformError(RuntimeError):
    pass


class TransformPreconditionError(TransformError):
    """The input lacks what the transform needs (e.g. a cert SHA-1): run another one first."""


class SourceDisabledError(TransformError):
    """No client or no key for the transform's source."""


class ActiveTransformDisabledError(SourceDisabledError):
    """An `opsec: active` transform while active mode is off (TIA_ACTIVE_TRANSFORMS)."""


ACTIVE_DISABLED = "active transform (can reach adversary infrastructure): off in passive mode"


Handler = Callable[["CatalogTransform", TransformInput], Awaitable[SourceResult]]


class CatalogTransform:
    def __init__(
        self,
        spec: TransformSpec,
        handler: Handler,
        sources: Mapping[str, SourceClient],
        lookup: EntityLookup | None = None,
        allow_active: bool = False,
        hosts: HostCount | None = None,
    ) -> None:
        self.spec = spec
        self.allow_active = allow_active
        self.id = spec.id
        self.input_type = spec.input.value
        self.output_types = [t.value for t in spec.output]
        self.source = spec.source
        self._handler = handler
        self._sources = sources
        self._lookup = lookup
        self._hosts = hosts

    @property
    def blocked_by_mode(self) -> bool:
        return self.spec.opsec == "active" and not self.allow_active

    @property
    def available(self) -> bool:
        client = self._sources.get(self.source)
        return client is not None and client.enabled and not self.blocked_by_mode

    def client(self) -> SourceClient:
        if self.blocked_by_mode:
            raise ActiveTransformDisabledError(ACTIVE_DISABLED)
        client = self._sources.get(self.source)
        if client is None or not client.enabled:
            raise SourceDisabledError(f"source {self.source!r} is not configured (missing key?)")
        return client

    async def attributes(self, entity_id: str) -> Mapping[str, Any]:
        if self._lookup is None:
            return {}
        return await self._lookup(entity_id) or {}

    async def known_hosts(self, entity_id: str) -> int:
        """Hosts of the case already tied to the entity (0 without a case, e.g. the CLI)."""
        return 0 if self._hosts is None else await self._hosts(entity_id)

    async def run(self, inp: TransformInput) -> TransformOutput:
        """`Transform` contract entry point."""
        output, _ = await self.run_with_provenance(inp)
        return output

    async def run_with_provenance(self, inp: TransformInput) -> tuple[TransformOutput, str | None]:
        """Same as `run`, plus the raw blob reference of the source response (provenance)."""
        if inp.entity_type != self.input_type:
            raise TransformError(f"{self.id} takes {self.input_type}, got {inp.entity_type}")
        result = await self._handler(self, inp)
        allowed = set(self.output_types) | {self.input_type}
        for entity in result.entities:
            if entity.get("type") not in allowed:
                raise TransformError(f"{self.id} emitted undeclared type {entity.get('type')!r}")
        for rel in result.relationships:
            if rel.get("type") not in RELATIONSHIP_TYPES:
                raise TransformError(f"{self.id} emitted unknown relationship {rel.get('type')!r}")
        output = TransformOutput(entities=result.entities, relationships=result.relationships)
        return output, result.raw_blob_ref


def _query(t: CatalogTransform, key: str, params: dict[str, Any]) -> SourceQuery:
    return SourceQuery(source=t.source, normalised_key=f"{t.id}:{key}", params=params)


# --- handlers -----------------------------------------------------------------------------


async def _rdap(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    return await t.client().fetch(_query(t, inp.value, {"domain": inp.value, **t.spec.params}))


async def _crtsh(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    if t.spec.input.value != "x509_certificate":
        return await t.client().fetch(_query(t, inp.value, {"domain": inp.value, **t.spec.params}))
    params: dict[str, Any] = {"op": "cert", "entity_value": inp.value}
    match = _CRTSH_ID_RE.match(inp.value)
    if match:
        params["crtsh_id"] = int(match.group(1))
    elif _SHA256_RE.match(inp.value):
        params["sha256"] = inp.value
    else:
        raise TransformPreconditionError(f"{t.id} needs a crt.sh id or a SHA-256 certificate")
    return await t.client().fetch(_query(t, inp.value, params))


async def _ripestat(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    params = {"resource": inp.value, **t.spec.params}
    return await t.client().fetch(_query(t, inp.value, params))


async def _dns(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    key = "ip" if inp.entity_type in ("ipv4", "ipv6") else "domain"
    return await t.client().fetch(_query(t, inp.value, {key: inp.value, **t.spec.params}))


async def _virustotal(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    return await t.client().fetch(_query(t, inp.value, {"subject": inp.value, **t.spec.params}))


async def _censys_value(t: CatalogTransform, inp: TransformInput) -> str:
    """The value to query with: an attribute from the graph (SHA-1/SHA-256 of a certificate),
    or the entity value itself when it already is the hash (Censys/Shodan cert entities)."""
    if t.spec.value_from == "value":
        return inp.value
    attr = t.spec.value_from.removeprefix("attributes.")
    value = str((await t.attributes(inp.entity_id)).get(attr) or "")
    if not value and attr == "sha256" and _SHA256_RE.match(inp.value):
        return inp.value  # the entity value already is the SHA-256
    if not value:
        label = {"sha1": "SHA-1", "sha256": "SHA-256"}.get(attr, attr.upper())
        raise TransformPreconditionError(
            f"{t.id} needs the certificate {label}: run crtsh.cert_fingerprint first"
        )
    return value


async def _censys(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """Censys has no free count: one search call (1 credit) carries `total_hits` plus the first
    page, so the count-first policy collapses into a single probe with page_size = the fan-out
    limit. Above the limit the hits are dropped and only the stats stay on the input entity."""
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}

    if t.spec.filter is None:  # asset lookup (host by IP, certificate by SHA-256)
        if inp.entity_type in ("ipv4", "ipv6"):
            params: dict[str, Any] = {"op": "host", "ip": inp.value}
        elif inp.entity_type == "x509_certificate":
            params = {"op": "cert", "sha256": await _censys_value(t, inp)}
        else:
            raise TransformError(f"{t.id} cannot look up a {inp.entity_type}")
        result = await client.fetch(_query(t, inp.value, params))
        _set_pivot_stats(result, t, subject, total=None, expanded=True, reason="lookup", credits=1)
        return result

    value = await _censys_value(t, inp)
    limit = min(t.spec.fanout_threshold, SEARCH_PAGE_SIZE)
    searched = await client.fetch(
        _query(
            t,
            f"search:{value}",
            {
                "op": "search",
                "filters": [[t.spec.filter, value]],
                "subject": subject,
                "page_size": limit,
            },
        )
    )
    stats = _subject_attrs(searched, subject).get("censys_search", {})
    total = stats.get("total") if isinstance(stats.get("total"), int) else None
    if not total:
        expanded, reason = False, "no hits"
    elif total > limit:
        expanded, reason = False, f"fan-out {total} > {limit}: aggregated, not expanded"
    else:
        expanded, reason = True, "within fan-out threshold"
    if not expanded and total:  # keep only the subject entity, not the hit page
        searched = SourceResult(
            entities=[
                e
                for e in searched.entities
                if e.get("type") == subject["type"] and e.get("value") == subject["value"]
            ],
            relationships=[],
            raw_blob_ref=searched.raw_blob_ref,
        )
    _set_pivot_stats(searched, t, subject, total=total, expanded=expanded, reason=reason, credits=1)
    return searched


MODAT_PAGE_SIZE = 10  # analyst 2026-11-21: at most 10 hosts per Modat search


async def _modat(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """Modat (T2.21): a host lookup is free; a search spends one of the month's searches and
    carries the total plus the first page (10 hosts), so it is a single probe like Censys.
    Above the fan-out threshold only the stats stay on the input entity. Body hashes are
    searched by SHA-256 only (`sha256:<hex>`, Censys and Modat), never Shodan's mmh3."""
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}
    if t.spec.filter is None:
        if inp.entity_type not in ("ipv4", "ipv6"):
            raise TransformError(f"{t.id} cannot look up a {inp.entity_type}")
        result = await client.fetch(_query(t, inp.value, {"op": "host", "ip": inp.value}))
        _set_pivot_stats(result, t, subject, total=None, expanded=True, reason="lookup", credits=0)
        return result

    value = await _censys_value(t, inp)
    if inp.entity_type == "http_body_hash":
        if not value.startswith("sha256:") or not _SHA256_RE.match(value[7:]):
            raise TransformPreconditionError(
                f"{t.id} needs a SHA-256 body hash (`sha256:<hex>`); this one is Shodan's mmh3"
            )
        value = value[7:]
    match = str(t.spec.params.get("match") or "eq")
    if match not in ("eq", "exact"):
        raise TransformError(f"{t.id}: params.match must be eq or exact")
    limit = min(t.spec.fanout_threshold, MODAT_PAGE_SIZE)
    searched = await client.fetch(
        _query(
            t,
            f"search:{value}",
            {
                "op": "search",
                "filters": [[t.spec.filter, value, match]],
                "subject": subject,
                "page_size": limit,
            },
        )
    )
    stats = _subject_attrs(searched, subject).get("modat_search", {})
    total = stats.get("total") if isinstance(stats.get("total"), int) else None
    if not total:
        expanded, reason = False, "no hits"
    elif total > limit:
        expanded, reason = False, f"fan-out {total} > {limit}: aggregated, not expanded"
    else:
        expanded, reason = True, "within fan-out threshold"
    if not expanded and total:  # keep only the subject entity, not the hit page
        searched = SourceResult(
            entities=[
                e
                for e in searched.entities
                if e.get("type") == subject["type"] and e.get("value") == subject["value"]
            ],
            relationships=[],
            raw_blob_ref=searched.raw_blob_ref,
        )
    _set_pivot_stats(searched, t, subject, total=total, expanded=expanded, reason=reason, credits=0)
    return searched


NETLAS_PAGE_SIZE = 20  # one Netlas search call


async def _netlas(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """Netlas (T2.22, analyst 2026-11-21 "Count, then search"): a search returns no total and
    costs a coin per result, so count first (1 request, no coin) and search only when
    0 < total <= the page. Body hashes by SHA-256 only (`sha256:<hex>`), never Shodan's mmh3."""
    if t.spec.filter is None:
        raise TransformError(f"{t.id}: Netlas transforms are searches")
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}
    value = await _censys_value(t, inp)
    if inp.entity_type == "http_body_hash":
        if not value.startswith("sha256:") or not _SHA256_RE.match(value[7:]):
            raise TransformPreconditionError(
                f"{t.id} needs a SHA-256 body hash (`sha256:<hex>`); this one is Shodan's mmh3"
            )
        value = value[7:]
    if inp.entity_type == "http_header":
        name, sep, header_value = value.partition(":")
        if not sep or name.strip().lower() != "server" or not header_value.strip():
            raise TransformPreconditionError(f"{t.id} takes a `Server: …` header token")
        value = header_value.strip()
    filters = [[t.spec.filter, value]]
    counted = await client.fetch(
        _query(t, f"count:{value}", {"op": "count", "filters": filters, "subject": subject})
    )
    raw_total = _subject_attrs(counted, subject).get("netlas_count", {}).get("total")
    total = raw_total if isinstance(raw_total, int) and not isinstance(raw_total, bool) else None
    limit = min(t.spec.fanout_threshold, NETLAS_PAGE_SIZE)
    if not total:
        result = SourceResult(entities=[{**subject, "attributes": {}}], relationships=[])
        _set_pivot_stats(
            result, t, subject, total=total, expanded=False, reason="no hits", credits=0
        )
        return result
    if total > limit:
        result = SourceResult(entities=[{**subject, "attributes": {}}], relationships=[])
        reason = f"fan-out {total} > {limit}: counted, not searched (no coin spent)"
        _set_pivot_stats(result, t, subject, total=total, expanded=False, reason=reason, credits=0)
        return result
    searched = await client.fetch(
        _query(
            t,
            f"search:{value}",
            {"op": "search", "filters": filters, "subject": subject, "total": total},
        )
    )
    _set_pivot_stats(
        searched,
        t,
        subject,
        total=total,
        expanded=True,
        reason="within fan-out threshold",
        credits=0,
    )
    return searched


ZOOMEYE_PAGE_SIZE = 100  # TIA's largest ZoomEye page (one point per record)


async def _zoomeye(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """ZoomEye (T2.23): no free count, one point per record returned. Probe with one record (the
    answer carries the total, at most 1 point); a total of 1 is already the whole answer; search
    only when 1 < total <= the fan-out threshold. A certificate is searched by its SHA-1 (live:
    ZoomEye's `ssl.cert.fingerprint` is the SHA-1), a header token by its `Server` value."""
    if t.spec.filter is None:
        raise TransformError(f"{t.id}: ZoomEye transforms are searches")
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}
    value = await _censys_value(t, inp)
    if inp.entity_type == "http_header":
        name, sep, header_value = value.partition(":")
        if not sep or name.strip().lower() != "server" or not header_value.strip():
            raise TransformPreconditionError(f"{t.id} takes a `Server: …` header token")
        value = header_value.strip()
    match = str(t.spec.params.get("match") or "eq")
    if match not in ("eq", "exact"):
        raise TransformError(f"{t.id}: params.match must be eq or exact")
    filters = [[t.spec.filter, value, match]]
    probed = await client.fetch(
        _query(t, f"probe:{value}", {"op": "probe", "filters": filters, "subject": subject})
    )
    raw_total = _subject_attrs(probed, subject).get("zoomeye_search", {}).get("total")
    total = raw_total if isinstance(raw_total, int) and not isinstance(raw_total, bool) else None
    limit = min(t.spec.fanout_threshold, ZOOMEYE_PAGE_SIZE)
    if not total:
        _set_pivot_stats(
            probed, t, subject, total=total, expanded=False, reason="no hits", credits=0
        )
        return probed
    if total == 1:  # the probe already holds the one record
        _set_pivot_stats(
            probed, t, subject, total=1, expanded=True, reason="within fan-out threshold", credits=0
        )
        return probed
    if total > limit:
        result = SourceResult(
            entities=[
                e
                for e in probed.entities
                if e.get("type") == subject["type"] and e.get("value") == subject["value"]
            ],
            relationships=[],
            raw_blob_ref=probed.raw_blob_ref,
        )
        reason = f"fan-out {total} > {limit}: probed, not searched (1 point spent)"
        _set_pivot_stats(result, t, subject, total=total, expanded=False, reason=reason, credits=0)
        return result
    searched = await client.fetch(
        _query(
            t,
            f"search:{value}",
            {"op": "search", "filters": filters, "subject": subject, "total": total},
        )
    )
    _set_pivot_stats(
        searched,
        t,
        subject,
        total=total,
        expanded=True,
        reason="within fan-out threshold",
        credits=0,
    )
    return searched


async def _urlscan(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """urlscan has no free count: one search call carries `total` (exact up to 10,000) plus the
    first page, so the count-first policy collapses into a single probe with size = the fan-out
    limit. Above the limit the hits are dropped and only the stats stay on the input entity.
    Search only — the client has no code path to a scan submission (POST /api/v1/scan/)."""
    if t.spec.filter is None:
        raise TransformError(f"{t.id}: urlscan transforms are search-only")
    value = inp.value
    if t.spec.filter in ("hash", "files.sha256") and not _SHA256_RE.match(value):
        raise TransformPreconditionError(f"{t.id} needs a SHA-256 hash")
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}
    limit = min(t.spec.fanout_threshold, SEARCH_PAGE_SIZE)
    searched = await client.fetch(
        _query(
            t,
            f"search:{value}",
            {
                "op": "search",
                "filters": [[t.spec.filter, value]],
                "size": limit,
                "subject": subject,
            },
        )
    )
    stats = _subject_attrs(searched, subject).get("urlscan_search", {})
    total = stats.get("total") if isinstance(stats.get("total"), int) else None
    if not total:
        expanded, reason = False, "no hits"
    elif total > limit:
        expanded, reason = False, f"fan-out {total} > {limit}: aggregated, not expanded"
    else:
        expanded, reason = True, "within fan-out threshold"
    if not expanded and total:  # keep only the subject entity, not the hit page
        searched = SourceResult(
            entities=[
                e
                for e in searched.entities
                if e.get("type") == subject["type"] and e.get("value") == subject["value"]
            ],
            relationships=[],
            raw_blob_ref=searched.raw_blob_ref,
        )
    _set_pivot_stats(searched, t, subject, total=total, expanded=expanded, reason=reason, credits=0)
    return searched


def _set_pivot_stats(
    result: SourceResult,
    t: CatalogTransform,
    subject: dict[str, Any],
    *,
    total: int | None,
    expanded: bool,
    reason: str,
    credits: int,
) -> None:
    pivot_stats = {
        "transform_id": t.id,
        "total": total,
        "expanded": expanded,
        "reason": reason,
        "credits": credits,
    }
    for entity in result.entities:
        if entity["type"] == subject["type"] and entity["value"] == subject["value"]:
            entity["attributes"]["pivot_stats"] = pivot_stats
            return
    result.entities.append({**subject, "attributes": {"pivot_stats": pivot_stats}})


async def _shodan(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    if t.spec.filter is None:  # free lookup: host by IP, or a params-declared op (Shodan DNS)
        op = t.spec.params.get("op")
        if op in ("dns_resolve", "dns_domain"):
            return await t.client().fetch(_query(t, inp.value, {"op": op, "domain": inp.value}))
        return await t.client().fetch(_query(t, inp.value, {"op": "host", "ip": inp.value}))

    if t.spec.value_from == "attributes.sha1":
        value = str((await t.attributes(inp.entity_id)).get("sha1") or "")
        if not value:
            raise TransformPreconditionError(
                f"{t.id} needs the certificate SHA-1: run crtsh.cert_fingerprint first"
            )
    else:
        value = inp.value
    subject = {"type": inp.entity_type, "value": inp.value}
    base = {"filters": [[t.spec.filter, value]], "subject": subject}
    client = t.client()

    counted = await client.fetch(
        _query(t, f"count:{value}", {"op": "count", **base, "facets": ["org:5", "asn:5"]})
    )
    stats = _subject_attrs(counted, subject).get("shodan_count", {})
    total = stats.get("total") if isinstance(stats.get("total"), int) else None
    limit = min(t.spec.fanout_threshold, SEARCH_PAGE_SIZE)
    known = await t.known_hosts(inp.entity_id) if total else 0
    if not total:
        expanded, reason = False, "no hosts"
    elif total <= known:  # the paid search could only return hosts the case already holds
        expanded, reason = False, f"only the {total} host(s) already in the case: no search"
    elif total > limit:
        expanded, reason = False, f"fan-out {total} > {limit}: aggregated, not expanded"
    else:
        expanded, reason = True, "within fan-out threshold"

    result = counted
    if expanded:
        searched = await client.fetch(_query(t, f"search:{value}", {"op": "search", **base}))
        result = SourceResult(
            entities=_merge_subject(searched.entities, counted.entities, subject),
            relationships=searched.relationships,
            raw_blob_ref=searched.raw_blob_ref,
        )
    pivot_stats = {
        "transform_id": t.id,
        "total": total,
        "expanded": expanded,
        "reason": reason,
        "credits": t.spec.cost.api_credits if expanded else 0,
    }
    for entity in result.entities:
        if entity["type"] == subject["type"] and entity["value"] == subject["value"]:
            entity["attributes"]["pivot_stats"] = pivot_stats
    return result


def _subject_attrs(result: SourceResult, subject: dict[str, Any]) -> dict[str, Any]:
    for entity in result.entities:
        if entity.get("type") == subject["type"] and entity.get("value") == subject["value"]:
            attrs = entity.get("attributes")
            return attrs if isinstance(attrs, dict) else {}
    return {}


def _merge_subject(
    searched: list[dict[str, Any]], counted: list[dict[str, Any]], subject: dict[str, Any]
) -> list[dict[str, Any]]:
    count_attrs = {}
    for entity in counted:
        if entity["type"] == subject["type"] and entity["value"] == subject["value"]:
            count_attrs = entity["attributes"]
    out = [dict(e) for e in searched]
    for entity in out:
        if entity["type"] == subject["type"] and entity["value"] == subject["value"]:
            entity["attributes"] = {**count_attrs, **entity["attributes"]}
            return out
    return [*out, {**subject, "attributes": dict(count_attrs)}]


async def _ipdb(t: CatalogTransform, inp: TransformInput) -> SourceResult:
    """ip-db is a per-IP lookup, not a search: `GET /check/{ip}`. The T2.15 transforms carry no
    `quota_requests` (analyst decision 2026-11-03: the planner may use them, unlike VirusTotal);
    the daily cap is the source's entry in `EngineDeps.daily_quotas`, enforced by
    `transform_step` from `api_calls`."""
    if t.spec.filter is not None:
        raise TransformError(f"{t.id}: ipdb transforms are lookups (no search filter)")
    if inp.entity_type not in ("ipv4", "ipv6"):
        raise TransformError(f"{t.id} takes an ipv4 or ipv6, got {inp.entity_type}")
    client = t.client()
    subject = {"type": inp.entity_type, "value": inp.value}
    result = await client.fetch(_query(t, inp.value, {"op": "check", "ip": inp.value}))
    _set_pivot_stats(result, t, subject, total=None, expanded=True, reason="lookup", credits=0)
    return result


HANDLERS: dict[str, Handler] = {
    "rdap": _rdap,
    "crtsh": _crtsh,
    "ripestat": _ripestat,
    "shodan": _shodan,
    "censys": _censys,
    "urlscan": _urlscan,
    "ipdb": _ipdb,
    "modat": _modat,
    "netlas": _netlas,
    "zoomeye": _zoomeye,
    "dns": _dns,
    "virustotal": _virustotal,
}


def build_transforms(
    catalog_dir: Path,
    sources: Mapping[str, SourceClient],
    lookup: EntityLookup | None = None,
    *,
    allow_active: bool = False,
    hosts: HostCount | None = None,
) -> dict[str, CatalogTransform]:
    specs = load_transform_specs(catalog_dir)
    transforms: dict[str, CatalogTransform] = {}
    for spec in specs.values():
        handler = HANDLERS.get(spec.source)
        if handler is None:
            raise ValueError(f"{spec.id}: no handler for source {spec.source!r}")
        transforms[spec.id] = CatalogTransform(
            spec, handler, sources, lookup, allow_active, hosts=hosts
        )
    return transforms
