"""Passive metadata about the IPs a trend snapshot saw (T1.38, ADR-0013 decision 4).

RIPEstat (free) gives the origin ASN and the routed prefix (`network-info`) and the ASN holder
(`as-overview`, cached per ASN). ip-db.com `/check` gives the network type, country, ASN name and
reputation label: 1,000 requests a day on a free key, so a snapshot spends at most
`ipdb_per_snapshot` and leaves the rest `pending`. Both go through their source clients, which
validate the IP before any request and cap the response; nothing reaches the hosts.

Rows are cached in `ip_metadata` for `metadata_cache_days`. Only typed values are kept as
fields; third-party text (holder, ASN name, ASN org) stays under `untrusted`, already clipped by
the normalisers, and is screened again here (`injection_flags`).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select

from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.models import IpMetadata
from tia.engine.runs import SessionFactory
from tia.gateway.sources.base import SourceQuotaError, trace_fetches
from tia.gateway.sources.quota import release_requests, requests_today, reserve_requests
from tia.graph.vocabulary import EntityType
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

log = structlog.get_logger(__name__)

RIPESTAT = "ripestat"
RIPESTAT_AS = "ripestat_as"  # cached per ASN: `ip` holds the ASN (e.g. "AS13335")
IPDB = "ipdb"
TRANSFORM_ID = "trends.ip_metadata"
UNTRUSTED_MAX = 200

_NETWORK_TYPES = frozenset({"residential", "datacenter", "vpn", "tor", "unknown"})
_SCORE_LABELS = frozenset({"clean", "low", "suspicious", "critical"})


def canonical_ip(value: str) -> str:
    return ipaddress.ip_address(value.strip()).compressed


def _asn(value: Any) -> str | None:
    text = str(value or "").strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    if not text.isdigit() or not 0 < int(text) < 2**32:
        return None
    return f"AS{int(text)}"


def screened(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Third-party text -> {"untrusted": {...}, "injection_flags": [...]}, clipped again."""
    clipped = {
        k: str(v)[:UNTRUSTED_MAX] for k, v in fields.items() if isinstance(v, str) and v.strip()
    }
    out: dict[str, Any] = {}
    if clipped:
        out["untrusted"] = clipped
        flagged = sorted(k for k, v in clipped.items() if is_injection_suspect(v) or is_suspect(v))
        if flagged:
            out["injection_flags"] = flagged
    return out


# --- what each source answer becomes (pure) ---------------------------------------------------


def ripestat_fields(result: SourceResult) -> dict[str, Any]:
    prefix = next(
        (e["value"] for e in result.entities if e.get("type") == EntityType.NETBLOCK.value), None
    )
    asns = sorted(
        {
            asn
            for e in result.entities
            if e.get("type") == EntityType.ASN.value and (asn := _asn(e.get("value")))
        }
    )
    return {"prefix": prefix, "asns": asns}


def ripestat_as_fields(result: SourceResult) -> dict[str, Any]:
    entity = next((e for e in result.entities if e.get("type") == EntityType.ASN.value), None)
    holder = ((entity or {}).get("attributes") or {}).get("untrusted", {}).get("holder")
    return screened({"holder": holder})


def ipdb_fields(result: SourceResult) -> dict[str, Any]:
    ip_entity = next(
        (
            e
            for e in result.entities
            if e.get("type") in (EntityType.IPV4.value, EntityType.IPV6.value)
        ),
        None,
    )
    attrs = (ip_entity or {}).get("attributes") or {}
    typed = attrs.get("ipdb") or {}
    out: dict[str, Any] = {}
    if typed.get("network_type") in _NETWORK_TYPES:
        out["network_type"] = typed["network_type"]
    if typed.get("score_label") in _SCORE_LABELS:
        out["score_label"] = typed["score_label"]
    country = typed.get("country_code")
    if isinstance(country, str) and len(country) == 2 and country.isalpha():
        out["country"] = country.upper()
    score = typed.get("abuse_confidence_score")
    if isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100:
        out["abuse_confidence_score"] = score
    asn = next(
        (_asn(e.get("value")) for e in result.entities if e.get("type") == EntityType.ASN.value),
        None,
    )
    if asn:
        out["asn"] = asn
    untrusted = attrs.get("untrusted") or {}
    out |= screened({"asn_name": untrusted.get("asn_name"), "asn_org": untrusted.get("asn_org")})
    return out


def merged(
    ip: str, rows: Mapping[str, IpMetadata], holders: Mapping[str, IpMetadata]
) -> dict[str, Any]:
    """One IP's view for the dashboard: each field with the source that gave it."""
    ripe = rows.get(RIPESTAT)
    ipdb = rows.get(IPDB)
    view: dict[str, Any] = {"ip": ip, "sources": {}}

    def put(name: str, value: Any, row: IpMetadata) -> None:
        if value in (None, "", []):
            return
        view[name] = value
        view["sources"][name] = {"source": row.source, "fetched_at": row.fetched_at.isoformat()}

    if ripe is not None:
        asns = ripe.fields.get("asns") or []
        put("asn", asns[0] if asns else None, ripe)
        put("prefix", ripe.fields.get("prefix"), ripe)
    if ipdb is not None:
        if "asn" not in view:
            put("asn", ipdb.fields.get("asn"), ipdb)
        for name in ("network_type", "country", "score_label", "abuse_confidence_score"):
            put(name, ipdb.fields.get(name), ipdb)
        untrusted = ipdb.fields.get("untrusted") or {}
        put("asn_name", untrusted.get("asn_name"), ipdb)
        if "asn_name" in (ipdb.fields.get("injection_flags") or []):
            view["asn_name_flagged"] = True
    holder_row = holders.get(str(view.get("asn") or ""))
    if holder_row is not None:
        put("holder", (holder_row.fields.get("untrusted") or {}).get("holder"), holder_row)
        if "holder" in (holder_row.fields.get("injection_flags") or []):
            view["holder_flagged"] = True
    view["pending"] = ipdb is None
    return view


# --- fetching -----------------------------------------------------------------------------


@dataclass
class EnrichStats:
    ripestat_requests: int = 0
    ipdb_requests: int = 0
    failures: int = 0
    pending: list[str] = field(default_factory=list)
    ipdb_stopped: str | None = None


async def load_rows(
    factory: SessionFactory, keys: Iterable[str], sources: Iterable[str]
) -> dict[tuple[str, str], IpMetadata]:
    keys, sources = list(keys), list(sources)
    if not keys:
        return {}
    out: dict[tuple[str, str], IpMetadata] = {}
    async with factory() as session:
        for start in range(0, len(keys), 500):
            chunk = keys[start : start + 500]
            rows = await session.scalars(
                select(IpMetadata).where(IpMetadata.ip.in_(chunk), IpMetadata.source.in_(sources))
            )
            for row in rows:
                session.expunge(row)
                out[(row.ip, row.source)] = row
    return out


async def _store(factory: SessionFactory, key: str, source: str, fields: dict[str, Any]) -> None:
    now = datetime.now(UTC)
    async with factory() as session:
        row = await session.scalar(
            select(IpMetadata).where(IpMetadata.ip == key, IpMetadata.source == source)
        )
        if row is None:
            session.add(IpMetadata(ip=key, source=source, fields=fields, fetched_at=now))
        else:
            row.fields = fields
            row.fetched_at = now
        await session.commit()


def _fresh(row: IpMetadata | None, cutoff: datetime) -> bool:
    if row is None:
        return False
    fetched = row.fetched_at if row.fetched_at.tzinfo else row.fetched_at.replace(tzinfo=UTC)
    return fetched >= cutoff


async def enrich(
    ips: list[str],
    *,
    factory: SessionFactory,
    sources: Mapping[str, Any],
    daily_quotas: Mapping[str, int],
    cache_days: int,
    ipdb_cap: int,
) -> EnrichStats:
    """Fill `ip_metadata` for these IPs where it is missing or stale. Never raises for one IP."""
    stats = EnrichStats()
    cutoff = datetime.now(UTC) - timedelta(days=cache_days)
    cached = await load_rows(factory, ips, (RIPESTAT, IPDB))

    ripestat = sources.get(RIPESTAT)
    asns: set[str] = set()
    for ip in ips:
        row = cached.get((ip, RIPESTAT))
        if _fresh(row, cutoff):
            assert row is not None
            asns.update(row.fields.get("asns") or [])
            continue
        if ripestat is None or not getattr(ripestat, "enabled", True):
            continue
        try:
            result = await ripestat.fetch(
                SourceQuery(
                    source=RIPESTAT,
                    normalised_key=f"{TRANSFORM_ID}:network_info:{ip}",
                    params={"call": "network_info", "resource": ip},
                )
            )
        except Exception as exc:  # noqa: BLE001 - one IP never stops the snapshot
            stats.failures += 1
            log.info("trends.ripestat_failed", error=type(exc).__name__)
            continue
        stats.ripestat_requests += 1
        fields = ripestat_fields(result)
        asns.update(fields["asns"])
        await _store(factory, ip, RIPESTAT, fields)

    holders = await load_rows(factory, sorted(asns), (RIPESTAT_AS,))
    for asn in sorted(asns):
        if _fresh(holders.get((asn, RIPESTAT_AS)), cutoff) or ripestat is None:
            continue
        try:
            result = await ripestat.fetch(
                SourceQuery(
                    source=RIPESTAT,
                    normalised_key=f"{TRANSFORM_ID}:as_overview:{asn}",
                    params={"call": "as_overview", "resource": asn},
                )
            )
        except Exception as exc:  # noqa: BLE001
            stats.failures += 1
            log.info("trends.ripestat_as_failed", error=type(exc).__name__)
            continue
        stats.ripestat_requests += 1
        await _store(factory, asn, RIPESTAT_AS, ripestat_as_fields(result))

    ipdb = sources.get(IPDB)
    need = [ip for ip in ips if not _fresh(cached.get((ip, IPDB)), cutoff)]
    if ipdb is None or not getattr(ipdb, "enabled", False):
        stats.pending = need
        stats.ipdb_stopped = "ip-db.com is not configured (no key)" if need else None
        return stats
    limit = daily_quotas.get(IPDB)
    for index, ip in enumerate(need):
        if stats.ipdb_requests >= ipdb_cap:
            stats.pending = need[index:]
            stats.ipdb_stopped = "ip-db.com cap reached for this snapshot or today"
            break
        # Checked and written in one locked transaction, shared with the transforms (F-009).
        held = await reserve_requests(
            factory,
            source=IPDB,
            n=1,
            limit=limit,
            case_id=None,
            transform_id=TRANSFORM_ID,
            query=None,
        )
        if held is None:
            stats.pending = need[index:]
            stats.ipdb_stopped = "ip-db.com cap reached for this snapshot or today"
            break
        try:
            with trace_fetches() as fetched:
                result = await ipdb.fetch(
                    SourceQuery(
                        source=IPDB,
                        normalised_key=f"{TRANSFORM_ID}:check:{ip}",
                        params={"op": "check", "ip": ip},
                    )
                )
        except SourceQuotaError:
            stats.ipdb_requests += 1
            stats.pending = need[index:]
            stats.ipdb_stopped = "ip-db.com daily quota reached"
            break
        except Exception as exc:  # noqa: BLE001
            stats.ipdb_requests += 1
            stats.failures += 1
            log.info("trends.ipdb_failed", error=type(exc).__name__)
            continue
        if fetched and not any(fetched):  # served from the cache: nothing was sent
            await release_requests(factory, held)
        else:
            stats.ipdb_requests += 1
        await _store(factory, ip, IPDB, ipdb_fields(result))
    return stats


async def quota_used_today_of(factory: SessionFactory) -> int:
    """ip-db.com requests since 00:00 UTC, shared with the transforms (`api_calls`)."""
    async with factory() as session:
        return await requests_today(session, IPDB)


async def views(session: Any, ips: Iterable[str]) -> dict[str, dict[str, Any]]:
    """The dashboard view of each IP (`merged`) from the cached rows. Reads only."""
    ips = list(ips)
    rows: dict[str, dict[str, IpMetadata]] = {}
    for start in range(0, len(ips), 500):
        chunk = ips[start : start + 500]
        for row in await session.scalars(
            select(IpMetadata).where(
                IpMetadata.ip.in_(chunk), IpMetadata.source.in_((RIPESTAT, IPDB))
            )
        ):
            rows.setdefault(row.ip, {})[row.source] = row
    wanted: set[str] = set()
    for by_source in rows.values():
        ripe, ipdb = by_source.get(RIPESTAT), by_source.get(IPDB)
        first = (ripe.fields.get("asns") or [None])[0] if ripe is not None else None
        asn = first or (ipdb.fields.get("asn") if ipdb is not None else None)
        if asn:
            wanted.add(str(asn))
    asns = sorted(wanted)
    holders: dict[str, IpMetadata] = {}
    for start in range(0, len(asns), 500):
        for row in await session.scalars(
            select(IpMetadata).where(
                IpMetadata.ip.in_(asns[start : start + 500]), IpMetadata.source == RIPESTAT_AS
            )
        ):
            holders[row.ip] = row
    return {ip: merged(ip, rows.get(ip, {}), holders) for ip in ips}
