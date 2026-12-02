"""Map urlscan.io search results (scan summaries) to typed entities (spec §6.1, §9.1).

Response shape verified against one live call on 2026-11-01
(``GET /api/v1/search/?q=domain:"example.com"&size=3``, fixture
``tests/fixtures/urlscan/search_domain_example_com.json``, verbatim): the envelope is
``{"results": [...], "total", "took", "has_more", "search_date_limit_days"?}`` and each result
carries ``_id`` / ``task.uuid`` (the scan id), ``task`` (url, domain, apexDomain, time, method,
visibility), ``page`` (url, domain, apexDomain, ip, asn, asnname, country, title, server, status,
ptr, mimeType, tlsIssuer, …), ``stats`` (requests, uniqIPs, uniqCountries, dataLength,
encodedDataLength), ``result``, ``screenshot``, ``sort``, ``labels``, ``submitter``, ``canonical``.
``lists`` / ``verdicts`` are empty in search summaries (they live in the full Result document,
which TIA does not fetch — search only).

Everything in a scan record is attacker-controlled (the scanned site chose its title, server
banner, AS name, PTR). Only values that pass a type validator become entity values; free text
(title, server, asnname, tlsIssuer, ptr) goes under ``attributes["untrusted"]``, clipped and
injection-screened. The page's Server header is also a pivot (ADR-0006): when the token screener
accepts it, it becomes an ``http_header`` entity linked to the page IP. Bodies are not kept here:
the raw response is in the blob store.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from tia.gateway.sources.pivot_tokens import header_token
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

UNTRUSTED_MAX_LEN = 256
MAX_URL_LEN = 2048
MAX_RESULTS = 100

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ASN_RE = re.compile(r"^(?:AS)?([0-9]{1,10})$", re.IGNORECASE)

Entity = dict[str, Any]
Relationship = dict[str, Any]


class Graph:
    """Deduplicating entity/relationship accumulator (same shape as the Censys normaliser)."""

    def __init__(self) -> None:
        self.entities: dict[tuple[str, str], Entity] = {}
        self.relationships: dict[tuple[str, str, str], Relationship] = {}

    def entity(
        self, etype: EntityType, value: str, attributes: dict[str, Any] | None = None
    ) -> Entity:
        key = (etype.value, value)
        existing = self.entities.get(key)
        if existing is None:
            existing = {"type": etype.value, "value": value, "attributes": dict(attributes or {})}
            self.entities[key] = existing
        elif attributes:
            for k, v in attributes.items():
                existing["attributes"].setdefault(k, v)
        return existing

    def link(self, rtype: RelationshipType, src: str, dst: str, attributes: dict[str, Any]) -> None:
        key = (rtype.value, src, dst)
        if key not in self.relationships:
            self.relationships[key] = {
                "type": rtype.value,
                "src": src,
                "dst": dst,
                "attributes": {"via": "urlscan", **attributes},
            }

    def result(self) -> tuple[list[Entity], list[Relationship]]:
        return list(self.entities.values()), list(self.relationships.values())


def _obj(container: dict[str, Any], key: str) -> dict[str, Any]:
    value = container.get(key)
    return value if isinstance(value, dict) else {}


def _list(container: dict[str, Any], key: str) -> list[Any]:
    value = container.get(key)
    return value if isinstance(value, list) else []


def _clip(value: Any) -> str:
    return "" if value is None else str(value)[:UNTRUSTED_MAX_LEN]


def untrusted(fields: dict[str, Any]) -> dict[str, Any]:
    clipped = {k: _clip(v) for k, v in fields.items() if v not in (None, "", [])}
    out: dict[str, Any] = {}
    if clipped:
        out["untrusted"] = clipped
        flagged = sorted(k for k, v in clipped.items() if is_injection_suspect(v) or is_suspect(v))
        if flagged:
            out["injection_flags"] = flagged
    return out


def canonical_ip(value: Any) -> tuple[EntityType, str]:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("not an IP address") from exc
    etype = EntityType.IPV4 if ip.version == 4 else EntityType.IPV6
    return etype, ip.compressed


def canonical_url(value: Any) -> str | None:
    """http(s) URL with a domain or IP host, normalised; None when invalid or hostile."""
    text = str(value or "").strip()
    if not text or len(text) > MAX_URL_LEN:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname
    try:
        host_norm = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host_norm = validate_domain(host)
        except FactValidationError:
            return None
    netloc = host_norm if ":" not in host_norm else f"[{host_norm}]"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    normalised = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    if len(normalised) > MAX_URL_LEN or re.search(r'["\\\x00-\x1f\x7f]', normalised):
        return None
    return normalised


def _asn(value: Any) -> str | None:
    match = _ASN_RE.match(str(value or "").strip())
    if not match or not 0 < int(match.group(1)) < 2**32:
        return None
    return f"AS{int(match.group(1))}"


def _uuid(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    return text if _UUID_RE.match(text) else None


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).isoformat()
    except ValueError:
        return None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _short_text(value: Any) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 64 else None


def add_scan(graph: Graph, result: dict[str, Any]) -> str | None:
    """One scan summary -> urlscan_scan entity plus the page/task/domain/IP/ASN it revealed."""
    task = _obj(result, "task")
    page = _obj(result, "page")
    stats = _obj(result, "stats")
    scan_id = _uuid(task.get("uuid")) or _uuid(result.get("_id"))
    if scan_id is None:
        return None
    scanned_at = _timestamp(task.get("time"))
    attrs: dict[str, Any] = {
        "urlscan": {
            "task_url": canonical_url(task.get("url")),
            "page_url": canonical_url(page.get("url")),
            "scanned_at": scanned_at,
            "visibility": _short_text(task.get("visibility")),
            "method": _short_text(task.get("method")),
            "status": str(page.get("status")) if page.get("status") is not None else None,
            "requests": _int(stats.get("requests")),
            "uniq_ips": _int(stats.get("uniqIPs")),
            "uniq_countries": _int(stats.get("uniqCountries")),
        }
    }
    attrs |= untrusted(
        {
            "title": page.get("title"),
            "server": page.get("server"),
            "asn_name": page.get("asnname"),
            "tls_issuer": page.get("tlsIssuer"),
            "ptr": page.get("ptr"),
        }
    )
    graph.entity(EntityType.URLSCAN_SCAN, scan_id, attrs)
    edge = {"last_seen": scanned_at}

    for raw_url in (task.get("url"), page.get("url")):
        url = canonical_url(raw_url)
        if url:
            graph.entity(EntityType.URL, url)
            graph.link(RelationshipType.OBSERVED_IN_SCAN, url, scan_id, edge)

    page_domain = None
    for raw_domain in (task.get("domain"), page.get("domain"), page.get("apexDomain")):
        if not isinstance(raw_domain, str):
            continue
        try:
            domain = validate_domain(raw_domain.strip().lower())
        except FactValidationError:
            continue
        graph.entity(EntityType.DOMAIN, domain)
        graph.link(RelationshipType.OBSERVED_IN_SCAN, domain, scan_id, edge)
        if page_domain is None and raw_domain is page.get("domain"):
            page_domain = domain

    etype: EntityType | None = None
    ip_value: str | None = None
    with contextlib.suppress(ValueError):
        etype, ip_value = canonical_ip(page.get("ip"))
    if ip_value is not None and etype is not None:
        graph.entity(etype, ip_value)
        graph.link(RelationshipType.OBSERVED_IN_SCAN, ip_value, scan_id, edge)
        asn = _asn(page.get("asn"))
        if asn:
            graph.entity(EntityType.ASN, asn)
            graph.link(RelationshipType.HOSTED_IN_ASN, ip_value, asn, edge)
        server = header_token("Server", page.get("server"))
        if server:  # ADR-0006: the page's Server header as a pivot token
            graph.entity(EntityType.HTTP_HEADER, server[0], server[1])
            graph.link(RelationshipType.SHARES_HTTP_HEADER, ip_value, server[0], edge)
        if page_domain is not None:
            # The scan observed this domain answering from this IP (passive, third-party).
            graph.link(
                RelationshipType.RESOLVES_TO,
                page_domain,
                ip_value,
                {**edge, "source_field": "page"},
            )
    return scan_id


def normalise_search(
    data: dict[str, Any], subject: dict[str, Any], *, max_results: int = MAX_RESULTS
) -> tuple[list[Entity], list[Relationship]]:
    """Search envelope -> scan entities; the total/paging stats ride on the subject entity."""
    graph, stats = _search_graph(data, max_results)
    graph.entity(EntityType(subject["type"]), subject["value"], {"urlscan_search": stats})
    return graph.result()


def normalise_search_page(
    data: dict[str, Any], *, max_results: int = MAX_RESULTS
) -> tuple[list[Entity], list[Relationship], dict[str, Any]]:
    """Search envelope without a subject entity (composite-query runs, T2.07.b): the stats are
    returned beside the graph instead of riding on an entity."""
    graph, stats = _search_graph(data, max_results)
    entities, relationships = graph.result()
    return entities, relationships, stats


def _search_graph(data: dict[str, Any], max_results: int) -> tuple[Graph, dict[str, Any]]:
    graph = Graph()
    results = data.get("results")
    results = results if isinstance(results, list) else []
    skipped = 0
    kept = 0
    for result in results[:max_results]:
        if isinstance(result, dict) and add_scan(graph, result) is not None:
            kept += 1
        else:
            skipped += 1
    total = data.get("total")
    stats = {
        "total": total if isinstance(total, int) and not isinstance(total, bool) else None,
        "has_more": bool(data.get("has_more")),  # total is exact only up to 10,000
        "returned": kept,
        "skipped_results": skipped,
        "truncated": len(results) > max_results,
        "search_date_limit_days": data.get("search_date_limit_days")
        if isinstance(data.get("search_date_limit_days"), int)
        else None,
    }
    return graph, stats
