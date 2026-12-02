"""Composite queries (T1.17, spec §6.4 rule 5): typed clauses, never raw query strings.

A clause names a field from a source's allowlist, an operator, and either a literal value, a
list (only where the source supports OR lists), or a reference to an entity of the case. Entity
references are resolved here, server side, to the value the source expects (a certificate gives
its SHA-1 for Shodan). Rendering then goes through the source's own per-field validators, so a
value can never change the structure of the query, whoever wrote it: analyst or planner.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Entity
from tia.gateway.sources.censys.client import FIELDS as CENSYS_FIELDS_ALLOWLIST
from tia.gateway.sources.censys.client import LIST_FIELDS as CENSYS_LIST_FIELDS
from tia.gateway.sources.censys.client import render_query as render_censys_query
from tia.gateway.sources.modat.client import FIELDS as MODAT_FIELDS_ALLOWLIST
from tia.gateway.sources.modat.client import LIST_FIELDS as MODAT_LIST_FIELDS
from tia.gateway.sources.modat.client import render_query as render_modat_query
from tia.gateway.sources.netlas.client import FIELDS as NETLAS_FIELDS_ALLOWLIST
from tia.gateway.sources.netlas.client import LIST_FIELDS as NETLAS_LIST_FIELDS
from tia.gateway.sources.netlas.client import render_query as render_netlas_query
from tia.gateway.sources.shodan.client import FACETS, FILTERS, LIST_FILTERS, render_query
from tia.gateway.sources.urlscan.client import FIELDS as URLSCAN_FIELDS_ALLOWLIST
from tia.gateway.sources.urlscan.client import LIST_FIELDS as URLSCAN_LIST_FIELDS
from tia.gateway.sources.urlscan.client import render_query as render_urlscan_query
from tia.gateway.sources.zoomeye.client import FIELDS as ZOOMEYE_FIELDS_ALLOWLIST
from tia.gateway.sources.zoomeye.client import LIST_FIELDS as ZOOMEYE_LIST_FIELDS
from tia.gateway.sources.zoomeye.client import render_query as render_zoomeye_query

MAX_CLAUSES = 8
SAME_SERVICE_SOURCES = frozenset({"censys", "modat"})


class QueryError(ValueError):
    """The composite query cannot be resolved or rendered (message is safe to show)."""


class Clause(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # T2.25.c: 63, for the Censys paths of ADR-0016 §2 (`…http.favicons.hash_sha256` is 49).
    field: str = Field(pattern=r"^[a-z][a-z0-9_.]{1,63}$")
    # T2.18.f: `exact` is CenQL's `field = "value"` (exact match) vs eq's `field: value`
    # (contains); Shodan and urlscan renderers refuse it. Authorized by ADR-0006 decision 2,
    # whose Censys grammar lists `field="value"`.
    # T2.25.c2 (ADR-0016 §1, HR-44 1b): `regex` (RE2 text, Censys `=~`, Modat `=~`/`==~`),
    # comparisons on numeric fields, `exists` (`true`/`false`, Censys `:*`). Each source
    # renders only the ops it documents and refuses the others.
    op: Literal["eq", "neq", "in", "exact", "regex", "gt", "gte", "lt", "lte", "exists"] = "eq"
    value: str | int | None = None
    values: list[str | int] | None = Field(default=None, max_length=10)
    entity_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _one_source_of_value(self) -> Clause:
        given = [x is not None for x in (self.value, self.values, self.entity_id)]
        if sum(given) != 1:
            raise ValueError("give exactly one of value, values or entity_id")
        if (self.op == "in") != (self.values is not None):
            raise ValueError("`values` goes with op `in`, and only with it")
        return self


class CompositeQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # T2.07: the composite query covers the search sources (Modat by T2.21, Netlas by T2.22 and
    # ZoomEye by T2.23.b, additively). `facets` is Shodan-only.
    source: Literal["shodan", "censys", "urlscan", "modat", "netlas", "zoomeye"] = "shodan"
    clauses: list[Clause] = Field(min_length=1, max_length=MAX_CLAUSES)
    facets: list[str] = Field(default_factory=lambda: ["org:5", "asn:5", "country:5"], max_length=5)
    # T2.25.c2: every clause on one service of a host (Censys `host.services: ( … )`, Modat
    # `same_service( … )`). Query runs refuse it until T2.25.e passes it to the source.
    same_service: bool = False

    @model_validator(mode="after")
    def _same_service_sources(self) -> CompositeQuery:
        if self.same_service and self.source not in SAME_SERVICE_SOURCES:
            raise ValueError("same_service is only for censys and modat")
        return self


@dataclass(frozen=True)
class FieldInfo:
    name: str
    hint: str
    entity_types: tuple[str, ...]
    accepts_list: bool


def _value(entity: Entity) -> str:
    return entity.value


def _sha1(entity: Entity) -> str:
    sha1 = (entity.attributes or {}).get("sha1")
    if not isinstance(sha1, str) or not sha1:
        raise QueryError("this certificate has no SHA-1 yet: run crtsh.cert_fingerprint first")
    return sha1


def _as_net(entity: Entity) -> str:
    return ipaddress.ip_network(entity.value, strict=False).compressed


# field -> (hint, {entity type: how to get the value Shodan expects})
SHODAN_FIELDS: dict[str, tuple[str, dict[str, Callable[[Entity], str]]]] = {
    "ssl.cert.fingerprint": ("certificate SHA-1 (40 hex)", {"x509_certificate": _sha1}),
    "ssl.cert.serial": ("certificate serial, decimal", {}),
    "ssl.jarm": ("JARM (62 hex)", {"jarm": _value}),
    "ssl.ja3s": ("JA3S (32 hex)", {}),
    "ssl.cert.subject.cn": ("certificate subject CN (text)", {"domain": _value, "cert_cn": _value}),
    "ssl.cert.issuer.cn": ("certificate issuer CN (text)", {"cert_cn": _value}),
    "ssl": (
        "any certificate text, e.g. its O or OU (text)",
        {"cert_org": _value, "cert_cn": _value, "cert_ou": _value},
    ),
    "ssl.version": (
        "TLS version: sslv2, sslv3, tlsv1, tlsv1.1, tlsv1.2, tlsv1.3 (list allowed)",
        {},
    ),
    "ssl.alpn": ("ALPN protocol, e.g. h2 (text)", {}),
    "ssl.cert.pubkey.bits": (
        "public-key size in bits, e.g. 2048 (comparisons and list allowed)",
        {},
    ),
    "ssl.cert.pubkey.type": ("public-key type, e.g. RSA (text)", {}),
    "ssl.cert.alg": ("signature algorithm, e.g. sha256WithRSAEncryption (text)", {}),
    "ssl.cert.expired": ("true / false", {}),
    "ssl.cert.extension": ("certificate extension name (text)", {}),
    "ssl.chain_count": ("certificate chain length (comparisons and list allowed)", {}),
    "ssl.cipher.name": ("cipher suite name (text)", {}),
    "ssl.cipher.bits": ("cipher size in bits (comparisons and list allowed)", {}),
    "ssl.cipher.version": ("cipher protocol version, e.g. TLSv1.3 (text)", {}),
    "http.favicon.hash": ("favicon mmh3 (signed int)", {"favicon_mmh3": _value}),
    "http.html_hash": ("HTML body hash (signed int)", {"http_body_hash": _value}),
    "http.headers_hash": ("HTTP headers hash (signed int)", {"http_headers_fp": _value}),
    "http.server_hash": ("Server header hash (signed int)", {}),
    "http.title_hash": ("page title hash (signed int)", {}),
    "http.dom_hash": ("DOM hash (signed int)", {}),
    "http.robots_hash": ("robots.txt hash (signed int)", {}),
    "http.title": ("page title (text)", {}),
    "http.html": ("page body text (text)", {}),
    "http.status": ("HTTP status code, e.g. 404 (comparisons and list allowed)", {}),
    "http.component": ("detected component, e.g. nginx (text)", {}),
    "http.component_category": ("component category, e.g. CMS (text)", {}),
    "http.waf": ("WAF name, e.g. Cloudflare (text)", {}),
    "http.securitytxt": ("security.txt content (text)", {}),
    "ssh.hassh": ("HASSH (32 hex)", {}),
    "hash": ("banner hash of a non-HTTP service (signed int)", {"banner_hash": _value}),
    "product": ("product name (text)", {}),
    "org": ("organisation (text)", {}),
    "asn": ("AS number, e.g. AS13335", {"asn": _value}),
    "net": ("CIDR, e.g. 203.0.113.0/24", {"netblock": _value, "ipv4": _as_net, "ipv6": _as_net}),
    "port": ("port number (comparisons and list allowed)", {}),
    "country": ("ISO country code, e.g. FR", {}),
    "hostname": ("hostname or domain (list allowed)", {"domain": _value}),
    "cloud.provider": ("cloud provider, e.g. Amazon (text)", {}),
    "cloud.region": ("cloud region, e.g. us-east-1 (text)", {}),
    "cloud.service": ("cloud service, e.g. ec2 (text)", {}),
    "has_ssl": ("true / false", {}),
    "has_ipv6": ("true / false", {}),
    "has_screenshot": ("true / false", {}),
    "has_vuln": ("true / false", {}),
    # T2.18.d (ADR-0006): full-text pseudo-field, rendered as a bare quoted phrase. A cleared
    # `http_header` token (`Server: X`) fills it, so header values become searchable
    # (live probe 2026-11-05: "Server: NetDNA-cache/2.2" -> 241 hosts).
    "text": (
        "full-text search of the banner, e.g. a Server header line (quoted phrase)",
        {"http_header": _value},
    ),
}
if not set(SHODAN_FIELDS) <= set(FILTERS):  # fail at import, never silently at query time
    raise RuntimeError("every composite-query field needs a Shodan validator")


def _sha256_attr(entity: Entity) -> str:
    sha = (entity.attributes or {}).get("sha256")
    if not isinstance(sha, str) or not sha:
        raise QueryError("this certificate has no SHA-256 yet: run crtsh.cert_fingerprint first")
    return sha


# Censys/urlscan field maps are derived from each client's own allowlist (the single source of
# truth for valid fields); entity extraction defaults to the entity value, with the certificate
# SHA-256 as the exception (it lives in attributes, see crtsh.cert_fingerprint).
_QUERY_ENTITY_TYPES = (
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "asn",
    "netblock",
    "x509_certificate",
    "file_hash",
    "jarm",
    "favicon_mmh3",
    "http_body_hash",
    "html_title",
    "http_headers_fp",
    "ssh_host_key_fp",
)
_CENSYS_CERT_SHA256_FIELDS = frozenset(
    {"cert.fingerprint_sha256", "host.services.cert.fingerprint_sha256"}
)


def _fields_from_allowlist(
    allowlist: dict[str, Any], cert_sha256_fields: frozenset[str] = frozenset()
) -> dict[str, tuple[str, dict[str, Callable[[Entity], str]]]]:
    out: dict[str, tuple[str, dict[str, Callable[[Entity], str]]]] = {}
    for field in allowlist:
        extractors: dict[str, Callable[[Entity], str]] = dict.fromkeys(_QUERY_ENTITY_TYPES, _value)
        if field in cert_sha256_fields:
            extractors["x509_certificate"] = _sha256_attr
        hint = (
            "full-text search of every field (quoted term)"
            if field == "text"
            else (f"{field} (see the {field.split('.')[0]} source pack)")
        )
        out[field] = (hint, extractors)
    return out


def _sha256_body(entity: Entity) -> str:
    """A Censys/Modat body hash `sha256:<hex>` -> the bare hex Modat expects. Shodan's mmh3
    body hashes are another scheme and cannot fill this field."""
    if not entity.value.startswith("sha256:"):
        raise QueryError("this body hash is Shodan's mmh3; Modat searches SHA-256 body hashes")
    return entity.value.removeprefix("sha256:")


def _modat_fields() -> dict[str, tuple[str, dict[str, Callable[[Entity], str]]]]:
    """Modat's map: the generic extractors, plus the certificate SHA-256, the `sha256:` body
    hash prefix and the certificate name tokens (`cert_cn`, `cert_org`)."""
    out = _fields_from_allowlist(MODAT_FIELDS_ALLOWLIST, frozenset({"tls.fingerprint_sha256"}))
    out["http.body_sha256"][1]["http_body_hash"] = _sha256_body
    for name in ("tls.subject.common_name", "tls.issuer.common_name"):
        out[name][1]["cert_cn"] = _value
    for name in ("tls.subject.organization", "tls.issuer.organization"):
        out[name][1]["cert_org"] = _value
    out["tls.fingerprint_sha1"][1]["x509_certificate"] = _sha1  # T2.25: entity value is SHA-256
    return out


def _censys_fields() -> dict[str, tuple[str, dict[str, Callable[[Entity], str]]]]:
    """Censys's map: the generic extractors, the certificate SHA-256 and (T2.25) its SHA-1."""
    out = _fields_from_allowlist(CENSYS_FIELDS_ALLOWLIST, _CENSYS_CERT_SHA256_FIELDS)
    out["host.services.cert.fingerprint_sha1"][1]["x509_certificate"] = _sha1
    return out


def _server_value(entity: Entity) -> str:
    """An `http_header` token `Server: X` -> `X` (Netlas indexes header values by name)."""
    name, sep, value = entity.value.partition(":")
    if not sep or name.strip().lower() != "server" or not value.strip():
        raise QueryError("only a `Server: …` header token fills http.headers.server")
    return value.strip()


def _netlas_fields() -> dict[str, tuple[str, dict[str, Callable[[Entity], str]]]]:
    """Netlas's map: the generic extractors, plus the `sha256:` body prefix and the Server
    header token."""
    out = _fields_from_allowlist(NETLAS_FIELDS_ALLOWLIST)
    out["http.body_sha256"][1]["http_body_hash"] = _sha256_body
    out["http.headers.server"][1]["http_header"] = _server_value
    return out


# T2.23.b: ZoomEye's map is written out (hint and entity types per field), like Shodan's: a
# field takes only the entities whose value it can hold. The certificate is searched by its SHA-1
# (live 2026-11-28: the SHA-256 counted 0); the favicon is Shodan's mmh3 (same algorithm).
ZOOMEYE_FIELDS: dict[str, tuple[str, dict[str, Callable[[Entity], str]]]] = {
    "ip": ("IP address (list allowed)", {"ipv4": _value, "ipv6": _value}),
    "cidr": ("CIDR block, /16 or narrower for IPv4", {"netblock": _value}),
    "domain": ("domain and its subdomains (list allowed)", {"domain": _value}),
    "hostname": ("hostname (list allowed)", {"domain": _value}),
    "port": ("port number (list allowed)", {}),
    "asn": ("AS number, e.g. 13335 (list allowed)", {"asn": _value}),
    "country": ("ISO country code, e.g. FR (list allowed)", {}),
    "ssl.jarm": ("JARM (62 hex)", {"jarm": _value}),
    "ssl.cert.fingerprint": ("certificate SHA-1 (40 hex)", {"x509_certificate": _sha1}),
    "ssl.cert.subject.cn": ("certificate subject CN (text; `==` exact)", {"cert_cn": _value}),
    "ssl.cert.issuer.cn": ("certificate issuer CN (text; `==` exact)", {"cert_cn": _value}),
    "iconhash": ("favicon mmh3 (signed int) or MD5", {"favicon_mmh3": _value}),
    "http.header.server": (
        "Server header value (text; `==` exact)",
        {"http_header": _server_value},
    ),
    "title": ("page title (text)", {"html_title": _value}),
    # T2.25 (live counts 2026-11-29, module docstring of the client): for the Athar converter.
    # No entity fills them, so the hunt brief and the planner see the same filters as before
    # (hunt_agent@v3, T2.25.f, decides whether to offer them).
    "http.body": ("text in the HTTP body (contains)", {}),
    "http.header": ("text in the whole HTTP header block (contains)", {}),
    "ssl": ("text anywhere in the certificate (contains): its O, OU or DN", {}),
}
# T2.25: fields allowlisted for the Athar converter and the analyst's own queries, kept from
# the agents (hunt_agent@v2's prompt lists `ZOOMEYE_AGENT_FIELDS`, and its validator refuses the
# others) so agent behaviour does not change before hunt_agent@v3 (T2.25.f).
ZOOMEYE_ATHAR_ONLY: frozenset[str] = frozenset({"http.body", "http.header", "ssl"})
ZOOMEYE_AGENT_FIELDS: tuple[str, ...] = tuple(sorted(set(ZOOMEYE_FIELDS) - ZOOMEYE_ATHAR_ONLY))
if set(ZOOMEYE_FIELDS) != set(ZOOMEYE_FIELDS_ALLOWLIST):  # fail at import, never at query time
    raise RuntimeError("the ZoomEye composite-query map must match the client's allowlist")


FIELD_MAPS: dict[str, dict[str, tuple[str, dict[str, Callable[[Entity], str]]]]] = {
    "shodan": SHODAN_FIELDS,
    "censys": _censys_fields(),
    "urlscan": _fields_from_allowlist(URLSCAN_FIELDS_ALLOWLIST),
    "modat": _modat_fields(),
    "netlas": _netlas_fields(),
    "zoomeye": ZOOMEYE_FIELDS,
}

LIST_FILTERS_BY_SOURCE = {
    "shodan": set(LIST_FILTERS),
    "censys": set(CENSYS_LIST_FIELDS),
    "urlscan": set(URLSCAN_LIST_FIELDS),
    "modat": set(MODAT_LIST_FIELDS),
    "netlas": set(NETLAS_LIST_FIELDS),
    "zoomeye": set(ZOOMEYE_LIST_FIELDS),
}


def field_catalog(source: str = "shodan") -> list[FieldInfo]:
    fields = FIELD_MAPS.get(source)
    if fields is None:
        raise QueryError(f"unknown query source {source!r}")
    list_fields = LIST_FILTERS_BY_SOURCE[source]
    return [
        FieldInfo(name, hint, tuple(sorted(by_type)), name in list_fields)
        for name, (hint, by_type) in fields.items()
    ]


def facet_names() -> list[str]:
    return sorted(FACETS)


async def resolve(
    query: CompositeQuery, session: AsyncSession, case_id: uuid.UUID
) -> list[tuple[str, Any, str]]:
    """Clauses -> renderer triples (field, value, op). Entity refs must belong to the case."""
    fields = FIELD_MAPS.get(query.source)
    if fields is None:
        raise QueryError(f"unknown query source {query.source!r}")
    resolved: list[tuple[str, Any, str]] = []
    for clause in query.clauses:
        spec = fields.get(clause.field)
        if spec is None:
            raise QueryError(f"field {clause.field!r} is not available for {query.source}")
        if clause.entity_id is not None:
            entity = await session.get(Entity, clause.entity_id)
            if entity is None or entity.case_id != case_id:
                raise QueryError("referenced entity is not in this case")
            extract = spec[1].get(entity.type)
            if extract is None:
                raise QueryError(f"a {entity.type} cannot fill {clause.field}")
            try:
                value: Any = extract(entity)
            except ValueError as exc:
                raise QueryError(str(exc)) from None
        else:
            value = clause.values if clause.op == "in" else clause.value
        resolved.append((clause.field, value, clause.op))
    return resolved


def render(
    resolved: list[tuple[str, Any, str]], source: str = "shodan", *, same_service: bool = False
) -> str:
    """Renderer triples -> one query string through the source's own per-field validators.
    `same_service` groups the clauses on one service (Censys, Modat; T2.25.c2)."""
    if same_service:
        grouped = {"censys": render_censys_query, "modat": render_modat_query}.get(source)
        if grouped is None:
            raise QueryError(f"{source} has no one-service group")
        try:
            return grouped([list(item) for item in resolved], same_service=True)
        except ValueError as exc:
            raise QueryError(str(exc)) from None
    renderers: dict[str, Callable[[list[Any]], str]] = {
        "shodan": render_query,
        "censys": render_censys_query,
        "urlscan": render_urlscan_query,
        "modat": render_modat_query,
        "netlas": render_netlas_query,
        "zoomeye": render_zoomeye_query,
    }
    fn = renderers.get(source)
    if fn is None:
        raise QueryError(f"unknown query source {source!r}")
    try:
        return fn([list(item) for item in resolved])
    except ValueError as exc:
        raise QueryError(str(exc)) from None


def check_facets(facets: list[str]) -> list[str]:
    from tia.gateway.sources.shodan.client import render_facets

    try:
        render_facets(facets)
    except ValueError as exc:
        raise QueryError(str(exc)) from None
    return facets


def entity_fields(entity_type: str, source: str = "shodan") -> Mapping[str, str]:
    """Fields an entity of this type can fill (for the UI's "use selected node")."""
    fields = FIELD_MAPS.get(source, SHODAN_FIELDS)
    return {name: hint for name, (hint, by_type) in fields.items() if entity_type in by_type}
