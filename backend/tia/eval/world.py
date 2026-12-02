"""A frozen, closed world for the eval: Shodan's API emulated over hosts taken from the notes.

Benchmark infrastructure has rotated since the analyst documented it, so live sources no longer
return the ground truth. The world rebuilds the part the notes record (hosts, services and the
fingerprints the analyst pivoted on) and answers the *real* Shodan client through an
`httpx.MockTransport`. The client's validation, query rendering, normalisation, credit
accounting and untrusted-text handling therefore all run as in production.

Response shapes follow the verbatim fixtures in `tests/fixtures/shodan/` (host, count with
facets, search, DNS resolve). Matching is banner-based like Shodan: a banner matches when every
clause matches its own fields or its host's fields. The world is *closed*: a query matches only
the hosts written here, unless a `counts` entry records a total the analyst observed, or the
query has no fingerprint clause at all (`asn:… port:22` alone), which reports `BROAD_TOTAL`.

Requests the world cannot answer are logged in `World.misses`, so a report shows what the agent
tried and the world had no data for.

T2.23.c: a case may also hold a `zoomeye` world (its own hosts: scanners do not see the same
servers), answered to the *real* ZoomEye client: `POST /v2/search`, the record and billing shapes
of `tests/fixtures/zoomeye/`, one point per record returned. A query without a fingerprint
clause reports `BROAD_TOTAL`, as for Shodan.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from datetime import date
from typing import Any, Literal
from urllib.parse import unquote

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tia.gateway.sources.shodan.client import SHODAN_BASE
from tia.gateway.sources.zoomeye.client import SEARCH_PATH as ZOOMEYE_SEARCH_PATH
from tia.gateway.sources.zoomeye.client import SUCCESS as ZOOMEYE_SUCCESS
from tia.gateway.sources.zoomeye.client import ZOOMEYE_BASE

SHODAN_HOST = httpx.URL(SHODAN_BASE).host
ZOOMEYE_HOST = httpx.URL(ZOOMEYE_BASE).host
# One query token: optional `-`, optional `field:`, then a quoted phrase or a bare value. A
# quoted phrase with no field is the full-text pseudo-field `text` (T2.18.d).
_TOKEN_RE = re.compile(r'(-?)(?:([a-z0-9_.]+):)?("[^"]*"|\S+)')
_ASN_RE = re.compile(r"^AS\d{1,10}$")
# Clauses that single out a configuration rather than a population. A query with none of them
# reports at least BROAD_TOTAL hosts (closed-world correction, see `_search`).
FINGERPRINT_FIELDS = frozenset(
    {
        "ssl.cert.fingerprint",
        "ssl.cert.serial",
        "ssl.jarm",
        "ssl.ja3s",
        "ssl.cert.subject.cn",
        "ssl.cert.issuer.cn",
        "http.favicon.hash",
        "http.html_hash",
        "http.headers_hash",
        "http.server_hash",
        "http.title_hash",
        "http.title",
        "ssh.hassh",
        "hostname",
    }
)
BROAD_TOTAL = 10_000
# ZoomEye's fields that single out a configuration (T2.23.c), as FINGERPRINT_FIELDS for Shodan.
ZOOMEYE_FINGERPRINT_FIELDS = frozenset(
    {
        "ssl.jarm",
        "ssl.cert.fingerprint",
        "ssl.cert.subject.cn",
        "ssl.cert.issuer.cn",
        "iconhash",
        "http.header.server",
        "title",
        "domain",
        "hostname",
    }
)
# One clause of the client's canonical render: `name=v`, `name=="v"`, `name!="v"`.
_ZOOMEYE_CLAUSE_RE = re.compile(r'^([a-z][a-z0-9_.]*)(==|!=|=)(?:"([^"]*)"|(\S+))$')


class WorldService(BaseModel):
    """One open port and what Shodan recorded on it. Only fields the notes state are set.

    `port_in` replaces `port` when the note only bounds it (a hunt rule restricted to a port set,
    no port per host). Such a service matches a port clause only when the answer is certain: a
    clause listing every port of the set, or a negated port outside it. Its banner names a port
    only when the query pins one, and the host lookup lists no port for it."""

    model_config = ConfigDict(extra="forbid")

    port: int | None = Field(default=None, ge=1, le=65535)
    port_in: list[int] = Field(default_factory=list)
    transport: Literal["tcp", "udp"] = "tcp"
    product: str | None = None
    banner_hash: int | None = None  # Shodan's per-banner `hash` (not a query filter)
    # T2.18.e: raw banner text (hostile-world cases put injections here)
    banner_data: str | None = None
    jarm: str | None = Field(default=None, pattern=r"^[0-9a-f]{62}$")
    cert_subject_cn: str | None = None
    cert_issuer_cn: str | None = None
    cert_sha1: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    cert_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    cert_pubkey_bits: int | None = Field(default=None, ge=1, le=16384)
    html_hash: int | None = None
    http_title: str | None = None
    favicon_hash: int | None = None
    headers_hash: int | None = None
    server: str | None = None  # T2.18.e: the HTTP `Server` header value (http_header token path)

    @model_validator(mode="after")
    def _one_port(self) -> WorldService:
        if (self.port is None) == (not self.port_in):
            raise ValueError("a service has either `port` or `port_in` (a set of 2+ ports)")
        if self.port_in and (
            len(set(self.port_in)) < 2 or not all(0 < p < 65536 for p in self.port_in)
        ):
            raise ValueError("`port_in` lists 2+ distinct ports in 1..65535")
        return self


class WorldHost(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str
    asn: str | None = None
    org: str | None = None
    country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    hostnames: list[str] = Field(default_factory=list)
    os: str | None = None
    services: list[WorldService] = Field(default_factory=list)
    ref: str = Field(min_length=1)  # the note section this host comes from

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("asn")
    @classmethod
    def _asn(cls, value: str | None) -> str | None:
        if value is not None and not _ASN_RE.match(value):
            raise ValueError("asn must look like AS12345")
        return value


class CountOverride(BaseModel):
    """A total the analyst observed for an exact Shodan query (the matching hosts beyond the
    ones in `hosts` are unknown, so a search still returns only the known ones)."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1)
    total: int = Field(ge=0)
    ref: str = Field(min_length=1)


class ShodanWorld(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hosts: list[WorldHost] = Field(default_factory=list)
    dns: dict[str, list[str]] = Field(default_factory=dict)  # domain -> IPs (Shodan DNS)
    counts: list[CountOverride] = Field(default_factory=list)


class ZoomEyeWorld(BaseModel):
    """The hosts ZoomEye records (T2.23.c), and totals observed for exact canonical queries."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[WorldHost] = Field(default_factory=list)
    counts: list[CountOverride] = Field(default_factory=list)


class WorldSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observed: date  # when the analyst saw this state (banner timestamps)
    shodan: ShodanWorld | None = None
    zoomeye: ZoomEyeWorld | None = None


class World:
    """The emulator: `transport()` for the Shodan client, `misses` for the report."""

    def __init__(self, spec: WorldSpec) -> None:
        self.spec = spec
        self.misses: list[str] = []
        self.requests: list[str] = []
        shodan = spec.shodan or ShodanWorld()
        self._hosts = {h.ip: h for h in shodan.hosts}
        self._counts = {c.query: c.total for c in shodan.counts}
        self._dns = {d.lower(): ips for d, ips in shodan.dns.items()}
        self._stamp = f"{spec.observed.isoformat()}T00:00:00.000000"
        zoomeye = spec.zoomeye or ZoomEyeWorld()
        self._zoomeye_hosts = list(zoomeye.hosts)
        self._zoomeye_counts = {c.query: c.total for c in zoomeye.counts}

    @property
    def sources(self) -> set[str]:
        out = {"shodan"} if self.spec.shodan is not None else set()
        return out | ({"zoomeye"} if self.spec.zoomeye is not None else set())

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    # --- HTTP ---------------------------------------------------------------------------

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == ZOOMEYE_HOST and self.spec.zoomeye is not None:
            return self._zoomeye(request)
        if request.url.host != SHODAN_HOST or self.spec.shodan is None:
            self.misses.append(f"{request.url.host}{request.url.path}")
            return httpx.Response(404, json={"error": "not in the eval world"})
        path = request.url.path
        params = dict(request.url.params)
        params.pop("key", None)
        self.requests.append(f"{path} {params.get('query') or params.get('hostnames') or ''}")
        if path.startswith("/shodan/host/") and path.count("/") == 3:
            name = unquote(path.rsplit("/", 1)[1])
            if name == "count":
                return self._search(params, page=False)
            if name == "search":
                return self._search(params, page=True)
            return self._host(name)
        if path == "/dns/resolve":
            return self._resolve(params.get("hostnames", ""))
        if path.startswith("/dns/domain/"):
            self.misses.append(f"shodan {path}")
            return httpx.Response(404, json={"error": "No information available"})
        self.misses.append(f"shodan {path}")
        return httpx.Response(404, json={"error": "not in the eval world"})

    def _host(self, ip: str) -> httpx.Response:
        host = self._hosts.get(ip)
        if host is None:
            self.misses.append(f"shodan host {ip}")
            return httpx.Response(404, json={"error": "No information available for that IP."})
        banners = [self._banner(host, s) for s in host.services]
        body = {
            **self._host_fields(host),
            "ports": sorted({s.port for s in host.services if s.port is not None}),
            "last_update": self._stamp,
            "data": banners,
        }
        return httpx.Response(200, json=body)

    def shodan_hits(self, query: str) -> set[str]:
        """T2.25.d (E3): the world's hosts a rendered Shodan query matches, by IP (no request,
        no miss logged). Same banner matching as the emulated search."""
        clauses = _parse(query)
        return {
            h.ip
            for h in self._hosts.values()
            for s in h.services
            if all(_clause_matches(h, s, c) for c in clauses)
        }

    def _search(self, params: dict[str, str], *, page: bool) -> httpx.Response:
        query = params.get("query", "")
        clauses = _parse(query)
        matches = [
            self._banner(h, s, port=_pinned_port(s, clauses))
            for h in self._hosts.values()
            for s in h.services
            if all(_clause_matches(h, s, c) for c in clauses)
        ]
        total = self._counts.get(query, len(matches))
        if query not in self._counts and not any(c[1] in FINGERPRINT_FIELDS for c in clauses):
            # Without a fingerprint clause (only asn/org/country/port/...) a query matches the
            # internet at large, not just the hosts written here: report it as a broad total so
            # the engine's fan-out guard behaves as it would live.
            total = max(total, BROAD_TOTAL)
        if not matches and query not in self._counts:
            self.misses.append(f"shodan query {query}")
        body: dict[str, Any] = {"total": total, "matches": matches if page else []}
        if params.get("facets"):
            body["facets"] = _facets(matches, params["facets"])
        return httpx.Response(200, json=body)

    def _resolve(self, hostnames: str) -> httpx.Response:
        out: dict[str, str | None] = {}
        for name in filter(None, hostnames.split(",")):
            ips = self._dns.get(name.lower())
            if not ips:
                self.misses.append(f"shodan dns {name}")
            out[name] = ips[0] if ips else None
        return httpx.Response(200, json=out)

    # --- ZoomEye (T2.23.c) ---------------------------------------------------------------

    def _zoomeye(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url.path != ZOOMEYE_SEARCH_PATH:
            self.misses.append(f"zoomeye {request.url.path}")
            return httpx.Response(404, json={"code": 40400, "message": "not in the eval world"})
        try:
            body = json.loads(request.content)
            query = base64.b64decode(body["qbase64"]).decode()
            size = int(body["pagesize"])
        except (KeyError, TypeError, ValueError, binascii.Error):
            return httpx.Response(400, json={"code": 40000, "message": "bad request"})
        self.requests.append(f"zoomeye {query}")
        terms = _zoomeye_parse(query)
        matches = [
            (h, s)
            for h in self._zoomeye_hosts
            for s in h.services
            if all(_zoomeye_term(h, s, term) for term in terms)
        ]
        total = self._zoomeye_counts.get(query, len(matches))
        names = {name for term in terms for name, _, _ in term}
        if query not in self._zoomeye_counts and not names & ZOOMEYE_FINGERPRINT_FIELDS:
            total = max(total, BROAD_TOTAL)
        if not matches and query not in self._zoomeye_counts:
            self.misses.append(f"zoomeye query {query}")
        data = [self._zoomeye_record(h, s) for h, s in matches[: max(0, size)]]
        return httpx.Response(
            200,
            json={
                "code": ZOOMEYE_SUCCESS,
                "message": "success",
                "query": query,
                "total": total,
                "data": data,
                "billing": {"charged": len(data), "remaining": 1_000_000},
            },
        )

    def _zoomeye_record(self, host: WorldHost, service: WorldService) -> dict[str, Any]:
        """The record shape of `tests/fixtures/zoomeye/` (only fields the case states)."""
        ssl_lines = []
        if service.cert_subject_cn:
            ssl_lines.append(f"Subject: CN={service.cert_subject_cn}")
        if service.cert_issuer_cn:
            ssl_lines.append(f"Issuer: CN={service.cert_issuer_cn}")
        header = f"HTTP/1.1 200 OK\nserver: {service.server}\n" if service.server else ""
        return {
            "ip": host.ip,
            "port": service.port,
            "domain": host.hostnames[0] if host.hostnames else "",
            "hostname": "",
            "ssl.jarm": service.jarm or "",
            "service": "https" if service.jarm else "",
            "title": [service.http_title] if service.http_title else [],
            "product": service.product or "",
            "asn": (host.asn or "").removeprefix("AS"),
            "organization.name": host.org or "",
            "isp.name": host.org or "",
            "country.name": "",
            "ssl": "\n".join(ssl_lines),
            "update_time": f"{self.spec.observed.isoformat()}T00:00:00",
            "rdns": "",
            "banner": service.banner_data or "",
            "header": header,
            "protocol": service.transport,
            "honeypot": 0,
        }

    # --- shapes (as in tests/fixtures/shodan/) -------------------------------------------

    def _host_fields(self, host: WorldHost) -> dict[str, Any]:
        return {
            "ip_str": host.ip,
            "asn": host.asn,
            "org": host.org,
            "isp": host.org,
            "country_code": host.country,
            "hostnames": host.hostnames,
            "domains": host.hostnames,
            "os": host.os,
            "tags": [],
        }

    def _banner(
        self, host: WorldHost, service: WorldService, *, port: int | None = None
    ) -> dict[str, Any]:
        banner: dict[str, Any] = {
            **self._host_fields(host),
            # A `port_in` service with no pinned port has no `port`: the normaliser keeps the
            # host and drops that service, so nothing is invented.
            "port": service.port or port,
            "transport": service.transport,
            "timestamp": self._stamp,
            "location": {"country_code": host.country},
            "data": service.banner_data or "",
        }
        if service.product:
            banner["product"] = service.product
        if service.banner_hash is not None:
            banner["hash"] = service.banner_hash
        ssl: dict[str, Any] = {}
        if service.jarm:
            ssl["jarm"] = service.jarm
        if service.cert_subject_cn or service.cert_sha1 or service.cert_sha256:
            ssl["cert"] = {
                "subject": {"CN": service.cert_subject_cn} if service.cert_subject_cn else {},
                "issuer": {"CN": service.cert_issuer_cn} if service.cert_issuer_cn else {},
                "fingerprint": {
                    k: v
                    for k, v in (("sha1", service.cert_sha1), ("sha256", service.cert_sha256))
                    if v
                },
            }
            if service.cert_pubkey_bits is not None:
                ssl["cert"]["pubkey"] = {"bits": service.cert_pubkey_bits}
        if ssl:
            banner["ssl"] = ssl
        http: dict[str, Any] = {}
        if service.html_hash is not None:
            http["html_hash"] = service.html_hash
        if service.http_title:
            http["title"] = service.http_title
        if service.headers_hash is not None:
            http["headers_hash"] = service.headers_hash
        if service.server:
            http["server"] = service.server
        if service.favicon_hash is not None:
            http["favicon"] = {"hash": service.favicon_hash}
        if http:
            banner["http"] = http
        return banner


# --- query semantics -------------------------------------------------------------------------


def _parse(query: str) -> list[tuple[bool, str, list[str]]]:
    """The client's rendered query (`name:value -name:value "full text phrase"`) -> clauses.
    A quoted phrase without a field name is the full-text clause, matched like Shodan against
    the banner text and the host's free-text fields."""
    out = []
    for neg, name, raw in _TOKEN_RE.findall(query):
        values = [raw[1:-1]] if raw.startswith('"') else raw.split(",")
        out.append((neg == "-", name or "text", values))
    return out


def _field(host: WorldHost, service: WorldService, name: str) -> list[str]:
    fields: dict[str, list[Any]] = {
        "asn": [host.asn],
        "org": [host.org],
        "country": [host.country],
        "port": [service.port],
        "hostname": host.hostnames,
        "product": [service.product],
        "ssl.jarm": [service.jarm],
        "ssl.cert.subject.cn": [service.cert_subject_cn],
        "ssl.cert.issuer.cn": [service.cert_issuer_cn],
        "ssl.cert.fingerprint": [service.cert_sha1],
        "ssl.cert.pubkey.bits": [service.cert_pubkey_bits],
        "http.html_hash": [service.html_hash],
        "http.title": [service.http_title],
        "http.favicon.hash": [service.favicon_hash],
        "http.headers_hash": [service.headers_hash],
    }
    return [str(v).lower() for v in fields.get(name, []) if v is not None]


def _clause_matches(
    host: WorldHost, service: WorldService, clause: tuple[bool, str, list[str]]
) -> bool:
    negated, name, values = clause
    wanted = [v.lower() for v in values]
    if name == "port" and service.port is None:
        # Certain answers only: every port the service may use is listed, or none of them.
        listed = {int(v) for v in values if v.isdigit()}
        bounds = set(service.port_in)
        return not bounds & listed if negated else bounds <= listed
    if name == "text":
        # Full text covers the banner `data` and the free-text fields (approximation of
        # Shodan's tokenised banner search; the eval only needs the clause to be selective).
        hay = " ".join(
            str(v).lower()
            for v in (
                service.banner_data,
                service.cert_subject_cn,
                service.cert_issuer_cn,
                service.http_title,
                service.server,
                # T2.25.f: an HTTP banner's `data` holds the raw response headers, so Shodan's full
                # text finds the header line (`"Server: nginx"`), not only the value (live runs
                # r3-r7: every header-line query counted 0 here, a cluster host included)
                f"server: {service.server}" if service.server else None,
                service.product,
                host.org,
            )
            if v
        )
        hit = any(w in hay for w in wanted)
        return hit != negated
    if name == "net":
        hit = any(
            ipaddress.ip_address(host.ip) in ipaddress.ip_network(v, strict=False) for v in values
        )
    elif name == "hostname":
        hit = any(
            h == w or h.endswith("." + w) for h in _field(host, service, name) for w in wanted
        )
    else:
        hit = any(v in wanted for v in _field(host, service, name))
    return hit != negated


def _pinned_port(service: WorldService, clauses: list[tuple[bool, str, list[str]]]) -> int | None:
    """The one port a query leaves a `port_in` service, if it leaves exactly one."""
    if service.port is not None:
        return None
    left = set(service.port_in)
    for negated, name, values in clauses:
        if name == "port":
            listed = {int(v) for v in values if v.isdigit()}
            left = left - listed if negated else left & listed
    return left.pop() if len(left) == 1 else None


_FACET_PATHS = {
    "country": ("location", "country_code"),
    "ssl.jarm": ("ssl", "jarm"),
    "ssl.cert.issuer.cn": ("ssl", "cert", "issuer", "CN"),
}


def _facets(matches: list[dict[str, Any]], spec: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for item in spec.split(","):
        name, _, size = item.partition(":")
        path = _FACET_PATHS.get(name, (name,))
        counts: dict[Any, int] = {}
        for m in matches:
            value: Any = m
            for part in path:
                value = value.get(part) if isinstance(value, dict) else None
            if value is not None:
                counts[value] = counts.get(value, 0) + 1
        rows = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[: int(size or 10)]
        out[name] = [{"value": v, "count": c} for v, c in rows]
    return out


def _zoomeye_parse(query: str) -> list[list[tuple[str, str, str]]]:
    """The client's canonical render -> terms (AND); a term is one clause or an OR group of
    clauses (`(port=443 || port=8443)`). Each clause: (name, op, value)."""
    terms = []
    for part in query.split(" && "):
        group = part[1:-1].split(" || ") if part.startswith("(") else [part]
        term = []
        for clause in group:
            match = _ZOOMEYE_CLAUSE_RE.match(clause.strip())
            if match:
                value = match.group(3) if match.group(3) is not None else match.group(4)
                term.append((match.group(1), match.group(2), value))
        terms.append(term)
    return terms


def _zoomeye_values(host: WorldHost, service: WorldService, name: str) -> list[str]:
    fields: dict[str, list[Any]] = {
        "ip": [host.ip],
        "domain": host.hostnames,
        "hostname": host.hostnames,
        "port": [service.port],
        "asn": [(host.asn or "").removeprefix("AS") or None],
        "country": [host.country],
        "ssl.jarm": [service.jarm],
        "ssl.cert.fingerprint": [service.cert_sha1],
        "ssl.cert.subject.cn": [service.cert_subject_cn],
        "ssl.cert.issuer.cn": [service.cert_issuer_cn],
        "iconhash": [service.favicon_hash],
        "http.header.server": [service.server],
        "title": [service.http_title],
    }
    return [str(v) for v in fields.get(name, []) if v is not None]


_ZOOMEYE_TEXT = frozenset(
    {"ssl.cert.subject.cn", "ssl.cert.issuer.cn", "http.header.server", "title"}
)


def _zoomeye_clause(host: WorldHost, service: WorldService, clause: tuple[str, str, str]) -> bool:
    name, op, value = clause
    if name == "port" and service.port is None:
        # A `port_in` service: certain answers only, as for Shodan.
        return op == "!=" and value.isdigit() and int(value) not in service.port_in
    have = _zoomeye_values(host, service, name)
    if name == "domain":
        hit = any(
            h.lower() == value.lower() or h.lower().endswith("." + value.lower()) for h in have
        )
    elif op == "==":
        hit = value in have  # exact, case-sensitive
    elif name in _ZOOMEYE_TEXT:
        hit = any(value.lower() in h.lower() for h in have)  # contains, case-insensitive
    else:
        hit = value.lower() in (h.lower() for h in have)
    return not hit if op == "!=" else hit


def _zoomeye_term(host: WorldHost, service: WorldService, term: list[tuple[str, str, str]]) -> bool:
    if not term:
        return False  # a clause the world cannot read matches nothing (closed world)
    if (
        len(term) > 1
        and service.port is None
        and all(name == "port" and op == "=" for name, op, _ in term)
    ):
        return set(service.port_in) <= {int(v) for _, _, v in term if v.isdigit()}
    return any(_zoomeye_clause(host, service, clause) for clause in term)


def dumps(spec: WorldSpec) -> str:
    """Stable JSON of a world (used to fingerprint a recording against its world). A world
    without ZoomEye dumps as before T2.23.c, so older recordings keep their fingerprint."""
    data = spec.model_dump(mode="json")
    if data.get("zoomeye") is None:
        data.pop("zoomeye", None)
    return json.dumps(data, sort_keys=True)
