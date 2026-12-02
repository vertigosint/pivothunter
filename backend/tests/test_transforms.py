"""Transform catalog (T1.12): specs, handlers, credit policy, coverage matrix, client hardening."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from tia.contracts.sources import SourceQuery, SourceResult
from tia.contracts.transforms import TransformInput
from tia.engine.transforms.catalog import TransformSpec, load_transform_specs
from tia.engine.transforms.runtime import (
    SourceDisabledError,
    TransformError,
    TransformPreconditionError,
    build_transforms,
)
from tia.gateway.sources.crtsh.client import CrtShError, CrtShSourceClient
from tia.gateway.sources.rdap.client import RDAPSourceClient
from tia.graph.vocabulary import ENTITY_TYPES
from tia.trust.facts import FactValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG = REPO_ROOT / "catalog" / "transforms"
SHA1 = "e47c6acb33bd038c9df7f773e3422d85f8b9eecd"
SHA256 = "54ae7fe37cf8ab4bc646d9478e65efdb3f57743c6c5ef1eb332b7212c52e21ef"


class FakeClient:
    """Records queries; answers from a callable so tests can shape each response."""

    def __init__(self, name: str, answer: Any = None, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled
        self.queries: list[SourceQuery] = []
        self._answer = answer

    async def fetch(self, query: SourceQuery) -> SourceResult:
        self.queries.append(query)
        if callable(self._answer):
            result: SourceResult = self._answer(query)
            return result
        return SourceResult(entities=[], relationships=[])


def inp(etype: str, value: str, entity_id: str = "e1") -> TransformInput:
    return TransformInput(entity_type=etype, entity_id=entity_id, value=value)


# --- catalog ------------------------------------------------------------------------------


def test_repo_catalog_loads_and_every_transform_has_a_handler() -> None:
    sources = {
        name: FakeClient(name)
        for name in (
            "rdap",
            "crtsh",
            "ripestat",
            "shodan",
            "censys",
            "urlscan",
            "ipdb",
            "modat",
            "netlas",
            "zoomeye",
            "dns",
            "virustotal",
        )
    }
    transforms = build_transforms(CATALOG, sources, allow_active=True)
    assert len(transforms) >= 30
    for t in transforms.values():
        assert t.input_type in ENTITY_TYPES
        assert set(t.output_types) <= ENTITY_TYPES
        assert t.available


def test_coverage_matrix_matches_the_catalog() -> None:
    matrix = (REPO_ROOT / "catalog" / "COVERAGE.md").read_text(encoding="utf-8")
    referenced = set(re.findall(r"`([a-z0-9]+\.[a-z0-9_]+)`", matrix))
    catalog_ids = set(load_transform_specs(CATALOG))
    assert referenced - catalog_ids == set(), "matrix cites transforms that do not exist"
    assert catalog_ids - referenced == set(), "catalog transforms missing from the matrix"


BASE = {
    "id": "shodan.x_to_hosts",
    "input": "jarm",
    "output": ["ipv4"],
    "source": "shodan",
    "cost": {"api_credits": 1},
    "pivot_strength_prior": "low",
    "fanout_threshold": 50,
    "opsec": "passive",
    "description": "A test transform description.",
}


@pytest.mark.parametrize(
    "patch",
    [
        {"id": "censys.x_to_hosts"},  # id/source mismatch
        {"opsec": "intrusive"},  # passive or active only (active = opt-in, analyst 2026-10-31)
        {"input": "ip_address"},  # not in the vocabulary
        {"output": []},
        {"cost": {"api_credits": 1, "free_probe": "count"}},  # probe without filter
        {"surprise": True},  # extra field
        {"fanout_threshold": 0},
        {"planner": "sometimes"},
        {"opsec": "active", "planner": "approval"},  # active transforms are never planned
        {"opsec": "active", "planner": "auto"},
    ],
)
def test_spec_schema_rejects(patch: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        TransformSpec.model_validate(BASE | patch)


def test_planner_policy_of_the_catalog() -> None:
    """Who the agent planner may use (T2.16, analyst decision 2026-11-04): VirusTotal
    (1 request/day) and active transforms never. Analyst 2026-11-15: Censys lookups (1 credit,
    the free PAT's only API access) need no approval; Censys searches answer 403 to a free PAT
    (re-checked live 2026-11-15), so never planned. Analyst 2026-11-21: urlscan (1,000
    searches/day, daily cap kept) needs no approval either."""
    specs = load_transform_specs(CATALOG)
    by_source: dict[str, set[str]] = {}
    for spec in specs.values():
        by_source.setdefault(spec.source, set()).add(spec.planner_policy)
    censys = {i: s.planner_policy for i, s in specs.items() if s.source == "censys"}
    assert censys == {
        "censys.ip_host": "auto",
        "censys.ipv6_host": "auto",
        "censys.cert_lookup": "auto",
        "censys.cert_sha256_to_hosts": "never",
        "censys.domain_to_hosts": "never",
    }
    assert by_source["urlscan"] == {"auto"}
    assert all(s.cost.quota_requests == 1 for s in specs.values() if s.source == "urlscan")
    assert by_source["virustotal"] == {"never"}
    # Analyst 2026-11-21 ("Auto, daily cap"): every Modat transform is planned; lookups spend
    # nothing (uncounted), each search one request of the daily cap.
    assert by_source["modat"] == {"auto"}
    modat = [s for s in specs.values() if s.source == "modat"]
    assert all(s.cost.uncounted is (s.filter is None) for s in modat)
    assert all(s.cost.quota_requests == (0 if s.filter is None else 1) for s in modat)
    assert all(s.fanout_threshold <= 10 for s in modat if s.filter)
    # Analyst 2026-11-21 ("Count, then search"): every Netlas transform is planned, counts
    # first and is recorded at its worst case (count + search).
    assert by_source["netlas"] == {"auto"}
    netlas = [s for s in specs.values() if s.source == "netlas"]
    assert all(s.filter and s.cost.quota_requests == 2 and s.fanout_threshold <= 20 for s in netlas)
    assert not any(s.filter and s.filter.startswith("certificate.") for s in netlas)  # 403 free
    # Analyst 2026-11-28 ("Auto, daily cap", caps above Shodan's): every ZoomEye transform is
    # planned, probes first and is recorded at its worst case (probe + search).
    assert by_source["zoomeye"] == {"auto"}
    zoomeye = [s for s in specs.values() if s.source == "zoomeye"]
    assert all(
        s.filter and s.cost.quota_requests == 2 and s.fanout_threshold <= 100 for s in zoomeye
    )
    assert by_source["dns"] == {"never"}  # live DNS is active
    assert by_source["shodan"] == by_source["ipdb"] == by_source["crtsh"] == {"auto"}
    assert (
        TransformSpec.model_validate(
            BASE | {"cost": {"api_credits": 0, "quota_requests": 1}}
        ).planner_policy
        == "never"
    )
    assert TransformSpec.model_validate(BASE | {"opsec": "active"}).planner_policy == "never"


def test_duplicate_ids_and_symlinks_rejected(tmp_path: Path) -> None:
    import yaml

    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"transforms": [BASE, BASE]}), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_transform_specs(tmp_path)


# --- handlers -----------------------------------------------------------------------------


async def test_simple_handlers_build_the_right_queries() -> None:
    sources = {
        name: FakeClient(name)
        for name in ("rdap", "crtsh", "ripestat", "shodan", "censys", "urlscan", "ipdb")
    }
    t = build_transforms(CATALOG, sources)
    await t["rdap.domain_registration"].run(inp("domain", "example.com"))
    await t["crtsh.subdomains_via_certs"].run(inp("domain", "example.com"))
    await t["ripestat.ip_network"].run(inp("ipv4", "198.51.100.7"))
    await t["shodan.ip_host"].run(inp("ipv4", "198.51.100.7"))
    await t["censys.ip_host"].run(inp("ipv4", "198.51.100.7"))
    await t["ipdb.ipv4_check"].run(inp("ipv4", "198.51.100.7"))
    assert sources["rdap"].queries[0].params == {"domain": "example.com"}
    assert sources["crtsh"].queries[0].params == {
        "domain": "example.com",
        "include_subdomains": True,
    }
    assert sources["ripestat"].queries[0].params == {
        "resource": "198.51.100.7",
        "call": "network_info",
    }
    assert sources["shodan"].queries[0].params == {"op": "host", "ip": "198.51.100.7"}
    assert sources["censys"].queries[0].params == {"op": "host", "ip": "198.51.100.7"}
    assert sources["ipdb"].queries[0].params == {"op": "check", "ip": "198.51.100.7"}


async def test_shodan_free_dns_transforms_use_the_dns_ops() -> None:
    """shodan.domain_resolve / domain_dns_records: free passive DNS endpoints (T2.14)."""
    sources = {"shodan": FakeClient("shodan")}
    t = build_transforms(CATALOG, sources)
    await t["shodan.domain_resolve"].run(inp("domain", "example.com"))
    await t["shodan.domain_dns_records"].run(inp("domain", "example.com"))
    assert sources["shodan"].queries[0].params == {"op": "dns_resolve", "domain": "example.com"}
    assert sources["shodan"].queries[1].params == {"op": "dns_domain", "domain": "example.com"}


async def test_type_checks_on_input_and_output() -> None:
    def bad(_: SourceQuery) -> SourceResult:
        return SourceResult(
            entities=[{"type": "email", "value": "a@b.example", "attributes": {}}], relationships=[]
        )

    sources = {"rdap": FakeClient("rdap", bad)}
    t = build_transforms(CATALOG, sources)
    with pytest.raises(TransformError, match="takes domain"):
        await t["rdap.domain_registration"].run(inp("ipv4", "198.51.100.7"))
    with pytest.raises(TransformError, match="undeclared type"):
        await t["rdap.domain_registration"].run(inp("domain", "example.com"))


async def test_disabled_source() -> None:
    t = build_transforms(CATALOG, {"shodan": FakeClient("shodan", enabled=False)})
    assert not t["shodan.ip_host"].available and not t["rdap.domain_registration"].available
    with pytest.raises(SourceDisabledError):
        await t["shodan.ip_host"].run(inp("ipv4", "198.51.100.7"))
    with pytest.raises(SourceDisabledError):
        await t["rdap.domain_registration"].run(inp("domain", "example.com"))


async def test_cert_fingerprint_input_forms() -> None:
    sources = {"crtsh": FakeClient("crtsh")}
    t = build_transforms(CATALOG, sources)["crtsh.cert_fingerprint"]
    await t.run(inp("x509_certificate", "crtsh:30003111654"))
    await t.run(inp("x509_certificate", SHA256))
    assert sources["crtsh"].queries[0].params == {
        "op": "cert",
        "entity_value": "crtsh:30003111654",
        "crtsh_id": 30003111654,
    }
    assert sources["crtsh"].queries[1].params["sha256"] == SHA256
    with pytest.raises(TransformPreconditionError):
        await t.run(inp("x509_certificate", "not-a-cert-ref"))


def shodan_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        subject = query.params["subject"]
        if query.params["op"] == "count":
            attrs = {"shodan_count": {"total": total, "facets": {}}}
            return SourceResult(entities=[{**subject, "attributes": attrs}], relationships=[])
        host = {"type": "ipv4", "value": "198.51.100.7", "attributes": {}}
        subj = {**subject, "attributes": {"shodan_search": {"returned_ips": 1}}}
        rel = {
            "type": "shares_jarm",
            "src": "198.51.100.7",
            "dst": subject["value"],
            "attributes": {},
        }
        return SourceResult(entities=[host, subj], relationships=[rel])

    return answer


@pytest.mark.parametrize(
    ("total", "known", "searched"), [(1, 1, False), (2, 1, True), (2, 2, False)]
)
async def test_shodan_spends_no_credit_on_hosts_the_case_already_holds(
    total: int, known: int, searched: bool
) -> None:
    """Analyst 2026-11-12 (TraderTraitor): two credits went on certificate searches whose free
    count was 1, the host already in the case. A count no larger than the known hosts stops."""
    client = FakeClient("shodan", shodan_answers(total))
    asked: list[str] = []

    async def hosts(entity_id: str) -> int:
        asked.append(entity_id)
        return known

    t = build_transforms(CATALOG, {"shodan": client}, hosts=hosts)["shodan.jarm_to_hosts"]
    jarm = "29d3fd00029d29d00042d43d00041d8f924f5255cbc229bc55efa16391dad6"
    out = await t.run(inp("jarm", jarm))
    assert [q.params["op"] for q in client.queries] == (
        ["count", "search"] if searched else ["count"]
    )
    stats = next(e for e in out.entities if e["type"] == "jarm")["attributes"]["pivot_stats"]
    assert stats["credits"] == (1 if searched else 0) and asked
    if not searched:
        assert "already in the case" in stats["reason"]


@pytest.mark.parametrize(
    ("total", "searched", "reason"),
    [
        (0, False, "no hosts"),
        (12, True, "within"),
        (51, False, "fan-out 51 > 50"),
        (5000, False, "aggregated"),
    ],
)
async def test_shodan_count_first_credit_policy(total: int, searched: bool, reason: str) -> None:
    client = FakeClient("shodan", shodan_answers(total))
    t = build_transforms(CATALOG, {"shodan": client})["shodan.jarm_to_hosts"]
    jarm = "29d3fd00029d29d00042d43d00041d8f924f5255cbc229bc55efa16391dad6"
    out = await t.run(inp("jarm", jarm))
    ops = [q.params["op"] for q in client.queries]
    assert ops == (["count", "search"] if searched else ["count"])
    assert client.queries[0].params["filters"] == [["ssl.jarm", jarm]]
    subject = next(e for e in out.entities if e["type"] == "jarm")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is searched and reason in stats["reason"]
    assert stats["credits"] == (1 if searched else 0)
    if searched:  # count stats kept next to the search stats
        assert {"shodan_count", "shodan_search"} <= set(subject["attributes"])


async def test_shodan_cert_pivot_uses_sha1_from_the_graph() -> None:
    client = FakeClient("shodan", shodan_answers(3))
    known: dict[str, Mapping[str, Any]] = {"cert-1": {"sha1": SHA1}}

    async def lookup(entity_id: str) -> Mapping[str, Any] | None:
        return known.get(entity_id)

    t = build_transforms(CATALOG, {"shodan": client}, lookup)["shodan.cert_to_hosts"]
    await t.run(inp("x509_certificate", SHA256, entity_id="cert-1"))
    assert client.queries[0].params["filters"] == [["ssl.cert.fingerprint", SHA1]]
    with pytest.raises(TransformPreconditionError, match="crtsh.cert_fingerprint"):
        await t.run(inp("x509_certificate", SHA256, entity_id="unknown"))


# --- crt.sh `cert` operation --------------------------------------------------------------

DER = bytes([0x30, 0x82, 0x01, 0x0A]) + b"\x01" * 266
PEM = (
    b"-----BEGIN CERTIFICATE-----\n"
    + __import__("base64").encodebytes(DER)
    + b"-----END CERTIFICATE-----\n"
)
DER_SHA256 = hashlib.sha256(DER).hexdigest()


def crtsh(routes: dict[str, tuple[int, bytes]], seen: list[httpx.Request]) -> CrtShSourceClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        key = next(k for k in ("d", "sha256") if k in request.url.params)
        status, body = routes[key]
        return httpx.Response(status, content=body)

    return CrtShSourceClient(
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )


def cert_query(**params: Any) -> SourceQuery:
    return SourceQuery(source="crtsh", normalised_key="t", params={"op": "cert", **params})


async def test_crtsh_cert_by_id_and_by_sha256() -> None:
    seen: list[httpx.Request] = []
    c = crtsh({"d": (200, PEM), "sha256": (200, b'<a href="?id=4242">cert</a>')}, seen)
    by_id = await c.fetch(cert_query(entity_value="crtsh:4242", crtsh_id=4242))
    attrs = by_id.entities[0]["attributes"]
    assert attrs["sha256"] == DER_SHA256 and attrs["sha1"] == hashlib.sha1(DER).hexdigest()
    assert by_id.entities[0]["value"] == "crtsh:4242"
    by_hash = await c.fetch(cert_query(entity_value=DER_SHA256, sha256=DER_SHA256))
    assert by_hash.entities[0]["attributes"]["crtsh_id"] == 4242
    assert [r.url.params.get("d") or "sha256" for r in seen] == ["4242", "sha256", "4242"]


async def test_crtsh_cert_integrity_and_hostile_inputs() -> None:
    seen: list[httpx.Request] = []
    c = crtsh({"d": (200, PEM), "sha256": (200, b'<a href="?id=7">x</a>')}, seen)
    with pytest.raises(CrtShError, match="does not match"):
        await c.fetch(cert_query(entity_value="x", sha256="0" * 64))
    not_found = crtsh({"sha256": (200, b"<html>no certificates</html>")}, [])
    assert (await not_found.fetch(cert_query(entity_value="x", sha256="1" * 64))).entities == []
    bad_der = crtsh({"d": (200, PEM.replace(__import__("base64").encodebytes(DER), b"QUJD\n"))}, [])
    with pytest.raises(CrtShError):
        await bad_der.fetch(cert_query(entity_value="x", crtsh_id=1))
    for params in (
        {"entity_value": "x"},
        {"entity_value": "x", "sha256": "../etc"},
        {"entity_value": "x", "crtsh_id": "1; drop"},
        {"crtsh_id": 1},
    ):
        with pytest.raises(ValueError):
            await c.fetch(cert_query(**params))


# --- RDAP hardening -----------------------------------------------------------------------

BOOTSTRAP = {"services": [[["example", "com"], ["https://rdap.example.test/"]]]}


def rdap(status: int, body: bytes, seen: list[httpx.Request], **kw: Any) -> RDAPSourceClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, content=body)

    return RDAPSourceClient(
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        bootstrap=BOOTSTRAP,
        min_interval_seconds=0,
        retry_base_delay=0,
        **kw,
    )


async def test_rdap_validates_domain_before_building_the_url() -> None:
    seen: list[httpx.Request] = []
    client = rdap(200, b"{}", seen)
    for hostile in ("../../admin/x.com", "evil.com/../../x", "a b.com", "xn--.com"):
        with pytest.raises((FactValidationError, ValueError)):
            await client.fetch(
                SourceQuery(source="rdap", normalised_key="d", params={"domain": hostile})
            )
    assert seen == []


async def test_rdap_404_and_size_cap() -> None:
    missing = rdap(404, b"", [])
    result = await missing.fetch(
        SourceQuery(source="rdap", normalised_key="d", params={"domain": "nope.com"})
    )
    assert result.entities == []
    big = rdap(200, b"{" + b" " * 4096 + b"}", [], max_bytes=1024)
    with pytest.raises(Exception, match="exceeds"):
        await big.fetch(
            SourceQuery(source="rdap", normalised_key="d", params={"domain": "big.com"})
        )


# --- Censys (T2.01) -----------------------------------------------------------------------


def censys_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        if query.params["op"] != "search":
            return SourceResult(entities=[], relationships=[])
        subject = query.params["subject"]
        host = {"type": "ipv4", "value": "198.51.100.7", "attributes": {}}
        attrs = {"censys_search": {"total": total, "returned": 1 if total else 0}}
        return SourceResult(entities=[host, {**subject, "attributes": attrs}], relationships=[])

    return answer


@pytest.mark.parametrize(
    ("total", "expanded", "reason"),
    [
        (0, False, "no hits"),
        (12, True, "within"),
        (51, False, "fan-out 51 > 50"),
        (5000, False, "aggregated"),
    ],
)
async def test_censys_search_single_probe_credit_policy(
    total: int, expanded: bool, reason: str
) -> None:
    """No free count on Censys: one search (1 credit) carries total_hits + the first page."""
    client = FakeClient("censys", censys_answers(total))
    t = build_transforms(CATALOG, {"censys": client})["censys.cert_sha256_to_hosts"]
    out = await t.run(inp("x509_certificate", SHA256))
    assert len(client.queries) == 1  # never a separate count call
    q = client.queries[0].params
    assert q["op"] == "search" and q["page_size"] == 50
    assert q["filters"] == [["host.services.cert.fingerprint_sha256", SHA256]]
    subject = next(e for e in out.entities if e["type"] == "x509_certificate")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is expanded and reason in stats["reason"]
    assert stats["credits"] == 1
    if not expanded and total:  # hit page dropped, only the subject stats stay
        assert all(e["type"] == "x509_certificate" for e in out.entities)


async def test_censys_cert_lookup_uses_sha256_attribute() -> None:
    client = FakeClient("censys", censys_answers(0))
    known: dict[str, Mapping[str, Any]] = {"cert-1": {"sha256": SHA256}}

    async def lookup(entity_id: str) -> Mapping[str, Any] | None:
        return known.get(entity_id)

    t = build_transforms(CATALOG, {"censys": client}, lookup)["censys.cert_lookup"]
    await t.run(inp("x509_certificate", "crtsh:30003111654", entity_id="cert-1"))
    assert client.queries[0].params == {"op": "cert", "sha256": SHA256}
    with pytest.raises(TransformPreconditionError, match="SHA-256"):
        await t.run(inp("x509_certificate", "crtsh:30003111654", entity_id="unknown"))


# --- urlscan (T2.04) ------------------------------------------------------------------------


def urlscan_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        subject = query.params["subject"]
        scan = {
            "type": "urlscan_scan",
            "value": "01a196d3-ff63-7203-8d35-003efae7b88a",
            "attributes": {},
        }
        attrs = {
            "urlscan_search": {
                "total": total,
                "has_more": total >= 10000,
                "returned": 1 if total else 0,
            }
        }
        return SourceResult(entities=[scan, {**subject, "attributes": attrs}], relationships=[])

    return answer


@pytest.mark.parametrize(
    ("total", "expanded", "reason"),
    [
        (0, False, "no hits"),
        (12, True, "within"),
        (51, False, "fan-out 51 > 50"),
        (10000, False, "aggregated"),  # has_more: total is only exact up to 10,000
    ],
)
async def test_urlscan_search_single_probe_quota_policy(
    total: int, expanded: bool, reason: str
) -> None:
    """One search carries `total` + the first page: a single probe with size = the fan-out
    limit; the daily quota is the engine's `quota_requests` cap, not credits."""
    client = FakeClient("urlscan", urlscan_answers(total))
    t = build_transforms(CATALOG, {"urlscan": client})["urlscan.domain_scans"]
    out = await t.run(inp("domain", "example.com"))
    assert len(client.queries) == 1  # never a separate count call
    q = client.queries[0].params
    assert q["op"] == "search" and q["size"] == 50  # size = fanout threshold (50), capped at 100
    assert q["filters"] == [["domain", "example.com"]]
    assert q["subject"] == {"type": "domain", "value": "example.com"}
    subject = next(e for e in out.entities if e["type"] == "domain")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is expanded and reason in stats["reason"]
    assert stats["credits"] == 0  # quota_requests, not credits
    if not expanded and total:  # hit page dropped, only the subject stats stay
        assert all(e["type"] == "domain" for e in out.entities)


async def test_urlscan_file_hash_needs_sha256() -> None:
    client = FakeClient("urlscan", urlscan_answers(0))
    t = build_transforms(CATALOG, {"urlscan": client})["urlscan.file_hash_scans"]
    with pytest.raises(TransformPreconditionError, match="SHA-256"):
        await t.run(inp("file_hash", SHA1))  # a SHA-1 cannot be searched on files.sha256
    await t.run(inp("file_hash", SHA256))
    assert client.queries[0].params["filters"] == [["files.sha256", SHA256]]


async def test_ipdb_lookup_handler() -> None:
    """T2.15: ipdb transforms are per-IP lookups (op=check); they carry no `quota_requests`, so
    the agent planner may offer them (analyst decision 2026-11-03) — the daily cap is enforced
    separately from `EngineDeps.daily_quotas` (see test_runs.py)."""

    def answer(query: SourceQuery) -> SourceResult:
        import ipaddress

        ip = ipaddress.ip_address(query.params["ip"])
        etype = "ipv4" if ip.version == 4 else "ipv6"
        return SourceResult(
            entities=[{"type": etype, "value": ip.compressed, "attributes": {}}],
            relationships=[],
        )

    client = FakeClient("ipdb", answer)
    transforms = build_transforms(CATALOG, {"ipdb": client})
    t = transforms["ipdb.ipv4_check"]
    assert t.spec.cost.quota_requests == 0 and t.spec.cost.api_credits == 0
    out = await t.run(inp("ipv4", "185.220.101.45"))
    assert client.queries[0].params == {"op": "check", "ip": "185.220.101.45"}
    subject = next(e for e in out.entities if e["type"] == "ipv4")
    assert subject["attributes"]["pivot_stats"]["reason"] == "lookup"
    await transforms["ipdb.ipv6_check"].run(inp("ipv6", "2001:db8::1"))
    assert client.queries[1].params == {"op": "check", "ip": "2001:db8::1"}
    with pytest.raises(TransformError, match="ipv4"):
        await t.run(inp("domain", "example.com"))  # IP-only lookups


# --- Modat (T2.21) --------------------------------------------------------------------------

MODAT_JARM = "29d3fd00029d29d00042d43d00041da8040ca1d7d1b3e955a3535eb361ef06"


def modat_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        if query.params["op"] == "host":
            return SourceResult(
                entities=[{"type": "ipv4", "value": query.params["ip"], "attributes": {}}],
                relationships=[],
            )
        subject = query.params["subject"]
        host = {"type": "ipv4", "value": "203.0.113.7", "attributes": {}}
        attrs = {"modat_search": {"total": total, "returned": min(total, 10)}}
        hits = [host] if total else []
        return SourceResult(entities=[*hits, {**subject, "attributes": attrs}], relationships=[])

    return answer


@pytest.mark.parametrize(
    ("total", "expanded", "reason"),
    [
        (0, False, "no hits"),
        (7, True, "within"),
        (11, False, "fan-out 11 > 10"),
    ],
)
async def test_modat_search_is_one_probe_of_ten_hosts(
    total: int, expanded: bool, reason: str
) -> None:
    """Analyst 2026-11-21: at most 10 hosts per search; the total rides on the same answer."""
    client = FakeClient("modat", modat_answers(total))
    t = build_transforms(CATALOG, {"modat": client})["modat.jarm_to_hosts"]
    out = await t.run(inp("jarm", MODAT_JARM))
    assert len(client.queries) == 1
    q = client.queries[0].params
    assert q["op"] == "search" and q["page_size"] == 10
    assert q["filters"] == [["tls.jarm", MODAT_JARM, "eq"]]
    subject = next(e for e in out.entities if e["type"] == "jarm")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is expanded and reason in stats["reason"] and stats["credits"] == 0
    assert any(e["value"] == "203.0.113.7" for e in out.entities) is expanded


async def test_modat_lookup_and_exact_certificate_names() -> None:
    client = FakeClient("modat", modat_answers(3))
    transforms = build_transforms(CATALOG, {"modat": client})
    await transforms["modat.ip_host"].run(inp("ipv4", "8.8.8.8"))
    assert client.queries[-1].params == {"op": "host", "ip": "8.8.8.8"}
    await transforms["modat.cert_issuer_cn_to_hosts"].run(inp("cert_cn", "Mythic CA"))
    assert client.queries[-1].params["filters"] == [
        ["tls.issuer.common_name", "Mythic CA", "exact"]
    ]


async def test_modat_searches_body_hashes_by_sha256_only() -> None:
    client = FakeClient("modat", modat_answers(1))
    t = build_transforms(CATALOG, {"modat": client})["modat.body_hash_to_hosts"]
    digest = "a" * 64
    await t.run(inp("http_body_hash", f"sha256:{digest}"))
    assert client.queries[-1].params["filters"] == [["http.body_sha256", digest, "eq"]]
    with pytest.raises(TransformPreconditionError, match="mmh3"):
        await t.run(inp("http_body_hash", "-1279555391"))  # a Shodan html_hash
    assert len(client.queries) == 1


# --- Netlas (T2.22) -------------------------------------------------------------------------


def netlas_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        subject = query.params["subject"]
        if query.params["op"] == "count":
            attrs = {"netlas_count": {"total": total}}
            return SourceResult(entities=[{**subject, "attributes": attrs}], relationships=[])
        host = {"type": "ipv4", "value": "203.0.113.9", "attributes": {}}
        return SourceResult(entities=[host, {**subject, "attributes": {}}], relationships=[])

    return answer


@pytest.mark.parametrize(
    ("total", "searched", "reason"),
    [
        (0, False, "no hits"),
        (5, True, "within"),
        (21, False, "counted, not searched"),
        (27864, False, "counted, not searched"),
    ],
)
async def test_netlas_counts_first_and_searches_within_one_page(
    total: int, searched: bool, reason: str
) -> None:
    """Analyst 2026-11-21 ("Count, then search"): a broad pivot spends 1 request and no coin."""
    client = FakeClient("netlas", netlas_answers(total))
    t = build_transforms(CATALOG, {"netlas": client})["netlas.ip_responses"]
    out = await t.run(inp("ipv4", "8.8.8.8"))
    ops = [q.params["op"] for q in client.queries]
    assert ops == (["count", "search"] if searched else ["count"])
    assert client.queries[0].params["filters"] == [["ip", "8.8.8.8"]]
    if searched:
        assert client.queries[1].params["total"] == total
    subject = next(e for e in out.entities if e["type"] == "ipv4" and e["value"] == "8.8.8.8")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is searched and reason in stats["reason"] and stats["total"] == total
    assert any(e["value"] == "203.0.113.9" for e in out.entities) is searched


async def test_netlas_takes_sha256_bodies_and_server_tokens_only() -> None:
    client = FakeClient("netlas", netlas_answers(1))
    transforms = build_transforms(CATALOG, {"netlas": client})
    await transforms["netlas.body_hash_to_hosts"].run(inp("http_body_hash", "sha256:" + "a" * 64))
    assert client.queries[0].params["filters"] == [["http.body_sha256", "a" * 64]]
    await transforms["netlas.http_header_to_hosts"].run(inp("http_header", "Server: nginx/1.18"))
    assert client.queries[-2].params["filters"] == [["http.headers.server", "nginx/1.18"]]
    sent = len(client.queries)
    with pytest.raises(TransformPreconditionError, match="mmh3"):
        await transforms["netlas.body_hash_to_hosts"].run(inp("http_body_hash", "-1279555391"))
    with pytest.raises(TransformPreconditionError, match="Server"):
        await transforms["netlas.http_header_to_hosts"].run(inp("http_header", "X-Powered-By: PHP"))
    assert len(client.queries) == sent  # refused before any request


# --- ZoomEye (T2.23) ------------------------------------------------------------------------


def zoomeye_answers(total: int) -> Any:
    def answer(query: SourceQuery) -> SourceResult:
        subject = query.params["subject"]
        attrs = {"zoomeye_search": {"total": total}}
        host = {"type": "ipv4", "value": "203.0.113.9", "attributes": {}}
        hosts = [host] if total else []
        return SourceResult(entities=[*hosts, {**subject, "attributes": attrs}], relationships=[])

    return answer


@pytest.mark.parametrize(
    ("total", "ops", "kept", "reason"),
    [
        (0, ["probe"], False, "no hits"),
        (1, ["probe"], True, "within"),  # the probe already holds the one record
        (7, ["probe", "search"], True, "within"),
        (100, ["probe", "search"], True, "within"),  # the fan-out (analyst 2026-11-28)
        (101, ["probe"], False, "probed, not searched"),
        (28823, ["probe"], False, "probed, not searched"),
    ],
)
async def test_zoomeye_probes_first_and_searches_within_the_fanout(
    total: int, ops: list[str], kept: bool, reason: str
) -> None:
    """No free count on ZoomEye (live 2026-11-28): a broad pivot spends one point."""
    client = FakeClient("zoomeye", zoomeye_answers(total))
    t = build_transforms(CATALOG, {"zoomeye": client})["zoomeye.ip_services"]
    out = await t.run(inp("ipv4", "1.1.1.1"))
    assert [q.params["op"] for q in client.queries] == ops
    assert client.queries[0].params["filters"] == [["ip", "1.1.1.1", "eq"]]
    if "search" in ops:
        assert client.queries[1].params["total"] == total
    subject = next(e for e in out.entities if e["type"] == "ipv4" and e["value"] == "1.1.1.1")
    stats = subject["attributes"]["pivot_stats"]
    assert stats["expanded"] is kept and reason in stats["reason"] and stats["total"] == total
    assert any(e["value"] == "203.0.113.9" for e in out.entities) is kept


async def test_zoomeye_certificate_by_sha1_and_server_tokens_only() -> None:
    client = FakeClient("zoomeye", zoomeye_answers(1))
    known: dict[str, Mapping[str, Any]] = {"cert-1": {"sha1": SHA1}}

    async def lookup(entity_id: str) -> Mapping[str, Any] | None:
        return known.get(entity_id)

    transforms = build_transforms(CATALOG, {"zoomeye": client}, lookup)
    await transforms["zoomeye.cert_to_hosts"].run(inp("x509_certificate", SHA256, "cert-1"))
    assert client.queries[0].params["filters"] == [["ssl.cert.fingerprint", SHA1, "eq"]]
    await transforms["zoomeye.http_header_to_hosts"].run(inp("http_header", "Server: nginx/1.18"))
    assert client.queries[-1].params["filters"] == [["http.header.server", "nginx/1.18", "exact"]]
    await transforms["zoomeye.cert_issuer_cn_to_hosts"].run(inp("cert_cn", "Operator CA"))
    assert client.queries[-1].params["filters"] == [["ssl.cert.issuer.cn", "Operator CA", "exact"]]
    sent = len(client.queries)
    with pytest.raises(TransformPreconditionError, match="Server"):
        await transforms["zoomeye.http_header_to_hosts"].run(
            inp("http_header", "X-Powered-By: PHP")
        )
    with pytest.raises(TransformPreconditionError):
        await transforms["zoomeye.cert_to_hosts"].run(inp("x509_certificate", SHA256, "unknown"))
    assert len(client.queries) == sent  # refused before any request
