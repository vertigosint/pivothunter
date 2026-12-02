"""Noise filters (T1.13): noisy pivots are tagged, blocked or aggregated, never expanded."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from tia.contracts.sources import SourceQuery, SourceResult
from tia.engine.noise.filter import (
    NoiseFilter,
    NoiseIndicators,
    NoisePolicy,
    RangeIndex,
    load_noise_filter,
)
from tia.engine.noise.sync import PROVIDERS, sync_ranges
from tia.engine.pivot import execute_pivot
from tia.engine.transforms.runtime import build_transforms
from tia.gateway.sources.crtsh.normalise import normalise_crtsh
from tia.gateway.sources.shodan.normalise import normalise_host

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
CATALOG = REPO_ROOT / "catalog" / "transforms"


def repo_noise() -> NoiseFilter:
    return load_noise_filter(REPO_ROOT / "config" / "noise")


class FixtureClient:
    def __init__(self, name: str, result: SourceResult) -> None:
        self.name, self.enabled, self.calls = name, True, 0
        self._result = result

    async def fetch(self, query: SourceQuery) -> SourceResult:
        self.calls += 1
        return self._result.model_copy(deep=True)


def entity(etype: str, value: str, **attrs: Any) -> dict[str, Any]:
    return {"type": etype, "value": value, "attributes": attrs}


# --- classification on the committed lists ------------------------------------------------


@pytest.mark.parametrize(
    ("etype", "value", "category"),
    [
        ("ipv4", "104.16.0.1", "cdn"),  # Cloudflare
        ("ipv4", "8.8.8.8", "cdn"),  # Google services
        ("ipv6", "2606:4700::1", "cdn"),  # Cloudflare v6
        ("nameserver", "ns1.sedoparking.com", "parking"),
        ("domain", "evil.duckdns.org", "shared_parent"),
        ("domain", "duckdns.org", "shared_parent"),
    ],
)
def test_repo_lists_classify_known_noise(etype: str, value: str, category: str) -> None:
    tags = repo_noise().classify(entity(etype, value))
    assert category in {t.category for t in tags}


@pytest.mark.parametrize(
    ("etype", "value"),
    [
        ("ipv4", "198.51.100.7"),
        ("domain", "notduckdns.org"),  # suffix match is per label, not per character
        ("domain", "duckdns.org.evil.example"),
        ("nameserver", "ns1.example.net"),
        ("ipv4", "not-an-ip"),
    ],
)
def test_no_false_positive(etype: str, value: str) -> None:
    assert repo_noise().classify(entity(etype, value)) == []


def test_ranges_are_synced_and_cover_every_provider() -> None:
    files = {p.stem for p in (REPO_ROOT / "config" / "noise" / "ranges").glob("*.txt")}
    assert files == {p.name for p in PROVIDERS}
    assert len(repo_noise().ranges) > 1000


def test_default_cert_compares_untrusted_cn_as_data() -> None:
    noise = repo_noise()
    fake = entity(
        "x509_certificate",
        "a" * 64,
        untrusted={"subject_cn": "Kubernetes Ingress Controller Fake Certificate"},
    )
    assert [t.category for t in noise.classify(fake)] == ["default_cert"]
    assert noise.blocked("shodan.cert_to_hosts", fake)


def test_nested_ranges_report_every_match() -> None:
    import ipaddress

    index = RangeIndex()
    index.add(ipaddress.ip_network("10.0.0.0/8"), "cloud", "big")
    index.add(ipaddress.ip_network("10.1.2.0/24"), "cdn", "small")
    assert set(index.lookup("10.1.2.3")) == {("cloud", "big"), ("cdn", "small")}
    assert index.lookup("10.9.9.9") == [("cloud", "big")]
    assert index.lookup("11.0.0.1") == []


# --- "done when": noisy pivots are not expanded --------------------------------------------


async def test_blocked_pivot_never_calls_the_source() -> None:
    rdap = FixtureClient("rdap", SourceResult(entities=[], relationships=[]))
    t = build_transforms(CATALOG, {"rdap": rdap})["rdap.domain_registration"]
    outcome = await execute_pivot(t, entity("domain", "evil.duckdns.org"), "e1", repo_noise())
    assert outcome.skipped and "shared_parent" in (outcome.skipped_reason or "")
    assert rdap.calls == 0 and outcome.output.entities == [] and not outcome.expanded


async def test_crtsh_fanout_from_fixture_becomes_a_cluster() -> None:
    rows = json.loads((FIXTURES / "crtsh_example_com.json").read_text(encoding="utf-8"))
    entities, relationships = normalise_crtsh(rows, "example.com")
    client = FixtureClient("crtsh", SourceResult(entities=entities, relationships=relationships))
    t = build_transforms(CATALOG, {"crtsh": client})["crtsh.domain_to_certs"]
    certs = sum(1 for e in entities if e["type"] == "x509_certificate")
    assert certs > 3
    tight = t.spec.model_copy(update={"fanout_threshold": 3})
    t.spec = tight
    outcome = await execute_pivot(t, entity("domain", "example.com"), "e1", repo_noise())
    clusters = [e for e in outcome.output.entities if e["type"] == "cluster"]
    cert_cluster = next(c for c in clusters if c["attributes"]["member_type"] == "x509_certificate")
    assert (
        cert_cluster["attributes"]["count"] == certs and not cert_cluster["attributes"]["expanded"]
    )
    assert len(cert_cluster["attributes"]["sample"]) <= 10
    assert not any(e["type"] == "x509_certificate" for e in outcome.output.entities)
    assert not outcome.expanded and "x509_certificate" in outcome.aggregated_types
    # no dangling edge towards a collapsed member
    kept = {e["value"] for e in outcome.output.entities}
    assert all(r["src"] in kept and r["dst"] in kept for r in outcome.output.relationships)


def _with_public_dns(tmp_path: Path) -> NoiseFilter:
    """The repository's noise config and list choice, with MISP's public-dns-v4 served by the
    live feed from its cache (here the verbatim fixture subset: tests never read GitHub)."""
    from tia.engine.noise.warninglist_feed import WarningListFeed
    from tia.engine.noise.warninglists import load_config

    commit = "922dbb3e33f078a1b646eff702e7f77e76734b29"
    cache = tmp_path / "cache"
    (cache / commit).mkdir(parents=True)
    (cache / commit / "public-dns-v4.json").write_bytes(
        (FIXTURES / "warninglists" / "public-dns-v4.json").read_bytes()
    )
    (cache / "state.json").write_text(json.dumps({"commit": commit}), encoding="utf-8")
    noise_dir = REPO_ROOT / "config" / "noise"
    feed = WarningListFeed(config=load_config(noise_dir), cache_dir=cache)
    feed.load_cache()
    return load_noise_filter(noise_dir, feed)


async def test_shodan_host_fixture_is_tagged_cdn(tmp_path: Path) -> None:
    host = json.loads((FIXTURES / "shodan" / "host_8.8.8.8.json").read_text(encoding="utf-8"))
    entities, relationships = normalise_host(host)
    client = FixtureClient("shodan", SourceResult(entities=entities, relationships=relationships))
    t = build_transforms(CATALOG, {"shodan": client})["shodan.ip_host"]
    noise = _with_public_dns(tmp_path)
    # T1.46: 8.8.8.8 is on MISP's public-dns-v4 list (pinned to block): no pivot runs from it...
    blocked = await execute_pivot(t, entity("ipv4", "8.8.8.8"), "e1", noise)
    assert blocked.skipped and "warninglist" in str(blocked.skipped_reason)
    # ...unless the analyst lifts that block (ADR-0014); the CDN tag is still computed.
    lift = {"warninglist_override": {"reason": "test"}}
    outcome = await execute_pivot(t, entity("ipv4", "8.8.8.8", **lift), "e1", noise)
    ip = next(e for e in outcome.output.entities if e["value"] == "8.8.8.8")
    assert {n["category"] for n in ip["attributes"]["noise"]} == {"cdn", "warninglist"}
    assert outcome.expanded  # a host lookup is not a fan-out: fingerprints stay visible


def test_stored_noise_tags_also_block() -> None:
    noise = repo_noise()
    tagged = entity(
        "jarm", "2" * 62, noise=[{"category": "sinkhole", "provider": "x", "reason": "r"}]
    )
    assert noise.blocked("shodan.jarm_to_hosts", tagged)


def test_policy_must_define_every_category() -> None:
    with pytest.raises(ValueError, match="misses categories"):
        NoiseFilter(NoisePolicy(categories={}), NoiseIndicators())


# --- range sync ---------------------------------------------------------------------------

FEEDS = {
    "https://www.cloudflare.com/ips-v4": b"173.245.48.0/20\n<script>\n",
    "https://www.cloudflare.com/ips-v6": b"2400:cb00::/32\n",
    "https://api.fastly.com/public-ip-list": json.dumps(
        {"addresses": ["23.235.32.0/20", "bogus"], "ipv6_addresses": ["2a04:4e40::/32"]}
    ).encode(),
    "https://ip-ranges.amazonaws.com/ip-ranges.json": json.dumps(
        {
            "prefixes": [
                {"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
                {"ip_prefix": "3.5.140.0/22", "service": "EC2"},
            ],
            "ipv6_prefixes": [{"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT"}],
        }
    ).encode(),
    "https://www.gstatic.com/ipranges/goog.json": json.dumps(
        {"prefixes": [{"ipv4Prefix": "8.8.8.0/24"}, {"ipv4Prefix": "34.0.0.0/15"}]}
    ).encode(),
    "https://www.gstatic.com/ipranges/cloud.json": json.dumps(
        {"prefixes": [{"ipv4Prefix": "34.0.0.0/15"}]}
    ).encode(),
}


async def test_sync_parses_feeds_and_writes_reviewable_files(tmp_path: Path) -> None:
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=FEEDS[str(r.url)]))
    )
    counts = await sync_ranges(tmp_path, http=http)
    assert counts == {
        "cloudflare": 2,
        "fastly": 2,
        "aws_cloudfront": 2,
        "google_services": 1,
        "aws_ec2": 1,
        "gcp": 1,
    }
    google = (tmp_path / "google_services.txt").read_text(encoding="utf-8")
    assert "8.8.8.0/24" in google and "34.0.0.0/15" not in google  # cloud.json subtracted
    assert "<script>" not in (tmp_path / "cloudflare.txt").read_text(encoding="utf-8")
    assert google.startswith("# provider: google_services\n# category: cdn\n")


async def test_sync_writes_nothing_if_a_feed_fails(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "fastly" in str(request.url):
            return httpx.Response(503)
        return httpx.Response(200, content=FEEDS[str(request.url)])

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(httpx.HTTPStatusError):
        await sync_ranges(tmp_path, http=http)
    assert list(tmp_path.iterdir()) == []


# --- T2.18.d: prevalence tag from the free count ----------------------------------------------


def _token_output(etype: str, value: str, total: int | None) -> Any:
    from tia.contracts.transforms import TransformOutput

    stats = (
        {"transform_id": "shodan.cert_cn_to_hosts", "total": total} if total is not None else None
    )
    attrs = {"pivot_stats": stats} if stats else {}
    return TransformOutput(
        entities=[{"type": etype, "value": value, "attributes": attrs}], relationships=[]
    )


def test_prevalent_tag_when_free_count_exceeds_threshold() -> None:
    noise = repo_noise()
    assert noise.policy.prevalence.count_above == 1000  # (ANALYST TUNING, HR-29)
    out = noise.apply_prevalence(
        _token_output("cert_cn", "WIN-ABC", 5000), input_entity=entity("cert_cn", "WIN-ABC")
    )
    tags = out.entities[0]["attributes"]["noise"]
    assert any(t["category"] == "prevalent" for t in tags)
    assert "5000" in next(t["reason"] for t in tags if t["category"] == "prevalent")
    # once tagged, the token pivots are blocked (the digest stops offering them)
    for tid in (
        "shodan.cert_cn_to_hosts",
        "shodan.cert_org_to_hosts",
        "shodan.banner_hash_to_hosts",
        "shodan.http_header_to_hosts",
    ):
        assert noise.blocked(tid, out.entities[0]) is not None


def test_prevalent_tag_not_applied_below_threshold_or_for_other_types() -> None:
    noise = repo_noise()
    for etype, total in (
        ("cert_cn", 1000),
        ("cert_org", 999),
        ("banner_hash", None),
        ("ipv4", 9999),
    ):
        out = noise.apply_prevalence(
            _token_output(etype, "x", total), input_entity=entity(etype, "x")
        )
        tags = out.entities[0]["attributes"].get("noise") or []
        assert not any(t.get("category") == "prevalent" for t in tags), (etype, total)


def test_prevalent_tag_is_idempotent() -> None:
    noise = repo_noise()
    out = noise.apply_prevalence(
        _token_output("http_header", "Server: nginx", 60_000_000),
        input_entity=entity("http_header", "Server: nginx"),
    )
    out2 = noise.apply_prevalence(out, input_entity=entity("http_header", "Server: nginx"))
    tags = out2.entities[0]["attributes"]["noise"]
    assert sum(t["category"] == "prevalent" for t in tags) == 1


# --- HR-17 (2026-11-11): a hostname shared by thousands of hosts --------------------------


def _domain_output(value: str, hosts: Any) -> Any:
    from tia.contracts.transforms import TransformOutput

    attrs = {} if hosts is None else {"shodan_hostname_hosts": hosts}
    return TransformOutput(
        entities=[
            {"type": "domain", "value": value, "attributes": attrs},
            {"type": "ipv4", "value": "198.51.100.7", "attributes": {"shodan_hostname_hosts": 9}},
        ],
        relationships=[],
    )


@pytest.mark.parametrize(
    ("hosts", "tagged"),
    [(23789, True), (1001, True), (1000, False), (0, False), (None, False), (True, False)],
)
def test_a_hostname_of_thousands_of_hosts_is_a_hosters_namespace(hosts: Any, tagged: bool) -> None:
    noise = repo_noise()
    out = noise.apply_shared_hostnames(_domain_output("dedicated.example.net", hosts))
    domain = out.entities[0]
    tags = (domain["attributes"].get("noise") or []) if domain.get("attributes") else []
    assert any(t["category"] == "shared_hostname" for t in tags) is tagged
    assert "noise" not in out.entities[1]["attributes"]  # only domains
    if tagged:
        # Every pivot from it would map the hoster: all are blocked.
        for tid in (
            "crtsh.domain_to_certs",
            "shodan.domain_dns_records",
            "rdap.domain_registration",
        ):
            assert noise.blocked(tid, domain) is not None
        again = noise.apply_shared_hostnames(out)
        assert (
            sum(
                t["category"] == "shared_hostname" for t in again.entities[0]["attributes"]["noise"]
            )
            == 1
        )


@pytest.mark.parametrize(
    ("category", "inputs"),
    [
        ("public_ca", {"cert_cn", "cert_org", "cert_ou"}),
        ("prevalent", {"cert_cn", "cert_org", "cert_ou", "banner_hash", "http_header"}),
        ("default_cert", {"x509_certificate"}),
        ("default_content", {"favicon_mmh3", "http_body_hash"}),
    ],
)
def test_every_plannable_search_on_a_noisy_trait_is_blocked(
    category: str, inputs: set[str]
) -> None:
    """T2.21: the blocks list transform ids, so a new engine's search on the same trait must be
    added too (the Modat ones were missing until this test). Covers every search the agent may
    plan; analyst-only ones (`planner: never`) are left to the analyst."""
    from fnmatch import fnmatch

    from tia.engine.transforms.catalog import load_transform_specs

    patterns = repo_noise().policy.categories[category].block
    missing = sorted(
        spec.id
        for spec in load_transform_specs(CATALOG).values()
        if spec.filter
        and spec.input.value in inputs
        and spec.planner_policy != "never"
        and not any(fnmatch(spec.id, p) for p in patterns)
    )
    assert missing == [], f"{category} does not block {missing}"
