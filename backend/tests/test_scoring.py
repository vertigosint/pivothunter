"""T1.21 scoring v1: link strength, credibility, clusters, confidence rules (HR-06, HR-14)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from httpx import AsyncClient

from tests.conftest import login
from tests.test_runs import FakeSource, crtsh_result, seed, wire
from tia.config.settings import REPO_ROOT
from tia.engine.runs import execute_run
from tia.graph.store import _edge_timing, _merge_edge
from tia.graph.vocabulary import RelationshipType
from tia.scoring.config import default_scoring_settings, load_scoring_settings
from tia.scoring.engine import ScoreEdge, ScoreNode, assess_confidence, score_graph

NOW = datetime(2026, 10, 31, tzinfo=UTC)
SETTINGS = default_scoring_settings()
THRESHOLDS = {"shodan.cert_to_hosts": 50, "virustotal.ip_resolutions": 40}


def day(offset: int) -> datetime:
    return NOW - timedelta(days=offset)


def edge(
    eid: str,
    src: str,
    dst: str,
    *,
    rtype: str = "presents_certificate",
    prior: str | None = "high",
    sources: tuple[str, ...] = ("shodan",),
    transforms: tuple[str, ...] = ("shodan.cert_to_hosts",),
    first: datetime | None = None,
    last: datetime | None = None,
) -> ScoreEdge:
    return ScoreEdge(eid, rtype, src, dst, prior, sources, transforms, first, last)


def nodes(*ids: str, **kinds: str) -> list[ScoreNode]:
    return [ScoreNode(i, kinds.get(i, "ipv4")) for i in ids]


def test_shipped_configuration_is_valid() -> None:
    settings = load_scoring_settings(REPO_ROOT / "config")
    assert settings.sources.rating("shodan") == "B"
    assert settings.sources.rating("unknown-source") == "F"  # unrated: cannot be judged
    assert settings.sources.group("virustotal") == "virustotal"
    assert [lvl.level for lvl in settings.scoring.confidence.levels] == ["high", "moderate"]


@pytest.mark.parametrize(
    ("section", "patch"),
    [
        ("scoring", {"confidence": {"levels": [{"level": "high", "all": {"min_bogus": 1}}]}}),
        ("scoring", {"link_strength": {"bands": {"strong": 0.3, "medium": 0.5}}}),
        ("scoring", {"link_strength": {"noise": {"cdn": 1.5}}}),
        ("scoring", {"surprise": True}),
        ("sources", {"sources": {"shodan": {"reliability": "Z"}}}),
    ],
)
def test_invalid_configuration_fails_closed(
    tmp_path: Path, section: str, patch: dict[str, Any]
) -> None:
    for name in ("sources", "scoring"):
        raw = yaml.safe_load((REPO_ROOT / "config" / f"{name}.yaml").read_text(encoding="utf-8"))
        if name == section:
            for key, value in patch.items():
                if isinstance(value, dict) and isinstance(raw.get(key), dict):
                    raw[key] = {**raw[key], **value}
                else:
                    raw[key] = value
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid scoring configuration"):
        load_scoring_settings(tmp_path)


def test_cert_reuse_is_strong_and_forms_one_cluster() -> None:
    graph = score_graph(
        [*nodes("ip1", "ip2", "ip3"), ScoreNode("cert", "x509_certificate", seed=True)],
        [edge("e1", "ip1", "cert"), edge("e2", "ip2", "cert"), edge("e3", "ip3", "cert")],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    link = graph.links["e1"]
    assert link.band == "strong"
    assert link.strength == pytest.approx(0.9 * 0.9)  # high prior × single source group
    assert link.reliability == "B" and link.credibility == 2  # one B source, undated
    assert len(graph.clusters) == 1
    cluster = graph.clusters[0]
    assert cluster.id == "C1" and set(cluster.members) == {"ip1", "ip2", "ip3", "cert"}
    assert cluster.seeds == ("cert",)
    # One pivot family, one source group: corroboration is missing, so Low.
    assert cluster.confidence == "low"
    assert graph.cluster_of()["ip2"] == "C1"


def test_shared_hosting_fanout_breaks_the_link() -> None:
    domains = [f"d{i}" for i in range(60)]  # 60 domains on one IP: threshold 40
    graph = score_graph(
        [ScoreNode("ip", "ipv4"), *nodes(*domains, **dict.fromkeys(domains, "domain"))],
        [
            edge(
                f"e{i}",
                d,
                "ip",
                rtype="resolves_to",
                sources=("virustotal",),
                transforms=("virustotal.ip_resolutions",),
            )
            for i, d in enumerate(domains)
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    link = graph.links["e0"]
    assert link.fanout == 60 and link.factors["fanout"] == 0.25
    assert link.band == "weak" and any("fan-out 60" in n for n in link.notes)
    assert graph.clusters == []


def test_fanout_penalty_grows_towards_the_threshold() -> None:
    def factor(n: int) -> float:
        hosts = [f"h{i}" for i in range(n)]
        graph = score_graph(
            [ScoreNode("cert", "x509_certificate"), *nodes(*hosts)],
            [edge(f"e{i}", h, "cert") for i, h in enumerate(hosts)],
            SETTINGS,
            THRESHOLDS,
            NOW,
        )
        return graph.links["e0"].factors["fanout"]

    assert factor(10) == 1.0  # 20 % of 50: free
    assert 0.4 < factor(30) < 1.0
    assert factor(50) == pytest.approx(0.4)
    assert factor(51) == 0.25
    # A transform that expects a single result (threshold 1) is never penalised for it.
    single = score_graph(
        nodes("a", "b"),
        [edge("e", "a", "b", transforms=("crtsh.cert_fingerprint",))],
        SETTINGS,
        {"crtsh.cert_fingerprint": 1},
        NOW,
    )
    assert single.links["e"].factors["fanout"] == 1.0


def test_aggregated_total_counts_as_fanout() -> None:
    graph = score_graph(
        [
            ScoreNode("ip", "ipv4"),
            ScoreNode(
                "cert", "x509_certificate", pivot_transform="shodan.cert_to_hosts", pivot_total=900
            ),
        ],
        [edge("e", "ip", "cert")],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert graph.links["e"].fanout == 900 and graph.links["e"].band == "weak"


def test_noise_endpoint_and_generic_relationships_are_weak() -> None:
    graph = score_graph(
        [ScoreNode("ip", "ipv4", noise=("cdn",)), ScoreNode("d", "domain"), ScoreNode("as", "asn")],
        [
            edge("cdn", "d", "ip", rtype="resolves_to"),
            edge("asn", "d", "as", rtype="hosted_in_asn"),
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert graph.links["cdn"].factors["noise"] == 0.2 and graph.links["cdn"].band == "weak"
    assert "endpoint tagged cdn" in graph.links["cdn"].notes
    assert graph.links["asn"].factors["cap"] == 0.15 and graph.links["asn"].band == "weak"
    assert graph.clusters == []


def test_a_trait_counted_on_many_hosts_ties_nothing() -> None:
    """HR-14, analyst 2026-11-16 (HR-17 TraderTraitor): a header hash Shodan counts on 5.2M
    hosts tied two hosts into a cluster. Above `prevalence.count_above` it is weak like noise;
    at or under the threshold the count changes nothing."""
    tied = "shares_http_headers_fp"
    graph = score_graph(
        [
            *nodes("ip1", "ip2", "ip3", "ip4"),
            ScoreNode("generic", "http_headers_fp", host_count=5_171_743),
            ScoreNode("rare", "http_headers_fp", host_count=1000),
        ],
        [
            edge("g1", "ip1", "generic", rtype=tied),
            edge("g2", "ip2", "generic", rtype=tied),
            edge("r1", "ip3", "rare", rtype=tied),
            edge("r2", "ip4", "rare", rtype=tied),
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert graph.links["g1"].factors["noise"] == 0.05 and graph.links["g1"].band == "weak"
    assert "endpoint counted on 5171743 hosts" in graph.links["g1"].notes
    assert graph.links["r1"].factors["noise"] == 1.0 and graph.links["r1"].band == "strong"
    assert [sorted(c.members) for c in graph.clusters] == [["ip3", "ip4", "rare"]]


def test_the_prevalence_threshold_matches_the_noise_policy() -> None:
    policy = yaml.safe_load((REPO_ROOT / "config" / "noise" / "policy.yaml").read_text("utf-8"))
    prevalence = SETTINGS.scoring.link_strength.prevalence
    assert prevalence is not None
    assert prevalence.count_above == policy["prevalence"]["count_above"] == 1000
    assert SETTINGS.scoring.link_strength.noise["prevalent"] == prevalence.factor


def test_certificate_tokens_count_as_one_pivot_family() -> None:
    """#56 (analyst 2026-11-16): mkcert writes one user@machine in the issuer CN and OU, so the
    token links of a certificate are one family, never two or three."""
    confidence = SETTINGS.scoring.confidence
    families = {
        confidence.family(t.value)
        for t in (
            RelationshipType.SHARES_CERT_CN,
            RelationshipType.SHARES_CERT_OU,
            RelationshipType.SHARES_CERT_ORG,
        )
    }
    assert families == {"cert_token"}
    assert confidence.family(RelationshipType.PRESENTS_CERTIFICATE.value) == "certificate"


def test_certificates_found_by_name_search_do_not_cluster() -> None:
    """Analyst batch #15 (2026-11-10): the crt.sh certificates of one domain are no star."""
    certs = [ScoreNode(f"c{i}", "x509_certificate") for i in range(3)]
    by_name = [
        edge(
            f"n{i}",
            "d",
            f"c{i}",
            rtype=RelationshipType.CERT_SAN_CONTAINS.value,
            # high: a single-source medium link is no longer strong (F-019), and this test is
            # about clustering, not about the band
            prior="high",
            sources=("crtsh",),
            transforms=("crtsh.domain_to_certs",),
        )
        for i in range(3)
    ]
    graph = score_graph(
        [ScoreNode("d", "domain", seed=True), *certs], by_name, SETTINGS, THRESHOLDS, NOW
    )
    assert graph.links["n0"].band == "strong"  # still scored and shown
    assert graph.clusters == []

    # The same certificate found again by an exact pivot still clusters with its hosts.
    exact = [edge("h1", "ip1", "c0"), edge("h2", "ip2", "c0")]
    graph = score_graph(
        [ScoreNode("d", "domain", seed=True), *certs, *nodes("ip1", "ip2")],
        [*by_name, *exact],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert [set(c.members) for c in graph.clusters] == [{"ip1", "ip2", "c0"}]


def test_aggregate_cluster_nodes_never_join_a_cluster() -> None:
    graph = score_graph(
        [ScoreNode("d", "domain"), ScoreNode("agg", "cluster")],
        [edge("e", "d", "agg", rtype="member_of_cluster", prior="high")],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert graph.clusters == []


def test_temporal_gap_weakens_co_hosting_years_apart() -> None:
    graph = score_graph(
        [ScoreNode("ip", "ipv4"), *nodes("d1", "d2", d1="domain", d2="domain")],
        [
            edge("old", "d1", "ip", rtype="resolves_to", first=day(1500), last=day(1400)),
            edge("new", "d2", "ip", rtype="resolves_to", first=day(20), last=day(1)),
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    old, new = graph.links["old"], graph.links["new"]
    assert old.factors["temporal"] == new.factors["temporal"] == 0.3  # floor
    assert any("days apart" in n for n in old.notes)
    assert graph.clusters == []
    # Stale and single-source: credibility drops one level (2 -> 3).
    assert new.credibility == 2 and old.credibility == 3


def test_overlapping_windows_and_undated_links_are_not_penalised() -> None:
    graph = score_graph(
        [ScoreNode("ip", "ipv4"), *nodes("d1", "d2", "d3", d1="domain", d2="domain", d3="domain")],
        [
            edge("a", "d1", "ip", rtype="resolves_to", first=day(100), last=day(10)),
            edge("b", "d2", "ip", rtype="resolves_to", first=day(150), last=day(120)),  # 20 d gap
            edge("c", "d3", "ip", rtype="resolves_to"),  # undated
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert {graph.links[k].factors["temporal"] for k in "abc"} == {1.0}


def test_credibility_from_corroboration_and_reliability() -> None:
    graph = score_graph(
        nodes("a", "b", "c", "d", "e", "f", "g", "h"),
        [
            edge("two_b", "a", "b", sources=("shodan", "censys")),
            edge("two_c", "c", "d", sources=("virustotal", "urlscan")),
            edge("one_c", "e", "f", sources=("virustotal",)),
            edge("unrated", "g", "h", sources=("mystery",)),
        ],
        SETTINGS,
        THRESHOLDS,
        NOW,
    )
    assert graph.links["two_b"].credibility == 1
    assert graph.links["two_b"].factors["corroboration"] == 1.0
    assert graph.links["two_c"].credibility == 2 and graph.links["two_c"].reliability == "C"
    assert graph.links["one_c"].credibility == 3
    assert graph.links["unrated"].credibility == 6 and graph.links["unrated"].reliability == "F"


def test_high_confidence_needs_every_rule() -> None:
    hosts = ["h1", "h2", "h3"]
    cluster_nodes = [ScoreNode("cert", "x509_certificate"), ScoreNode("fav", "favicon_mmh3")]
    edges = [
        edge(f"c{i}", h, "cert", sources=("shodan", "censys"), first=day(30), last=day(1))
        for i, h in enumerate(hosts)
    ] + [
        edge(
            f"f{i}",
            h,
            "fav",
            rtype="shares_favicon_mmh3",
            sources=("shodan",),
            first=day(20),
            last=day(2),
        )
        for i, h in enumerate(hosts)
    ]
    graph = score_graph([*nodes(*hosts), *cluster_nodes], edges, SETTINGS, THRESHOLDS, NOW)
    [cluster] = graph.clusters
    assert cluster.metrics["strong_links"] == 6
    assert cluster.metrics["pivot_families"] == 2
    assert cluster.metrics["source_groups"] == 2
    assert cluster.metrics["temporal_coherence"] == 1.0
    assert cluster.metrics["reliability"] == "B"
    assert cluster.confidence == "high"
    assert cluster.trace[0] == {**cluster.trace[0], "level": "high", "met": True}

    # The same cluster with one member tagged as noise misses High, and the trace says why.
    noisy = [ScoreNode("h1", "ipv4", noise=("cloud",)), *nodes("h2", "h3"), *cluster_nodes]
    graph = score_graph(noisy, edges, SETTINGS, THRESHOLDS, NOW)
    [cluster] = graph.clusters
    assert cluster.confidence == "moderate"
    failed = [c for c in cluster.trace[0]["all"] if not c["ok"]]
    assert failed == [{"condition": "max_noise_members", "required": 0, "actual": 1, "ok": False}]


def test_confidence_rules_trace_and_missing_metrics() -> None:
    level, trace = assess_confidence(
        {
            "strong_links": 2,
            "medium_links": 0,
            "pivot_families": 1,
            "source_groups": 1,
            "noise_members": 0,
            "temporal_coherence": None,
            "reliability": "B",
        },
        SETTINGS,
    )
    assert level == "low"  # two strong links, but no corroboration of any kind
    assert [t["level"] for t in trace] == ["high", "moderate"]
    high = {c["condition"]: c for c in trace[0]["all"]}
    assert high["min_temporal_coherence"]["ok"] is False  # no dated link: not consistent


def test_cluster_numbering_is_deterministic() -> None:
    graph_nodes = [
        ScoreNode("a", "ipv4"),
        ScoreNode("b", "ipv4"),
        ScoreNode("x", "ipv4"),
        ScoreNode("y", "ipv4"),
        ScoreNode("z", "ipv4"),
    ]
    edges = [edge("ab", "a", "b"), edge("xy", "x", "y"), edge("yz", "y", "z")]
    first = score_graph(graph_nodes, edges, SETTINGS, THRESHOLDS, NOW)
    second = score_graph(graph_nodes, list(reversed(edges)), SETTINGS, THRESHOLDS, NOW)
    assert [c.members for c in first.clusters] == [("x", "y", "z"), ("a", "b")]
    assert [c.as_dict() for c in first.clusters] == [c.as_dict() for c in second.clusters]


def test_edge_timing_records_whether_the_source_dated_it() -> None:
    now = NOW
    observed = _edge_timing({}, now, "high")
    dated = _edge_timing({"last_seen": "2025-01-01T00:00:00Z"}, now, "high")
    assert observed["timing"] == "observed" and dated["timing"] == "source"
    # Merging a retrieval-time-only observation never widens a source-dated window.
    merged = _merge_edge(dated, observed)
    assert merged["timing"] == "source" and merged["last_seen"].startswith("2025-01-01")
    assert _merge_edge(observed, dated)["last_seen"].startswith("2025-01-01")


async def test_graph_api_returns_scores_and_clusters(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    deps, _ = wire(app, factory, {"crtsh": FakeSource("crtsh", crtsh_result())})
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    run = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": entity_id, "transform_id": "crtsh.domain_to_certs"},
        headers=h,
    )
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    graph = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()
    for rel in graph["relationships"]:
        score = rel["score"]
        assert 0 < score["strength"] <= 1 and score["band"] in {"strong", "medium", "weak"}
        assert score["reliability"] == "B" and score["source_groups"] == ["crtsh"]
        assert set(score["factors"]) == {
            "prior",
            "cap",
            "fanout",
            "noise",
            "temporal",
            "corroboration",
        }
    members = {m for c in graph["clusters"] for m in c["members"]}
    assert {e["id"] for e in graph["entities"] if e["cluster"]} == members
    for cluster in graph["clusters"]:
        assert cluster["confidence"] in {"low", "moderate", "high"}
        assert cluster["trace"] and cluster["id"].startswith("C")

    prov = (await client.get(f"/api/v1/cases/{case_id}/entities/{entity_id}/provenance")).json()
    ratings = {o["source"]: o["reliability"] for o in prov["observations"]}
    assert ratings.get("crtsh", "B") == "B"


# --- code review F-019 (analyst 2026-11-22, option A) ----------------------------------------


def test_a_single_source_medium_link_is_not_strong() -> None:
    one = [edge("m", "ip1", "c", prior="medium", transforms=("shodan.cert_issuer_cn_to_hosts",))]
    graph = score_graph(
        [*nodes("ip1"), ScoreNode("c", "x509_certificate")], one, SETTINGS, THRESHOLDS, NOW
    )
    assert graph.links["m"].strength >= SETTINGS.scoring.link_strength.bands.strong
    assert graph.links["m"].band == "medium"
    # corroborated by a second independent source group, the same link is strong
    two = [edge("m", "ip1", "c", prior="medium", sources=("shodan", "crtsh"))]
    graph = score_graph(
        [*nodes("ip1"), ScoreNode("c", "x509_certificate")], two, SETTINGS, THRESHOLDS, NOW
    )
    assert graph.links["m"].band == "strong"
    # a high prior stays strong alone
    high = [edge("h", "ip1", "c", prior="high")]
    graph = score_graph(
        [*nodes("ip1"), ScoreNode("c", "x509_certificate")], high, SETTINGS, THRESHOLDS, NOW
    )
    assert graph.links["h"].band == "strong"


def test_moderate_needs_two_strong_links_from_two_families() -> None:
    metrics = {
        "strong_links": 1,
        "medium_links": 5,
        "pivot_families": 1,
        "source_groups": 2,
        "noise_members": 0,
        "temporal_coherence": None,
        "reliability": "B",
        "size": 3,
    }
    assert assess_confidence(metrics, SETTINGS)[0] == "low"
    assert assess_confidence({**metrics, "strong_links": 2}, SETTINGS)[0] == "low"
    two_families = {**metrics, "strong_links": 2, "pivot_families": 2}
    assert assess_confidence(two_families, SETTINGS)[0] == "moderate"


def test_levels_are_evaluated_from_high_down_whatever_the_file_order() -> None:
    confidence = SETTINGS.scoring.confidence
    reordered = confidence.model_copy(update={"levels": list(reversed(confidence.levels))})
    scoring = SETTINGS.scoring.model_copy(update={"confidence": reordered})
    settings = SETTINGS.model_copy(update={"scoring": scoring})
    metrics = {
        "strong_links": 3,
        "medium_links": 0,
        "pivot_families": 2,
        "source_groups": 2,
        "noise_members": 0,
        "temporal_coherence": 1.0,
        "reliability": "B",
        "size": 4,
    }
    assert assess_confidence(metrics, SETTINGS)[0] == "high"
    assert assess_confidence(metrics, settings)[0] == "high"


def test_a_query_link_takes_the_prior_of_its_fields_transform() -> None:
    from tia.contracts.transforms import TransformOutput
    from tia.engine.steps import query_priors
    from tia.engine.transforms.catalog import load_transform_specs

    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    output = TransformOutput(
        entities=[
            {"type": "ipv4", "value": "203.0.113.5"},
            {"type": "jarm", "value": "2" * 62},
            {"type": "favicon_mmh3", "value": "123"},
            {"type": "asn", "value": "AS1"},
        ],
        relationships=[
            {"type": "shares_jarm", "src": "203.0.113.5", "dst": "2" * 62, "attributes": {}},
            {"type": "shares_favicon", "src": "203.0.113.5", "dst": "123"},
            {"type": "hosted_in_asn", "src": "203.0.113.5", "dst": "AS1", "attributes": {}},
        ],
    )
    query_priors(output, "shodan", specs)
    strengths = [r["attributes"]["strength"] for r in output.relationships]
    jarm = specs["shodan.jarm_to_hosts"].pivot_strength_prior
    favicon = specs["shodan.favicon_to_hosts"].pivot_strength_prior
    assert strengths == [jarm, favicon, "medium"]  # no transform pivots on an ASN: medium
