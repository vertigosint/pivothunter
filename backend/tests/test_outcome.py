"""Run outcome statement (T1.30): clusters + a candidate hunting rule per tool."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import login
from tests.test_hunt_agent import JARM, SHA1, SHA256, add_cluster
from tests.test_runs import seed
from tia.db.models import Entity, RelationshipRow
from tia.engine.outcome import MAX_TRAITS, build_outcome, rate_breadth, shared_traits, tool_rule
from tia.engine.query import render
from tia.feedback.corrections import Corrections
from tia.gateway.sources.fofa import syntax as fofa
from tia.gateway.sources.virustotal import intel_syntax as vt
from tia.graph.vocabulary import EntityType, RelationshipType
from tia.scoring.engine import ClusterScore

CASE = uuid.uuid4()
NOW = dt.datetime(2026, 11, 10, 12, tzinfo=dt.UTC)
CLEARED = {"token_check": {"v": 2, "kind": "token"}}
CN = "mkcert ub@ub-Standard-PC"


def ent(etype: str, value: str, attrs: dict[str, Any] | None = None, **kw: Any) -> Entity:
    return Entity(
        id=uuid.uuid4(),
        case_id=CASE,
        type=etype,
        value=value,
        normalised_value=value.lower(),
        attributes=attrs or {},
        created_at=kw.get("created_at", NOW),
    )


def rel(src: Entity, dst: Entity, rtype: str = RelationshipType.SHARES_JARM.value) -> Any:
    return RelationshipRow(
        id=uuid.uuid4(), case_id=CASE, type=rtype, src_entity_id=src.id, dst_entity_id=dst.id
    )


def cluster(*members: Entity) -> ClusterScore:
    ids = tuple(str(m.id) for m in members)
    return ClusterScore("C1", "k", ids, (), (), {}, "moderate")


def world() -> tuple[list[Entity], list[Any], ClusterScore, dict[uuid.UUID, frozenset[str]]]:
    """Two hosts sharing a banner hash, an issuer CN token, a JARM and a certificate."""
    h1, h2 = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    banner = ent(EntityType.BANNER_HASH.value, "-1234567")
    cn = ent(EntityType.CERT_CN.value, CN, CLEARED)
    jarm = ent(EntityType.JARM.value, JARM)
    cert = ent(EntityType.X509_CERTIFICATE.value, SHA256, {"sha1": SHA1})
    traits = [banner, cn, jarm, cert]
    rels = [rel(h, t) for h in (h1, h2) for t in traits]
    return [h1, h2, *traits], rels, cluster(h1, h2, cert), {cn.id: frozenset({"issuer"})}


def rules_by_tool(rules: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["tool"]: r for r in rules}


def test_each_tool_gets_its_rule_from_the_shared_traits() -> None:
    # A subject CN is not distinctive: the rule ANDs the most durable traits.
    entities, rels, c1, _ = world()
    outcome = build_outcome(entities, rels, [c1], {})
    [only] = outcome["clusters"]
    assert only["hosts"] == 2 and only["confidence"] == "moderate"
    # Most durable first; the exact certificate last.
    assert [t["type"] for t in only["traits"]] == [
        "banner_hash",
        "cert_cn",
        "jarm",
        "x509_certificate",
    ]
    rules = rules_by_tool(only["rules"])

    assert rules["shodan"]["query"] == f'hash:-1234567 ssl.cert.subject.cn:"{CN}" ssl.jarm:{JARM}'
    assert rules["shodan"]["coverage"] == "full"
    # T2.25.e: Censys's rule is the Athar selection converted, so its verified JARM field
    # (`host.services.jarm.fingerprint`, which the old Censys mapper never used) takes the
    # banner hash's place; the full-text CN cannot share one service with the other fields:
    # the converter says so (superset).
    assert rules["censys"]["query"] == (
        f'"{CN}" and host.services.jarm.fingerprint: "{JARM}"'
        f' and host.services.cert.fingerprint_sha256: "{SHA256}"'
    )
    assert rules["censys"]["fidelity"] == "superset"
    assert "two services" in rules["censys"]["note"]
    assert rules["fofa"]["query"] == f'cert="{CN}" && jarm="{JARM}"'
    assert rules["fofa"]["coverage"] == "partial" and rules["fofa"]["missing"] == ["banner_hash"]
    assert rules["virustotal"]["query"] == (
        f'entity:ip ssl_subject:"{CN}" jarm:{JARM} ssl_thumbprint:{SHA1}'
    )
    assert rules["urlscan"]["query"] is None and rules["urlscan"]["coverage"] == "none"
    assert "not server fingerprints" in rules["urlscan"]["note"]
    assert all(len(r["clauses"]) <= MAX_TRAITS for r in only["rules"])


def test_a_wrong_field_on_an_athar_engine_lets_the_next_trait_in() -> None:
    # T2.25.e: the analyst's wrong-field correction (T1.35) keys on the engine field the Athar
    # converter renders; the trait leaves that engine's selection and the next one fills in.
    entities, rels, c1, _ = world()
    wrong = Corrections(
        blocked_fields=frozenset({("censys", "host.services.jarm.fingerprint", "jarm")})
    )
    [only] = build_outcome(entities, rels, [c1], {}, None, wrong)["clusters"]
    censys = rules_by_tool(only["rules"])["censys"]
    assert censys["query"] == f'"{CN}" and host.services.cert.fingerprint_sha256: "{SHA256}"'
    assert "jarm" in censys["missing"]
    # other engines keep their JARM
    assert f"ssl.jarm:{JARM}" in rules_by_tool(only["rules"])["shodan"]["query"]


def test_a_one_service_rule_re_renders_from_its_clauses() -> None:
    # What a saved signature runs: the clauses and `same_service` give back the query shown.
    entities, rels, c1, _ = world()
    [only] = build_outcome(entities, rels, [c1], {})["clusters"]
    modat = rules_by_tool(only["rules"])["modat"]
    assert modat["same_service"] is True and modat["query"].startswith("same_service(")
    triples = [
        (c["field"], c["values"] if "values" in c else c["value"], c["op"])
        for c in modat["clauses"]
    ]
    assert render(triples, "modat", same_service=True) == modat["query"]
    assert rules_by_tool(only["rules"])["shodan"]["same_service"] is False


def test_a_private_issuer_cn_leads_and_makes_the_rule_alone() -> None:
    # HR-17 feedback (TraderTraitor, 2026-11-11): the issuer CN of a private CA names the
    # operator's machine; ANDing a JARM or a hash to it would only lose hosts.
    entities, rels, c1, roles = world()
    [only] = build_outcome(entities, rels, [c1], roles)["clusters"]
    assert [t["type"] for t in only["traits"]][0] == "cert_cn"
    rules = rules_by_tool(only["rules"])
    assert rules["shodan"]["query"] == f'ssl.cert.issuer.cn:"{CN}"'
    assert rules["shodan"]["coverage"] == "full" and rules["shodan"]["missing"] == []
    assert rules["censys"]["query"] == f'"{CN}"'
    assert rules["fofa"]["query"] == f'cert.issuer.cn="{CN}"'
    assert rules["virustotal"]["query"] == f'entity:ip ssl_issuer:"{CN}"'
    assert rules["urlscan"]["query"] is None


def test_an_issuer_cn_behind_a_certificate_counts_for_its_host() -> None:
    # The real graph links host -> certificate -> issuer CN; the CN sits on one host only.
    seed, other = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    jarm = ent(EntityType.JARM.value, JARM)
    cert = ent(EntityType.X509_CERTIFICATE.value, SHA256)
    cn = ent(EntityType.CERT_CN.value, CN, CLEARED)
    public = ent(EntityType.CERT_CN.value, "Sectigo CA", {**CLEARED, "noise": [{"x": 1}]})
    org = ent(EntityType.CERT_ORG.value, "mkcert development CA", CLEARED)
    rels = [
        rel(seed, jarm),
        rel(other, jarm),
        rel(seed, cert, RelationshipType.PRESENTS_CERTIFICATE.value),
        rel(cert, cn, RelationshipType.SHARES_CERT_CN.value),
        rel(cert, public, RelationshipType.SHARES_CERT_CN.value),
        rel(cert, org, RelationshipType.SHARES_CERT_ORG.value),
    ]
    roles = {
        cn.id: frozenset({"issuer"}),
        public.id: frozenset({"issuer"}),
        org.id: frozenset({"issuer"}),
    }
    entities = [seed, other, jarm, cert, cn, public, org]
    [only] = build_outcome(entities, rels, [cluster(seed, other)], roles)["clusters"]
    # The private issuer CN is kept on one host; the public CA (noise) and the generic issuer O
    # (one host, not distinctive) are not.
    assert [(t["type"], t["hosts"]) for t in only["traits"]] == [("cert_cn", 1), ("jarm", 2)]
    assert rules_by_tool(only["rules"])["shodan"]["query"] == f'ssl.cert.issuer.cn:"{CN}"'
    # Without the issuer role it is an ordinary one-host trait and stays out.
    [plain] = build_outcome(entities, rels, [cluster(seed, other)], {})["clusters"]
    assert [t["type"] for t in plain["traits"]] == ["jarm"]


@pytest.mark.parametrize(
    ("total", "breadth"),
    [
        (None, "unknown"),
        (0, "none"),
        (2, "huntable"),
        (100, "huntable"),
        (101, "wide"),
        (1000, "wide"),
        (427894, "too_broad"),
    ],
)
def test_the_free_count_rates_a_rule(total: int | None, breadth: str) -> None:
    rated = rate_breadth(total, 1000)
    assert rated["breadth"] == breadth and rated["total"] == total


def test_a_subject_cn_uses_the_subject_fields() -> None:
    entities, rels, c1, _ = world()
    rules = rules_by_tool(build_outcome(entities, rels, [c1], {})["clusters"][0]["rules"])
    assert f'ssl.cert.subject.cn:"{CN}"' in rules["shodan"]["query"]
    assert f'cert="{CN}"' in rules["fofa"]["query"]
    assert f'ssl_subject:"{CN}"' in rules["virustotal"]["query"]


def test_noise_uncleared_tokens_and_single_host_traits_stay_out() -> None:
    h1, h2 = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    noisy = ent(EntityType.JARM.value, JARM, {"noise": [{"category": "cdn"}]})
    pending = ent(
        EntityType.CERT_CN.value,
        "pending one",
        {"token_check": {"kind": "token", "llm": "pending"}},
    )
    suspect = ent(EntityType.CERT_ORG.value, "x", {"token_check": {"kind": "suspect"}})
    lonely = ent(EntityType.FAVICON_MMH3.value, "12345")
    rels = [rel(h, t) for h in (h1, h2) for t in (noisy, pending, suspect)] + [rel(h1, lonely)]
    c1 = cluster(h1, h2)
    entities = [h1, h2, noisy, pending, suspect, lonely]
    by_id = {str(e.id): e for e in entities}
    assert shared_traits(c1, by_id, rels) == []
    assert build_outcome(entities, rels, [c1], {})["clusters"][0]["rules"] == []


def test_a_value_failing_its_validator_is_not_rendered() -> None:
    h1, h2 = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    bad = ent(EntityType.JARM.value, "not-a-jarm")
    rels = [rel(h, bad) for h in (h1, h2)]
    by_id = {str(e.id): e for e in (h1, h2, bad)}
    traits = shared_traits(cluster(h1, h2), by_id, rels)
    rule = tool_rule("virustotal", traits, {})  # a mapper of its own (no Athar backend)
    assert rule["query"] is None and rule["note"].startswith("Not rendered")
    # T2.25.e: the Athar engines refuse it in the converter, through the same validators
    [only] = build_outcome([h1, h2, bad], rels, [cluster(h1, h2)], {})["clusters"]
    for rule in only["rules"]:
        assert rule["query"] is None, rule["tool"]
        if rule["tool"] in ("shodan", "censys", "modat", "netlas", "zoomeye", "fofa"):
            assert rule["note"].startswith("Not rendered"), rule["tool"]


@pytest.mark.parametrize(
    ("render", "clauses"),
    [
        (fofa.render_query, [("cert", 'x" || port="22')]),
        # not a verified FOFA field (`header` was, until FOFA's whitepaper confirmed it, T2.25)
        (fofa.render_query, [("body_hash", "x")]),
        (fofa.render_query, [("port", "70000")]),
        (fofa.render_query, [("icon_hash", "2147483648")]),
        (fofa.render_query, []),
        (vt.render_query, [("ssl_subject", "a\\b")]),
        (vt.render_query, [("ssl_thumbprint", SHA256)]),  # SHA-1 only
        (vt.render_query, [("whois", "x")]),
    ],
)
def test_render_only_syntaxes_refuse_what_they_cannot_vouch_for(
    render: Any, clauses: list[tuple[str, str]]
) -> None:
    with pytest.raises(ValueError):
        render(clauses)


def test_new_members_count_only_what_the_run_added() -> None:
    entities, rels, c1, roles = world()
    entities[0].created_at = NOW - dt.timedelta(days=1)
    since = NOW.replace(tzinfo=None)  # SQLite hands back naive datetimes
    only = build_outcome(entities, rels, [c1], roles, since)["clusters"][0]
    assert only["new_members"] == 2


async def test_outcome_api(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await add_cluster(factory, case_id)

    resp = await client.get(f"/api/v1/cases/{case_id}/outcome")
    assert resp.status_code == 200
    body = resp.json()
    assert body["query_sources"] == ["shodan", "censys", "modat", "netlas", "zoomeye", "urlscan"]
    [c1] = [c for c in body["clusters"] if c["hosts"] == 2]
    shodan = rules_by_tool(c1["rules"])["shodan"]
    assert shodan["query"] == f"ssl.jarm:{JARM} ssl.cert.fingerprint:{SHA1}"
    assert c1["new_members"] is None
    # T2.25.d: the same traits as Athar rules per service, in shadow, each passing `verify`;
    # its Shodan render keeps the certificate's SHA-1 (Shodan has no SHA-256 filter).
    assert c1["athar"] and all(r["verified"] for r in c1["athar"])
    assert "author: 'autohunter'" in c1["athar"][0]["yaml"]
    assert any(
        f"ssl.cert.fingerprint:{SHA1}" in q
        for r in c1["athar"]
        for q in r["engines"]["shodan"]["queries"]
    )

    missing = await client.get(f"/api/v1/cases/{uuid.uuid4()}/outcome")
    assert missing.status_code == 404
    other_run = await client.get(f"/api/v1/cases/{case_id}/outcome?run_id={uuid.uuid4()}")
    assert other_run.status_code == 404


class CountingShodan:
    """Fake Shodan for the free count only: the outcome must never search."""

    name, enabled = "shodan", True

    def __init__(self, total: int) -> None:
        self.total, self.calls = total, []  # type: ignore[var-annotated]

    async def count_stats(self, filters: list[Any], facets: list[str] | None = None) -> Any:
        self.calls.append(filters)
        return {"query": "x", "total": self.total, "facets": {}}


async def test_outcome_api_rates_the_shodan_rule_from_a_free_count(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_runs import wire
    from tia.api.routes import runs_routes

    monkeypatch.setattr(runs_routes, "_COUNT_CACHE", {})
    app, factory = memory_app
    shodan = CountingShodan(427894)
    wire(app, factory, {"shodan": shodan})  # type: ignore[dict-item]
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await add_cluster(factory, case_id)

    body = (await client.get(f"/api/v1/cases/{case_id}/outcome")).json()
    [c1] = [c for c in body["clusters"] if c["hosts"] == 2]
    rule = rules_by_tool(c1["rules"])["shodan"]
    assert rule["count"]["breadth"] == "too_broad" and rule["count"]["total"] == 427894
    assert shodan.calls == [[[c["field"], c["value"], "eq"] for c in rule["clauses"]]]
    # A reload reads the cache: Shodan answers one request per second.
    await client.get(f"/api/v1/cases/{case_id}/outcome")
    assert len(shodan.calls) == 1
    # Other tools carry no count of their own.
    assert "count" not in rules_by_tool(c1["rules"])["fofa"]


def test_a_rule_an_earlier_cluster_shows_is_not_repeated() -> None:
    """#56 (analyst 2026-11-16): TraderTraitor's two clusters, split by the capped certificate
    tokens, showed the same four rules twice."""
    entities, rels, c1, _ = world()
    c2 = ClusterScore("C2", "k2", c1.members, (), (), {}, "low")
    first, second = build_outcome(entities, rels, [c1, c2], {})["clusters"]
    assert first["repeats"] == [] and {r["tool"] for r in first["rules"] if r["query"]}
    assert second["rules"] == [] and second["repeats"] == ["C1"]
    assert second["traits"] == first["traits"]  # the traits still show


def test_a_cluster_keeps_the_rules_no_earlier_cluster_shows() -> None:
    entities, rels, c1, _ = world()
    h3, h4 = ent("ipv4", "198.51.100.3"), ent("ipv4", "198.51.100.4")
    jarm = ent(
        EntityType.JARM.value, "2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da"
    )
    c2 = ClusterScore("C2", "k2", (str(h3.id), str(h4.id)), (), (), {}, "low")
    outcome = build_outcome(
        [*entities, h3, h4, jarm], [*rels, rel(h3, jarm), rel(h4, jarm)], [c1, c2], {}
    )
    second = outcome["clusters"][1]
    assert second["repeats"] == [] and any(r["query"] for r in second["rules"])


def test_a_trait_shodan_counts_above_the_prevalence_threshold_makes_no_rule() -> None:
    # T2.25.j (measure 3 of T2.25.i): a default page's body hash on 1,009,048 hosts made a
    # 75,623-host cluster rule. A trait counted above the threshold leaves the rule, like noise;
    # the next trait fills in, and the cluster says how many were left out.
    h1, h2 = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    broad = ent(EntityType.HTTP_BODY_HASH.value, "-1111", {"shodan_count": {"total": 1_009_048}})
    narrow = ent(EntityType.FAVICON_MMH3.value, "-2222", {"shodan_count": {"total": 12}})
    unknown = ent(EntityType.JARM.value, JARM)  # never counted: kept
    entities = [h1, h2, broad, narrow, unknown]
    rels = [rel(h, t) for h in (h1, h2) for t in (broad, narrow, unknown)]
    c1 = cluster(h1, h2)
    by_id = {str(e.id): e for e in entities}
    assert broad.id in {t.entity.id for t in shared_traits(c1, by_id, rels)}  # no threshold
    kept = {t.entity.id for t in shared_traits(c1, by_id, rels, prevalent_above=1000)}
    assert kept == {narrow.id, unknown.id}
    outcome = build_outcome(entities, rels, [c1], {}, prevalent_above=1000)
    shodan = rules_by_tool(outcome["clusters"][0]["rules"])["shodan"]
    assert "-1111" not in shodan["query"] and "-2222" in shodan["query"]
    assert outcome["clusters"][0]["broad_traits"] == 1
    # a pivot's own free count counts too (`census.counted`)
    broad.attributes = {"pivot_stats": {"transform_id": "shodan.body_hash", "total": 5000}}
    assert broad.id not in {
        t.entity.id for t in shared_traits(c1, by_id, rels, None, Corrections(), 1000)
    }


def test_only_traits_all_above_the_threshold_leave_the_cluster_without_a_rule() -> None:
    h1, h2 = ent("ipv4", "198.51.100.1"), ent("ipv4", "198.51.100.2")
    broad = ent(EntityType.HTTP_BODY_HASH.value, "-1111", {"shodan_count": {"total": 365_398}})
    entities = [h1, h2, broad]
    rels = [rel(h, broad) for h in (h1, h2)]
    outcome = build_outcome(entities, rels, [cluster(h1, h2)], {}, prevalent_above=1000)
    assert outcome["clusters"][0]["rules"] == []
    assert outcome["clusters"][0]["broad_traits"] == 1
