"""T2.25.d: Athar rules built by code from TIA's producers (`tia.athar.produce`), in shadow."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from tia.athar.convert import convert
from tia.athar.evaluate import compile_rule, verify
from tia.athar.produce import (
    AUTHOR,
    DUAL_USE,
    cluster_rules,
    engine_rules,
    framework_rules,
    tlp_tag,
)
from tia.athar.writer import dump
from tia.codeanalysis.extraction import Trait


def _trait(kind: str, value: str, path: str, name: str | None = None) -> Trait:
    return Trait(kind=kind, value=value, path=path, blob_sha="0" * 40, source="llm", name=name)


TRAITS = [
    _trait("favicon_mmh3", "-1596753120", "web/favicon.ico"),
    _trait("html_title", "PentAGI", "web/index.html"),
    _trait("tls_issuer_cn", "PentAGI CA", "scripts/gen.sh"),
    _trait("default_port", "8443", "docker-compose.yml"),
]


def _framework(traits: list[Trait] = TRAITS) -> list[Any]:
    return framework_rules(
        traits,
        framework="vxcontrol/pentagi",
        repository="https://github.com/vxcontrol/pentagi",
        commit="c" * 40,
        tlp="amber",
        date="2026-11-29",
    )


def test_a_family_rule_with_one_alternative_per_file() -> None:
    produced = _framework()
    family = produced[0]
    assert family.kind == "family"
    rule = family.rule
    assert rule.condition == "1 of sel_*" and len(rule.selections) >= 3
    assert rule.author == AUTHOR and rule.tags[0] == "tlp.amber"
    # T2.25.h: ATT&CK and category tags, a product and false positives, as the public rules
    assert rule.tags[1:] == (
        "attack.resource_development",
        "attack.t1588.002",
        "category.offensive-tool",
    )
    assert rule.identifies["product"] and rule.falsepositives[0] == DUAL_USE
    assert rule.identifies == {
        "product": "pentagi",  # T2.25.h: the repository's name
        "family": "pentagi",
        "category": "offensive-tool",
    }
    for item in produced:
        assert verify(item.rule).ok, [p.message for p in verify(item.rule).problems]
    # same traits, same ids: a re-read gives the same rules
    assert [p.rule.id for p in _framework()] == [p.rule.id for p in produced]


def test_variants_point_at_their_family() -> None:
    produced = _framework()
    family_id = produced[0].rule.id
    for item in produced[1:]:
        assert item.kind == "variant"
        assert [r.id for r in item.rule.related] == [family_id]
        assert item.rule.related[0].type in ("variant-of", "similar")


def test_no_match_tests_miss_the_whole_rule() -> None:
    """Mythic: one alternative's title contains another's ("Mythic"): a near miss of the long
    one must not match through the short one."""
    traits = [
        _trait("html_title", "Mythic", "ui/index.html"),
        _trait("html_title", "Mythic :: Mythic Agent Documentation", "docs/index.html"),
    ]
    for item in framework_rules(
        traits,
        framework="its-a-feature/Mythic",
        repository="https://github.com/its-a-feature/Mythic",
        commit="d" * 40,
        tlp="clear",
        date="2026-11-29",
    ):
        compiled = compile_rule(item.rule)
        for test in item.rule.tests:
            got = compiled.evaluate({"default": test.response}).match
            assert got is (test.expect == "match"), test.name


def test_engine_rules_keep_the_trait_each_clause_comes_from() -> None:
    rules = engine_rules(_framework(), ["shodan"])
    by_query = {r["query"]: r for r in rules}
    assert by_query["http.favicon.hash:-1596753120"]["uses"] == [0]
    assert by_query['http.title:"PentAGI"']["uses"] == [1]


def test_no_trait_no_rule() -> None:
    assert _framework([_trait("uri_path", "/api", "x.go")]) == []


@dataclass
class _E:
    type: str
    value: str
    attributes: dict[str, Any] = field(default_factory=dict)
    id: uuid.UUID = field(default_factory=uuid.uuid4)


@dataclass
class _Rel:
    src_entity_id: uuid.UUID
    dst_entity_id: uuid.UUID
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Trait:
    entity: _E
    hosts: int = 2


@dataclass
class _Cluster:
    members: tuple[str, ...]
    key: str = "abcdef0123456789"
    confidence: str = "moderate"


def _graph() -> tuple[_Cluster, list[_Trait], dict[str, _E], list[_Rel]]:
    h1, h2 = _E("ipv4", "203.0.113.10"), _E("ipv4", "203.0.113.11")
    jarm = _E("jarm", "2ad2ad16d2ad2ad22c2ad2ad2ad2ad2a6a8e42f1a7e5b2e1b2bb8f2e9e2c1b4")
    cert = _E("x509_certificate", "a" * 64, {"sha1": "b" * 40})
    banner = _E("banner_hash", "-1179660036", {"algorithm": "shodan_mmh3"})
    rels = (
        [_Rel(h.id, jarm.id, {"ports": [443]}) for h in (h1, h2)]
        + [_Rel(h.id, cert.id, {"ports": [443]}) for h in (h1, h2)]
        + [_Rel(h.id, banner.id, {"ports": [22]}) for h in (h1, h2)]
    )
    entities = {str(e.id): e for e in (h1, h2, jarm, cert, banner)}
    cluster = _Cluster((str(h1.id), str(h2.id), str(jarm.id), str(cert.id), str(banner.id)))
    return cluster, [_Trait(banner), _Trait(jarm), _Trait(cert)], entities, rels


def test_cluster_rules_one_per_service() -> None:
    cluster, traits, entities, rels = _graph()
    produced = cluster_rules(
        cluster, traits, entities, rels, {}, case_id="c1", tlp="amber", date="2026-11-29"
    )
    selections = sorted(tuple(sorted(p.rule.selections["sel_1"])) for p in produced)
    # the banner (port 22) and the TLS traits (port 443) are two services, never ANDed
    assert selections == [
        ("tls.cert.sha1", "tls.cert.sha256", "tls.jarm"),
        ("x-shodan.hash",),
    ]
    for item in produced:
        assert verify(item.rule).ok
        assert item.rule.identifies["category"] == "c2"
        assert "tlp.amber" in dump(item.rule)


def test_a_private_ca_issuer_is_a_rule_on_its_own() -> None:
    cluster, traits, entities, rels = _graph()
    issuer = _E("cert_cn", "mkcert ub@ub-host", {"token_check": {"kind": "token"}})
    cert_id = next(e.id for e in entities.values() if e.type == "x509_certificate")
    entities[str(issuer.id)] = issuer
    rels.append(_Rel(cert_id, issuer.id))
    produced = cluster_rules(
        cluster,
        [_Trait(issuer), *traits],
        entities,
        rels,
        {issuer.id: frozenset({"issuer"})},
        case_id="c1",
        tlp="clear",
        date="2026-11-29",
    )
    with_issuer = [
        p.rule.selections["sel_1"]
        for p in produced
        if "tls.cert.issuer.cn" in p.rule.selections["sel_1"]
    ]
    # ANDing more to a private CA's issuer would only lose hosts (outcome.py's rule)
    assert with_issuer == [{"tls.cert.issuer.cn": "mkcert ub@ub-host"}]


def test_tlp_tag() -> None:
    assert tlp_tag("CLEAR") == "clear" and tlp_tag("AMBER+STRICT") == "amber+strict"
    assert tlp_tag(" red ") == "red" and tlp_tag("") == "clear"


# --- T2.25.h: what the public rules taught (docs/research/athar-public-rules-2026-12-01.md) ----


def _jarm_graph(
    ports: list[int] | None,
) -> tuple[_Cluster, list[_Trait], dict[str, _E], list[_Rel]]:
    h1, h2 = _E("ipv4", "203.0.113.10"), _E("ipv4", "203.0.113.11")
    jarm = _E("jarm", "2ad2ad16d2ad2ad22c2ad2ad2ad2ad2a6a8e42f1a7e5b2e1b2bb8f2e9e2c1b4")
    attrs = {"ports": ports} if ports is not None else {}
    rels = [_Rel(h.id, jarm.id, dict(attrs)) for h in (h1, h2)]
    entities = {str(e.id): e for e in (h1, h2, jarm)}
    return _Cluster((str(h1.id), str(h2.id), str(jarm.id))), [_Trait(jarm)], entities, rels


def _cluster(graph: tuple[_Cluster, list[_Trait], dict[str, _E], list[_Rel]]) -> list[Any]:
    cluster, traits, entities, rels = graph
    return cluster_rules(
        cluster, traits, entities, rels, {}, case_id="c1", tlp="amber", date="2026-12-01"
    )


def test_a_jarm_never_makes_a_rule_alone_when_its_port_is_known() -> None:
    (with_port,) = _cluster(_jarm_graph([8443]))
    rule = with_port.rule
    assert rule.selections["sel_1"] == {"tls.jarm": _jarm_graph([8443])[1][0].entity.value,
                                        "service.port": "8443"}  # fmt: skip
    assert rule.target.tls == "required" and rule.confidence == "medium"
    assert verify(rule).ok
    # the port is not a new trait: the rule keeps the id of the JARM's rule
    (alone,) = _cluster(_jarm_graph(None))
    assert alone.rule.selections["sel_1"] == {"tls.jarm": rule.selections["sel_1"]["tls.jarm"]}
    assert alone.rule.confidence == "low" and "count it before hunting" in alone.rule.description
    assert any("TLS stack" in line for line in alone.rule.falsepositives)


def test_a_jarm_with_another_trait_gets_no_port() -> None:
    cluster, traits, entities, rels = _graph()
    produced = cluster_rules(
        cluster, traits, entities, rels, {}, case_id="c1", tlp="amber", date="2026-11-29"
    )
    assert all("service.port" not in p.rule.selections["sel_1"] for p in produced)


def test_cluster_rules_say_what_they_hold_and_their_false_positives() -> None:
    cluster, traits, entities, rels = _graph()
    produced = cluster_rules(
        cluster, traits, entities, rels, {}, case_id="c1", tlp="amber", date="2026-11-29"
    )
    tls = next(p.rule for p in produced if "tls.jarm" in p.rule.selections["sel_1"])
    assert "tls.jarm equals" in (tls.description or "")
    assert tls.falsepositives[0].startswith("Hosts that share these traits")
    assert tls.tags == ("tlp.amber", "attack.command_and_control", "attack.t1588.002",
                        "category.c2")  # fmt: skip
    assert "product" not in tls.identifies  # a cluster is not a product


def test_framework_rules_cite_where_code_read_each_condition() -> None:
    traits = [
        Trait(kind="html_title", value="PentAGI", path="web/index.html", blob_sha="0" * 40,
              source="llm", line_start=4, line_end=4),
        Trait(kind="http_server_header", value="PentAGI/", path="server/main.go",
              blob_sha="0" * 40, source="llm", line_start=10, line_end=12, position="start"),
    ]  # fmt: skip
    family = _framework(traits)[0].rule
    assert family.identifies["product"] == "pentagi"
    assert "(web/index.html L4)" in (family.description or "")
    assert "http.headers.server starts with (server/main.go L10-L12)" in (family.description or "")
    assert verify(family).ok


def test_a_header_presence_rule_tests_the_header_missing() -> None:
    traits = [
        Trait(kind="http_header_name", value="X-Phoenix-Server-Version", path="srv/app.py",
              blob_sha="0" * 40, source="llm", line_start=3, line_end=3),
    ]  # fmt: skip
    rule = _framework(traits)[0].rule
    assert rule.selections["sel_1"] == {"http.headers.x-phoenix-server-version|exists": "true"}
    assert "exists: true" in dump(rule)
    misses = [t for t in rule.tests if t.expect == "no_match"]
    assert misses and all("http.headers.x-phoenix-server-version" not in t.response for t in misses)
    assert verify(rule).ok
    shodan = convert(rule).engines["shodan"]
    assert shodan.fidelity == "approximate" and shodan.queries == ('"X-Phoenix-Server-Version:"',)
    assert convert(rule).engines["modat"].fidelity == "unsupported"  # no presence test there


def test_a_prefix_is_matched_with_startswith() -> None:
    traits = [
        Trait(kind="http_server_header", value="Havoc/", path="c2/server.py",
              blob_sha="0" * 40, source="llm", position="start"),
    ]  # fmt: skip
    rule = _framework(traits)[0].rule
    assert rule.selections["sel_1"] == {"http.headers.server|startswith": "Havoc/"}
    assert verify(rule).ok


def test_a_conversion_left_with_generic_conditions_only_is_not_covered() -> None:
    """T2.25.j (measure 2 of T2.25.i): reverse_ssh's alternative kept its body SHA-256, which
    Shodan has no field for; Shodan searched `nginx` + `keep-alive` + `text/html` (27,250,472
    hosts) as a `superset`. TIA's own rules leave such a branch uncovered."""
    from tia.athar.produce import convert_own, weak_condition

    sha = "30" * 32
    traits = [
        _trait("http_body_sha256", sha, "web/webserver.go"),
        _trait("http_server_header", "nginx", "web/webserver.go"),
        _trait("http_header", "keep-alive", "web/webserver.go", name="Connection"),
        _trait("html_title", "Nightjar Console", "ui/index.html"),
    ]
    family = _framework(traits)[0].rule
    athar = convert(family, ["shodan"]).engines["shodan"]  # Athar's own definition
    assert any("nginx" in q and sha not in q for q in athar.queries)
    own = convert_own(family, ["shodan"]).engines["shodan"]
    assert own.fidelity == "partial" and not any("nginx" in q for q in own.queries)
    assert any("only generic conditions are left" in n for n in own.notes)
    assert any("Nightjar Console" in q for q in own.queries)  # the other alternative stays
    # every engine that has a body hash field keeps the branch
    assert any(sha in q for q in convert_own(family, ["censys"]).engines["censys"].queries)

    assert weak_condition("http.headers.server", "contains", "nginx")
    assert weak_condition("http.headers.connection", "contains", "keep-alive")
    assert weak_condition("service.port", "exact", "443")
    assert not weak_condition("service.port", "exact", "40056")  # a framework's own port
    assert weak_condition("tls.cert.subject.cn", "exact", "127.0.0.1")
    assert not weak_condition("http.headers.x-havoc", "contains", "true")
    assert not weak_condition("http.headers.x-interactsh-version", "exists", "true")
    assert weak_condition("http.headers.content-type", "exists", "true")
    assert not weak_condition("http.body.sha256", "exact", sha)
    assert not weak_condition("http.title", "contains", "Nightjar Console")
