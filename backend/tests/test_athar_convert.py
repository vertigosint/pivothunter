"""T2.25.c: Athar rule -> engine queries (`tia.athar.convert`), conformance with the recorded
CLI (E1), and the round trip of the analyst's final rules (E4)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.private_data import requires
from tia.athar.conformance import compare, to_json
from tia.athar.convert import (
    APPROXIMATE,
    EXACT,
    PARTIAL,
    SUPERSET,
    UNSUPPORTED,
    convert,
    detection_from_triples,
)
from tia.athar.loader import AtharRule, Target, load
from tia.athar.profile import ATHAR_VERSION, MAX_BRANCHES
from tia.engine.query_native import parse_native

REPO = Path(__file__).resolve().parents[2]
EVAL = REPO / "eval" / "athar"
_PENTAGI = EVAL / "rules" / "tia-per-service" / "tia_pentagi.yml"
# A private fixture (built from a code-eval case): absent from the public tree, its test skips.
PENTAGI = load(_PENTAGI.read_text(encoding="utf-8")) if _PENTAGI.exists() else None


def _rule(detection: str, target: str = "{protocol: http}") -> AtharRule:
    return load(
        f"""\
title: t
id: 0b3a7f58-2f6c-4a8e-9a51-7d1b0c2f4e11
status: test
target: {target}
detection:
{detection}
identifies: {{family: f, category: c2}}
confidence: low
"""
    )


@requires("eval/athar/rules/tia-per-service")
def test_one_rule_with_alternatives_on_every_engine() -> None:
    assert PENTAGI is not None
    result = convert(PENTAGI).engines
    shodan = result["shodan"]
    assert shodan.queries == (
        'ssl.cert.issuer.cn:"PentAGI CA"',
        "http.favicon.hash:-1596753120",
        'http.title:"PentAGI"',
    )  # Shodan has no OR across filters: one query per alternative
    assert shodan.fidelity == APPROXIMATE and not shodan.choose
    assert result["zoomeye"].queries == (
        '(ssl.cert.issuer.cn="PentAGI CA") || (iconhash="-1596753120") || (title="PentAGI")',
    )
    assert result["modat"].fidelity == EXACT
    censys = result["censys"]
    assert censys.fidelity == PARTIAL and censys.uncovered == ("sel_icon",)
    assert any("not covered on censys: sel_icon" in n for n in censys.notes)
    assert result["fofa"].runnable is False


def test_negation_keeps_only_exact_atoms() -> None:
    rule = _rule(
        "  sel:\n    http.title|contains: Console\n"
        "  filter_icon:\n    http.favicon.mmh3: -576220750\n"
        "  filter_title:\n    http.title|contains: Demo\n"
        "  condition: sel and not 1 of filter_*"
    )
    shodan = convert(rule, ["shodan"]).engines["shodan"]
    assert shodan.queries == ('-http.favicon.hash:-576220750 http.title:"Console"',)
    assert (
        shodan.fidelity == SUPERSET
    )  # `not contains Demo` on tokenised text would exclude too much
    assert any("under `not`" in n for n in shodan.notes)


def test_superset_rule_and_uncovered_alternatives() -> None:
    rule = _rule(
        "  sel_page:\n    http.title|contains: Panel\n    http.body|re: 'v[0-9]+'\n"
        "  sel_probe:\n    probe: api\n    http.status_code: 200\n"
        "  condition: 1 of sel_*",
        "{protocol: http}\nprobes:\n  api:\n    protocol: http\n    request: {path: /api}",
    )
    shodan = convert(rule, ["shodan"]).engines["shodan"]
    assert shodan.queries == ('http.title:"Panel"',)  # `re` dropped: can only over-match
    assert shodan.uncovered == ("sel_probe",) and shodan.fidelity == PARTIAL
    assert any("custom probe" in n for n in shodan.notes)
    only_probe = _rule(
        "  sel_probe:\n    probe: api\n    http.status_code: 200\n  condition: sel_probe",
        "{protocol: http}\nprobes:\n  api:\n    protocol: http\n    request: {path: /api}",
    )
    assert convert(only_probe, ["shodan"]).engines["shodan"].fidelity == UNSUPPORTED


def test_value_sets_become_in_clauses_where_the_engine_has_them() -> None:
    rule = _rule("  sel:\n    http.title: Panel\n    service.port: [8080, 443]\n  condition: sel")
    engines = convert(rule, ["shodan", "zoomeye", "fofa"]).engines
    assert engines["shodan"].queries == ('http.title:"Panel" port:8080,443',)
    assert engines["zoomeye"].queries == ('title="Panel" && (port=8080 || port=443)',)
    assert engines["fofa"].queries == (
        '(title="Panel" && port="8080") || (title="Panel" && port="443")',
    )


def test_same_service_on_host_level_engines() -> None:
    rule = _rule("  sel:\n    http.body|contains: proxy\n    service.port: 8788\n  condition: sel")
    engines = convert(rule, ["censys", "modat"]).engines
    assert engines["censys"].queries == (
        'host.services: (endpoints.http.body: "proxy" and port: 8788)',
    )
    assert engines["modat"].queries == ('same_service(http.body~"proxy" and port=8788)',)
    assert engines["censys"].fidelity == APPROXIMATE != SUPERSET


def test_modat_searches_one_header_by_name() -> None:
    rule = _rule("  sel:\n    http.headers.server|contains: nginx\n  condition: sel")
    modat = convert(rule, ["modat"]).engines["modat"]
    assert modat.queries == ('http.headers: (key = "Server" and value ~ "nginx")',)
    assert modat.fidelity == EXACT


def test_a_broader_branch_absorbs_a_narrower_one() -> None:
    rule = _rule(
        "  sel_a:\n    service.port: 443\n  sel_b:\n    service.port: 443\n"
        "    http.title: Panel\n  condition: 1 of sel_*"
    )
    shodan = convert(rule, ["shodan"]).engines["shodan"]
    assert shodan.queries == ("port:443",)
    assert shodan.branches[0].selections == ("sel_a", "sel_b")


def test_quotes_are_never_escaped_into_a_query() -> None:
    rule = _rule(
        "  sel:\n    http.headers.www-authenticate|contains: 'Basic realm=\"ARTEX\", x'\n"
        "  condition: sel"
    )
    shodan = convert(rule, ["shodan"]).engines["shodan"]
    assert shodan.fidelity == SUPERSET
    assert shodan.queries == ('"Www-Authenticate: Basic realm" "ARTEX"',)


@pytest.mark.parametrize("engine", ["shodan", "zoomeye", "censys", "modat", "netlas"])
@pytest.mark.parametrize(
    "value",
    ['x" || port="22', 'a\\" or b', "x\nport:22", "x) or (port=22", "x' OR '1'='1"],
)
def test_a_hostile_value_cannot_change_the_query_structure(engine: str, value: str) -> None:
    rule = _rule(f"  sel:\n    http.title|contains: {json.dumps(value)}\n  condition: sel")
    conv = convert(rule, [engine]).engines[engine]
    for branch in conv.branches:
        assert branch.query is not None
        reparsed = parse_native(branch.text, source=engine, origin="analyst").query
        assert [(c.field, c.value) for c in reparsed.clauses] == [
            (c.field, c.value) for c in branch.query.clauses
        ]


def test_too_many_shodan_branches_ask_the_analyst() -> None:
    selections = "".join(f"  sel_{i}:\n    http.title: t{i}\n" for i in range(MAX_BRANCHES + 1))
    rule = _rule(selections + "  condition: 1 of sel_*")
    shodan = convert(rule, ["shodan"]).engines["shodan"]
    assert len(shodan.queries) == MAX_BRANCHES + 1 and shodan.choose


def test_engine_specific_fields_reach_their_engine_only() -> None:
    rule = _rule("  sel:\n    x-shodan.http.headers_hash: -1148300041\n  condition: sel")
    engines = convert(rule, ["shodan", "zoomeye"]).engines
    assert engines["shodan"].queries == ("http.headers_hash:-1148300041",)
    assert engines["shodan"].fidelity == EXACT
    assert engines["zoomeye"].fidelity == UNSUPPORTED


# --- E1: against the official CLI's recorded conversions ------------------------------------


@requires("eval/athar/rules/tia-per-query", "eval/athar/rules/tia-per-service")
def test_e1_differences_are_recorded_and_explained() -> None:
    rows = compare(EVAL / "rules", EVAL / "golden" / ATHAR_VERSION)
    recorded = (EVAL / f"differences-{ATHAR_VERSION}.json").read_text(encoding="utf-8")
    assert to_json(rows) == recorded, "run scripts/athar_differences.py and review the diff"
    assert not [r for r in rows if r.reason == "unexplained"]
    assert sum(r.verdict == "worse" for r in rows) <= sum(r.verdict == "better" for r in rows)


# --- E4: the analyst's final rules, engine -> Athar -> engine --------------------------------

# Rules TIA's parsers do not read today, with the reason (T2.25.e "Convert to Athar").
E4_REFUSED = {
    'ssl.cert.subject.o:"Mythic"': "not in Shodan's filter list (counts 0 live)",
    "same_service(": "Modat / Censys same-service groups are not parsed yet",
    "host.services.tls.": "Censys paths the docs do not write out (to verify)",
    "services.http.response.": "Censys Legacy Search syntax (retired by Censys)",
}


def _analyst_rules() -> list[tuple[str, str, str]]:
    out = []
    for case in sorted((REPO / "eval" / "code" / "cases").glob("*.yaml")):
        rules = yaml.safe_load(case.read_text(encoding="utf-8")).get("analyst_rules") or {}
        out += [(case.stem, engine, text) for engine, texts in rules.items() for text in texts]
    return out


def _hashable(triple: Any) -> tuple[Any, ...]:
    return tuple(tuple(x) if isinstance(x, list) else x for x in triple)


@pytest.mark.parametrize(("case", "engine", "text"), _analyst_rules())
def test_e4_round_trip(case: str, engine: str, text: str) -> None:
    try:
        query = parse_native(text, source=engine, origin="analyst").query
    except ValueError:
        assert any(marker in text for marker in E4_REFUSED), f"{case}: {text}"
        return
    triples = [(c.field, c.values if c.op == "in" else c.value, c.op) for c in query.clauses]
    rule = AtharRule(
        title="t",
        id=str(uuid.uuid4()),
        status="test",
        target=Target("http"),
        detection=detection_from_triples(engine, triples),
        identifies={"family": case, "category": "c2"},
        confidence="low",
    )
    conv = convert(rule, [engine]).engines[engine]
    back = {_hashable(t) for b in conv.branches for t in b.clauses}
    assert back == {_hashable(t) for t in triples}


def test_a_negated_exact_match_is_not_rendered_as_not_contains() -> None:
    """Modat's `not field~v` negates contains: it cannot stand for `not field = v`."""
    rule = _rule(
        "  sel:\n    service.port: 443\n  filter:\n    http.title: Demo\n"
        "  condition: sel and not filter"
    )
    modat = convert(rule, ["modat"]).engines["modat"]
    assert modat.queries == ("port=443",) and modat.fidelity == SUPERSET


# --- T2.25.c2: native operators and one-service queries --------------------------------------


def test_regex_comparisons_and_presence_reach_the_engines_that_have_them() -> None:
    rule = _rule(
        "  sel:\n    http.title|re: '(?i)^artex'\n    http.status_code|gte: 400\n  condition: sel"
    )
    engines = convert(rule, ["modat", "censys", "shodan"]).engines
    assert engines["modat"].queries == (
        'same_service(http.title=~"^artex" and http.status_code>=400)',
    )
    assert engines["modat"].fidelity == APPROXIMATE  # the regex dialect is not RE2
    assert engines["censys"].queries == (
        'host.services.endpoints.http.html_title =~ "(?i)^artex"',
    )  # Censys has no status code field yet: dropped, so a superset
    assert engines["censys"].fidelity == SUPERSET
    assert engines["shodan"].fidelity == UNSUPPORTED  # Shodan has neither


def test_negated_comparison_is_its_complement_and_exists_is_presence() -> None:
    rule = _rule(
        "  sel:\n    service.port: 443\n  filter_old:\n    http.status_code|gt: 399\n"
        "  filter_hash:\n    tls.jarm|exists: true\n  condition: sel and not 1 of filter_*"
    )
    engines = convert(rule, ["modat", "censys"]).engines
    assert engines["modat"].queries == ("same_service(http.status_code<=399 and port=443)",)
    assert engines["censys"].queries == ("host.services: (not (jarm.fingerprint:*) and port: 443)",)


def test_a_one_service_query_is_typed_and_cannot_run_yet() -> None:
    rule = _rule("  sel:\n    http.body|contains: proxy\n    service.port: 8788\n  condition: sel")
    branch = convert(rule, ["modat"]).engines["modat"].branches[0]
    assert branch.query is not None and branch.query.same_service is True
    reparsed = parse_native(branch.text, source="modat", origin="analyst").query
    assert reparsed.same_service is True
    assert [(c.field, c.op, str(c.value)) for c in reparsed.clauses] == [
        (c.field, c.op, str(c.value)) for c in branch.query.clauses
    ]


async def test_a_one_service_query_run_keeps_its_group(memory_app: Any) -> None:
    """T2.25.e: the run records the grouped render and passes the group to the source (the
    T2.25.c2 guard is gone)."""
    from tia.cases.schemas import CaseCreate
    from tia.cases.service import create_case
    from tia.engine.query import Clause, CompositeQuery
    from tia.engine.runs import create_query_run

    _, factory = memory_app
    query = CompositeQuery(
        source="modat",
        clauses=[Clause(field="port", value="8788"), Clause(field="http.body", value="proxy")],
        same_service=True,
        facets=[],
    )
    async with factory() as session:
        case = await create_case(session, CaseCreate(title="t"))
        run = await create_query_run(
            session,
            case_id=case.id,
            query=query,
            anchor_entity_id=None,
            available=lambda _: True,
            max_api_credits=5,
        )
    assert run.checkpoints["rendered"] == 'same_service(port=8788 and http.body~"proxy")'
    assert run.checkpoints["query"]["same_service"] is True


def test_same_service_is_only_for_censys_and_modat() -> None:
    from pydantic import ValidationError

    from tia.engine.query import Clause, CompositeQuery

    with pytest.raises(ValidationError):
        CompositeQuery(
            source="shodan", clauses=[Clause(field="port", value="1")], same_service=True
        )


def test_a_header_presence_is_its_name_where_headers_are_text() -> None:
    """T2.25.h: `exists` on a header, as the public rules use it, is the phrase `Name:` on the
    engines that search headers as text; Modat's key/value group cannot test presence alone."""
    rule = _rule("  sel:\n    http.headers.x-havoc|exists: true\n  condition: sel")
    engines = convert(rule).engines
    assert engines["shodan"].queries == ('"X-Havoc:"',)
    assert engines["censys"].queries == ('"X-Havoc:"',)
    assert engines["zoomeye"].queries == ('http.header="X-Havoc:"',)
    assert engines["fofa"].queries == ('header="X-Havoc:"',)
    for name in ("shodan", "censys", "zoomeye", "fofa"):
        assert engines[name].fidelity == APPROXIMATE, name
    assert engines["modat"].fidelity == "unsupported"
    # never under `not`: a looser match would exclude too much
    negated = _rule(
        "  sel:\n    http.title: x\n  bad:\n    http.headers.x-havoc|exists: true\n"
        "  condition: sel and not bad"
    )
    assert all("Havoc" not in q for q in convert(negated).engines["shodan"].queries)
