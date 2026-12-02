"""T2.25.f: `hunt_agent@v3`, Athar conditions in, code-built signatures out (ADR-0016 §4)."""

from __future__ import annotations

import json
import uuid
from dataclasses import replace
from typing import Any

import pytest
from httpx import AsyncClient

import tia.engine.hunt as hunt_module
from tests.test_agent import plan
from tests.test_agent_graph import AgentPlanner
from tests.test_hunt_agent import (
    JARM,
    NEW_HOST,
    SHA1,
    SHA256,
    STOP,
    brief_ref,
    cluster_of,
    counted_entity,
    launch,
    shodan,
    tasks,
    zoomeye,
)
from tests.test_steering import events_of
from tia.db.models import Entity
from tia.engine.agent_graph import HUNT_PROMPT_ATHAR, hunt_prompt_version
from tia.engine.digest import WITHHELD, Digest
from tia.engine.hunt import build_brief, validate_hunt
from tia.engine.hunt_athar import (
    HUNT_SCHEMA_V3,
    AtharHuntPlan,
    build_hunt,
    renumber,
)
from tia.engine.runs import RunStatus, execute_run

CLEARED = {"token_check": {"v": 2, "kind": "token"}}


@pytest.fixture(autouse=True)
def any_cluster(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hunt_module, "MIN_CONFIDENCE", "low")


def cond(use: str, facet: str = "", negate: bool = False) -> dict[str, Any]:
    return {"use": use, "facet": facet, "negate": negate}


def sig(*conditions: dict[str, Any], search: bool = False, host: str = "") -> dict[str, Any]:
    return {
        "conditions": list(conditions),
        "check_host": host,
        "search": search,
        "rationale": "test",
        "expected_value": "high",
    }


def ahunt(*signatures: dict[str, Any], stop: bool = False, reason: str = "") -> dict[str, Any]:
    out = plan([], stop=stop, reason=reason)
    del out["steps"]
    return {**out, "signatures": list(signatures)}


def athar_ref(entity_type: str, *extra: dict[str, Any], search: bool = False) -> Any:
    """A v3 answer: the brief's fingerprint of this type, plus facet conditions."""

    def answer(prompt: str) -> dict[str, Any]:
        ref = brief_ref(prompt, entity_type)
        return ahunt(sig(cond(f"@{ref}"), *extra, search=search))

    return answer


def unit_brief(*entities: Entity, roles: dict[str, frozenset[str]] | None = None) -> Any:
    refs = {f"E{n}": e.id for n, e in enumerate(entities, start=1)}
    types = {f"E{n}": e.type for n, e in enumerate(entities, start=1)}
    digest = Digest(text="", refs=refs, types=types, roles=roles or {})
    fingerprints = [e for e in entities if e.type not in ("ipv4", "ipv6")]
    members = tuple(str(e.id) for e in entities)
    target = cluster_of(*fingerprints)
    targets = [replace(target, cluster=replace(target.cluster, members=members))]
    brief = build_brief(targets, digest, ("shodan", "zoomeye"), athar=True)
    assert brief is not None
    return digest, brief


def build(answer: dict[str, Any], digest: Digest, brief: Any, **kw: Any) -> Any:
    return build_hunt(
        AtharHuntPlan.model_validate(answer),
        digest,
        brief,
        wave=1,
        sources=kw.get("sources", ("shodan", "zoomeye")),
        credits_left=kw.get("credits_left", 1),
        searched=kw.get("searched", []),
    )


# --- unit ---------------------------------------------------------------------------------------


def test_the_schema_is_strict_and_matches_the_model() -> None:
    item = HUNT_SCHEMA_V3["properties"]["signatures"]["items"]
    assert item["additionalProperties"] is False
    assert set(item["required"]) == set(item["properties"])
    condition = item["properties"]["conditions"]["items"]
    assert condition["properties"]["facet"]["enum"][0] == ""  # "" = a fingerprint
    assert set(condition["required"]) == {"use", "facet", "negate"}


def test_the_brief_shows_athar_conditions_and_the_engines_that_take_them() -> None:
    cert = counted_entity("x509_certificate", SHA256, None, sha1=SHA1)
    jarm = counted_entity("jarm", JARM, None)
    _, brief = unit_brief(cert, jarm)
    lines = {line.split(" | ", 1)[0]: line for line in brief.text.splitlines()}
    assert lines["ref"].endswith("Athar condition | engines")
    assert f"tls.jarm: {JARM} | shodan, zoomeye" in lines["E2"]
    # the certificate: SHA-256 and SHA-1 conditions; both hunt engines search the SHA-1
    assert f"tls.cert.sha256: {SHA256}; tls.cert.sha1: {SHA1} | shodan, zoomeye" in lines["E1"]


def test_the_v3_brief_lists_the_cluster_hosts_by_reference() -> None:
    jarm = counted_entity("jarm", JARM, None)
    host = Entity(id=uuid.uuid4(), type="ipv4", value="198.51.100.1", attributes={})
    _, brief = unit_brief(jarm, host)
    assert "hosts (check_host): @E2" in brief.text
    assert "198.51.100.1" not in brief.text  # a reference, not the address


def test_a_fingerprint_and_a_facet_become_a_shodan_signature_by_reference() -> None:
    jarm = counted_entity("jarm", JARM, None)
    digest, brief = unit_brief(jarm)
    built = build(ahunt(sig(cond("@E1"), cond("7443", "port"))), digest, brief)
    [signature] = built.plan.signatures
    assert signature.source == "shodan" and signature.query == "ssl.jarm:@E1 port:7443"
    assert "[code: Athar -> shodan, exact]" in signature.rationale
    assert built.built[0].rule is not None  # the rule went through the writer and the parser
    validated = validate_hunt(
        built.plan,
        digest,
        brief,
        wave=1,
        max_steps=3,
        searched=[],
        sources=("shodan", "zoomeye"),
        athar_built=True,
    )
    assert [s.hunt_mode for s in validated.steps] == ["count"]
    assert validated.steps[0].entity_id == jarm.id  # hits anchor on the fingerprint


def test_an_exclusion_and_a_host_check() -> None:
    jarm = counted_entity("jarm", JARM, None)
    host = Entity(id=uuid.uuid4(), type="ipv4", value="198.51.100.1", attributes={})
    digest, brief = unit_brief(jarm, host)
    answer = ahunt(sig(cond("@E1"), cond("443", "port", negate=True), host="@E2", search=True))
    built = build(answer, digest, brief)
    # the recall check (a count on the host) comes first, then the signature as asked (live
    # run r4: a host clause on every signature could only find that host)
    check, signature = built.plan.signatures
    assert check.query == "-port:443 ssl.jarm:@E1 net:@E2"  # the converter's order
    assert check.search is False and "recall check of signature 1" in check.rationale
    assert signature.query == "-port:443 ssl.jarm:@E1" and signature.search is True
    assert built.kept == ["1c", "1"]
    # an IP written out is not a reference: refused, with where to find the references
    wrong = build(ahunt(sig(cond("@E1"), host="198.51.100.1")), digest, brief)
    assert wrong.plan.signatures == [] and "hosts (check_host)" in wrong.rejected[0][1]


def test_one_recall_check_per_wave_on_top_of_the_step_limit() -> None:
    # live run r7: two checks took the slots of two signatures
    jarm = counted_entity("jarm", JARM, None)
    host = Entity(id=uuid.uuid4(), type="ipv4", value="198.51.100.1", attributes={})
    digest, brief = unit_brief(jarm, host)
    four = [
        sig(cond("@E1"), cond(port, "port"), host="@E2") for port in ("80", "443", "8443", "9443")
    ]
    built = build(ahunt(*four), digest, brief)
    assert built.checks == 1 and built.kept == ["1c", "1", "2", "3", "4"]
    assert "one recall check per wave" in built.plan.signatures[2].rationale
    validated = validate_hunt(
        built.plan,
        digest,
        brief,
        wave=1,
        max_steps=4 + built.checks,  # what the hunt node passes
        searched=[],
        sources=("shodan", "zoomeye"),
        athar_built=True,
    )
    assert len(validated.steps) == 5 and not validated.rejected


def test_refusals_say_why_and_name_no_value() -> None:
    jarm = counted_entity("jarm", JARM, None)
    digest, brief = unit_brief(jarm)
    built = build(
        ahunt(
            sig(cond("@E9")),  # not in the brief
            sig(cond("2ad2ad0000"), cond("443", "port")),  # an invented value
            sig(cond("7443", "port")),  # a facet alone
            sig(cond("not-a-port", "port"), cond("@E1")),  # a facet value failing its validator
            sig(cond("@E1", negate=True)),  # only exclusions
        ),
        digest,
        brief,
    )
    assert built.plan.signatures == []
    assert [step for step, _ in built.rejected] == ["W1S1", "W1S2", "W1S3", "W1S4", "W1S5"]
    assert all(JARM not in reason for _, reason in built.rejected)
    assert len(built.parse_errors) == 5  # each goes back to the model once


def test_shodan_is_passed_over_when_it_cannot_or_should_not_run_it() -> None:
    jarm = counted_entity("jarm", JARM, None)
    digest, brief = unit_brief(jarm)
    search = ahunt(sig(cond("@E1"), cond("443", "port"), search=True))
    # no Shodan credit left: ZoomEye, the second scanner
    [s] = build(search, digest, brief, credits_left=0).plan.signatures
    assert s.source == "zoomeye" and s.query == "ssl.jarm=@E1 && port=443"
    assert "shodan: no Shodan credit left" in s.rationale
    # already searched on Shodan: proposing it again sends it to ZoomEye
    first = build(search, digest, brief).plan.signatures[0]
    parsed = validate_hunt(
        build(search, digest, brief).plan,
        digest,
        brief,
        wave=1,
        max_steps=3,
        searched=[],
        sources=("shodan", "zoomeye"),
        athar_built=True,
    ).steps[0]
    assert first.source == "shodan"
    from tia.engine.hunt import signature_key

    [again] = build(search, digest, brief, searched=[signature_key(parsed.query)]).plan.signatures
    assert again.source == "zoomeye" and "already searched on shodan" in again.rationale
    # Shodan-only facet (its headers hash): ZoomEye has no field, Shodan has no credit: refused
    headers = ahunt(sig(cond("@E1"), cond("-870841360", "http.headers_hash"), search=True))
    built = build(headers, digest, brief, credits_left=0)
    assert built.plan.signatures == [] and "no engine runs it whole" in built.rejected[0][1]


def test_a_signature_shodan_counted_on_no_host_goes_to_zoomeye() -> None:
    # The second scanner (T2.23.c), chosen by code from a fact of this run: Shodan's count was 0.
    from tia.engine.hunt import clause_keys

    jarm = counted_entity("jarm", JARM, None)
    digest, brief = unit_brief(jarm)
    count = ahunt(sig(cond("@E1"), cond("443", "port")))
    first = build(count, digest, brief)
    shodan_query = (
        validate_hunt(
            first.plan,
            digest,
            brief,
            wave=1,
            max_steps=3,
            searched=[],
            sources=("shodan", "zoomeye"),
            athar_built=True,
        )
        .steps[0]
        .query
    )
    empty = [clause_keys(shodan_query)]
    [s] = build_hunt(
        AtharHuntPlan.model_validate(count),
        digest,
        brief,
        wave=2,
        sources=("shodan", "zoomeye"),
        credits_left=1,
        searched=[],
        shodan_empty=empty,
    ).plan.signatures
    assert s.source == "zoomeye" and "Shodan counted it, or a broader one" in s.rationale
    # a narrower signature (one more condition: a host check) goes there too, an AND can only
    # count fewer hosts (live run r3: each refinement went back to Shodan and the waves ran out)
    host = Entity(id=uuid.uuid4(), type="ipv4", value="198.51.100.1", attributes={})
    digest2, brief2 = unit_brief(jarm, host)
    narrower = ahunt(sig(cond("@E1"), cond("443", "port"), host="@E2"))
    check, n = build_hunt(
        AtharHuntPlan.model_validate(narrower),
        digest2,
        brief2,
        wave=2,
        sources=("shodan", "zoomeye"),
        credits_left=1,
        searched=[],
        shodan_empty=empty,
    ).plan.signatures
    assert check.source == "zoomeye" and check.query == "ssl.jarm=@E1 && port=443 && ip=@E2"
    assert n.source == "zoomeye" and n.query == "ssl.jarm=@E1 && port=443"
    broader = ahunt(sig(cond("@E1")))
    [b] = build_hunt(
        AtharHuntPlan.model_validate(broader),
        digest,
        brief,
        wave=2,
        sources=("shodan", "zoomeye"),
        credits_left=1,
        searched=[],
        shodan_empty=empty,
    ).plan.signatures
    assert b.source == "shodan"  # broader than the empty one: Shodan may count it
    # without ZoomEye, Shodan stays the engine (nothing else could run it)
    [alone] = build_hunt(
        AtharHuntPlan.model_validate(count),
        digest,
        brief,
        wave=2,
        sources=("shodan",),
        credits_left=1,
        searched=[],
        shodan_empty=empty,
    ).plan.signatures
    assert alone.source == "shodan"


def test_a_withheld_token_is_used_by_reference_only() -> None:
    token = counted_entity("cert_cn", "secret-host-name", None)  # never cleared: withheld
    jarm = counted_entity("jarm", JARM, None)
    digest, brief = unit_brief(token, jarm, roles={"E1": frozenset({"issuer"})})
    assert "secret-host-name" not in brief.text and WITHHELD in brief.text
    built = build(ahunt(sig(cond("@E1"), cond("@E2"))), digest, brief)
    [signature] = built.plan.signatures
    assert "secret-host-name" not in signature.query
    assert signature.query == "ssl.cert.issuer.cn:@E1 ssl.jarm:@E2"
    # by value it is refused: the value never showed
    refused = build(ahunt(sig(cond("secret-host-name"))), digest, brief)
    assert refused.plan.signatures == [] and refused.rejected


def test_a_cleared_issuer_token_renders_on_both_engines() -> None:
    token = counted_entity("cert_cn", "mkcert ub@host", None, **CLEARED)
    digest, brief = unit_brief(token, roles={"E1": frozenset({"issuer"})})
    [s] = build(ahunt(sig(cond("@E1"), search=True)), digest, brief, credits_left=0).plan.signatures
    assert s.source == "zoomeye" and s.query == "ssl.cert.issuer.cn=@E1"


def test_step_ids_keep_the_models_numbers() -> None:
    assert renumber("W3S2", ["1", "4"]) == "W3S4"
    assert renumber("W3S2", ["4c", "4"]) == "W3S4"
    assert renumber("W3S1", ["4c", "4"]) == "W3S4c"  # the recall check of signature 4
    assert renumber("W3S9", ["1", "4"]) == "W3S9"  # unknown: unchanged


def test_v3_runs_only_with_the_flag() -> None:
    class Deps:
        hunt_athar = True

    class Session:
        deps = Deps()
        available = {"shodan": True}

    assert hunt_prompt_version(Session()) == HUNT_PROMPT_ATHAR  # type: ignore[arg-type]
    Deps.hunt_athar = False
    assert hunt_prompt_version(Session()) == 1  # type: ignore[arg-type]
    Session.available = {"shodan": True, "zoomeye": True}
    assert hunt_prompt_version(Session()) == 2  # type: ignore[arg-type]


# --- runs ---------------------------------------------------------------------------------------


async def test_a_v3_signature_is_counted_refined_then_searched_on_shodan(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = AgentPlanner(
        [
            STOP,
            athar_ref("jarm"),  # a free count
            athar_ref("jarm", cond("7443", "port"), search=True),  # refined by its facet
            lambda d: plan([], stop=True, reason="nothing to pivot on"),
            lambda d: ahunt(stop=True, reason="the signature was searched"),
        ]
    )
    facets = {"port": [{"value": 7443, "count": 3}]}
    source = shodan({"port:7443": 3, "ssl.jarm": 500}, seen, facets)
    deps, run_id, _ = await launch(client, memory_app, planner, source, max_api_credits=2)
    deps.hunt_athar = True
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    assert tasks(planner) == [
        "pivot_agent",
        "hunt_agent",
        "hunt_agent",
        "pivot_agent",
        "hunt_agent",
    ]
    assert "TIA's code writes the rule" in planner.prompts[1]  # hunt_agent@v3
    assert f"tls.jarm: {JARM} | shodan" in planner.prompts[1]
    assert [s.split()[0] for s in seen if "ssl.jarm" in s] == ["count", "count", "search"]
    assert f"ssl.jarm:{JARM} port:7443" in seen[-1]
    assert "port 7443 (3)" in planner.prompts[2]
    assert NEW_HOST in planner.prompts[3]
    events = await events_of(client, run_id)
    notes = [e[2].get("rationale", "") for e in events if e[1] == "pivot_planned"]
    assert any("[code: Athar -> shodan, exact]" in n for n in notes)
    assert events[-1][2]["credits_used"] == 1


async def test_a_signature_shodan_searched_goes_to_zoomeye_when_proposed_again(
    client: AsyncClient, memory_app: Any
) -> None:
    seen_shodan: list[str] = []
    seen: list[str] = []
    again = athar_ref("jarm", cond("443", "port"), search=True)
    planner = AgentPlanner(
        [
            STOP,
            again,  # Shodan: count, then search (one credit)
            lambda d: plan([], stop=True, reason="nothing to pivot on"),
            again,  # the same signature: code sends it to ZoomEye
            lambda d: plan([], stop=True, reason="nothing to pivot on"),
            lambda d: ahunt(stop=True, reason="both scanners searched"),
        ]
    )
    deps, run_id, _ = await launch(
        client, memory_app, planner, shodan({"port:443": 2}, seen_shodan), max_api_credits=2
    )
    deps.hunt_athar = True
    deps.sources = {**deps.sources, "zoomeye": zoomeye({"port=443": 3}, seen)}
    deps.daily_quotas = {**deps.daily_quotas, "zoomeye": 400}
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    assert [s.split()[0] for s in seen_shodan if "ssl.jarm" in s] == ["count", "search"]
    assert [s.split()[0] for s in seen] == ["1", "3"]  # ZoomEye: probe, then search
    assert all(f'ssl.jarm="{JARM}" && port=443' in s for s in seen)
    events = await events_of(client, run_id)
    notes = [e[2].get("rationale", "") for e in events if e[1] == "pivot_planned"]
    assert any("Athar -> zoomeye" in n and "already searched on shodan" in n for n in notes)
    assert events[-1][2]["credits_used"] == 1


def shodan_known(seen: list[str], ip: str = "198.51.100.1") -> Any:
    """Shodan answers: a count of 2, and a search that returns a host the case already holds."""
    import httpx

    from tests.test_hunt_agent import FIXTURES
    from tia.gateway.sources.shodan.client import ShodanSourceClient

    host = json.loads((FIXTURES / "host_8.8.8.8.json").read_text(encoding="utf-8"))
    match = {**host["data"][0], "ip_str": ip}

    def handler(request: httpx.Request) -> httpx.Response:
        path, query = request.url.path, request.url.params.get("query", "")
        if path.endswith("/count"):
            seen.append(f"count {query}")
            return httpx.Response(200, json={"total": 2, "facets": {}})
        if path.endswith("/search"):
            seen.append(f"search {query}")
            return httpx.Response(200, json={"total": 1, "matches": [match]})
        return httpx.Response(404, json={})

    return ShodanSourceClient(
        "k" * 32,
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )


async def test_a_shodan_search_with_nothing_new_goes_on_to_zoomeye_in_the_same_wave(
    client: AsyncClient, memory_app: Any
) -> None:
    """The model proposes the search once; code runs the second scanner by itself (live runs
    r8, r10: the model never proposed the same signature again)."""
    seen_shodan: list[str] = []
    seen: list[str] = []
    planner = AgentPlanner(
        [
            STOP,
            athar_ref("jarm", cond("443", "port"), search=True),
            lambda d: plan([], stop=True, reason="nothing to pivot on"),
            lambda d: ahunt(stop=True, reason="both scanners searched"),
        ]
    )
    deps, run_id, _ = await launch(
        client, memory_app, planner, shodan_known(seen_shodan), max_api_credits=2
    )
    deps.hunt_athar = True
    deps.sources = {**deps.sources, "zoomeye": zoomeye({"port=443": 3}, seen)}
    deps.daily_quotas = {**deps.daily_quotas, "zoomeye": 400}
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    assert [s.split()[0] for s in seen_shodan if "ssl.jarm" in s] == ["count", "search"]
    assert [s.split()[0] for s in seen] == ["1", "3"]  # ZoomEye: probe, then search
    assert all(f'ssl.jarm="{JARM}" && port=443' in s for s in seen)
    assert "194.113.233.97" in planner.prompts[2]  # ZoomEye's hosts reached the graph
    events = await events_of(client, run_id)
    planned = [e[2] for e in events if e[1] == "pivot_planned"]
    assert any("Shodan found no new host" in p.get("rationale", "") for p in planned)
    assert events[-1][2]["credits_used"] == 1  # the ZoomEye search spends no Shodan credit


async def test_a_shodan_search_that_finds_a_new_host_stays_on_shodan(
    client: AsyncClient, memory_app: Any
) -> None:
    seen: list[str] = []
    planner = AgentPlanner(
        [
            STOP,
            athar_ref("jarm", cond("443", "port"), search=True),
            lambda d: plan([], stop=True, reason="nothing to pivot on"),
            lambda d: ahunt(stop=True, reason="searched"),
        ]
    )
    deps, run_id, _ = await launch(
        client, memory_app, planner, shodan({"port:443": 3}, []), max_api_credits=2
    )
    deps.hunt_athar = True
    deps.sources = {**deps.sources, "zoomeye": zoomeye({"port=443": 3}, seen)}
    deps.daily_quotas = {**deps.daily_quotas, "zoomeye": 400}
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert seen == []  # Shodan found a new server: no second scanner
    assert NEW_HOST in planner.prompts[2]
