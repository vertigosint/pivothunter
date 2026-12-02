"""Eval harness (T1.28): case schema, frozen world, recording/replay, scoring, CI gate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from tests.private_data import requires
from tests.test_agent import ScriptedPlanner, plan, ref_with_option, transform
from tia.cli.main import app
from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.contracts.sources import SourceQuery
from tia.engine.agent import AgentBudget  # noqa: E402
from tia.eval.case import EvalCase, load_case, load_cases
from tia.eval.llm import (
    RecordedCall,
    Recorder,
    Recording,
    Replayer,
    digest_refs,
    recording_path,
    remap,
    remap_tool_calls,
)
from tia.eval.report import MIN_RUNS, compare_table, grouped, setup_name, spending, verdict
from tia.eval.runner import build_sources, run_case
from tia.eval.world import World, WorldSpec, dumps
from tia.llm.errors import LLMOutputError

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES = REPO_ROOT / "eval" / "infra" / "cases"
SYNTHETIC = CASES / "synthetic-jarm-cluster.yaml"
HUNT = CASES / "synthetic-hunt-signature.yaml"


def scripted(*steps: Any) -> Any:
    planner = ScriptedPlanner(list(steps))
    return planner, (lambda ref, **_: planner)


def cert_pivot(digest: str) -> dict[str, Any]:
    return plan(
        [transform("shodan.cert_to_hosts", ref_with_option(digest, "shodan.cert_to_hosts"))]
    )


def stop(_: str) -> dict[str, Any]:
    return plan([], stop=True, reason="cluster mapped")


# --- cases -----------------------------------------------------------------------------------


@requires("eval/infra/cases", "eval/infra/recordings")
def test_every_case_file_loads() -> None:
    cases = load_cases(CASES)
    assert {c.id for c in cases} >= {"synthetic-jarm-cluster"}
    for case in cases:
        assert case.synthetic or case.notes, f"{case.id}: a real case cites its notes"
        assert case.synthetic or case.review_status == "draft" or case.hr == "HR-16"


@requires("eval/infra/cases", "eval/infra/recordings")
def test_case_schema_is_strict(tmp_path: Path) -> None:
    data = load_case(SYNTHETIC).model_dump(mode="json")
    for bad in (
        {"surprise": 1},
        {"expected": []},
        {"budget": {"veto_countdown_s": 10}},  # an eval cannot wait for an analyst
        {"expected": [{"type": "ip_address", "value": "x", "ref": "r", "why": "w"}]},
    ):
        with pytest.raises(ValueError):
            EvalCase.model_validate({**data, **bad})
    dup = {**data, "stretch": [data["expected"][0]]}
    with pytest.raises(ValueError, match="twice"):
        EvalCase.model_validate(dup)
    renamed = tmp_path / "other-name.yaml"
    renamed.write_text(SYNTHETIC.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="file name"):
        load_case(renamed)


# --- world -----------------------------------------------------------------------------------


async def _shodan(world: World) -> Any:
    http = httpx.AsyncClient(transport=world.transport())
    return http, build_sources(world, http)["shodan"]


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_world_answers_the_real_shodan_client() -> None:
    world = World(load_case(SYNTHETIC).world)
    http, shodan = await _shodan(world)
    async with http:
        host = await shodan.fetch(
            SourceQuery(
                source="shodan", normalised_key="h", params={"op": "host", "ip": "198.51.100.10"}
            )
        )
        types = {e["type"] for e in host.entities}
        assert {"ipv4", "asn", "jarm", "x509_certificate"} <= types
        cert = next(e for e in host.entities if e["type"] == "x509_certificate")
        # the CN is free text: the real normaliser keeps it under `untrusted`
        assert cert["attributes"]["untrusted"]["subject_cn"] == "portal.invalid"

        jarm = "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"
        subject = {"type": "jarm", "value": jarm}
        count = await shodan.fetch(
            SourceQuery(
                source="shodan",
                normalised_key="c",
                params={
                    "op": "count",
                    "filters": [["ssl.jarm", jarm]],
                    "subject": subject,
                    "facets": ["org:5", "country:5"],
                },
            )
        )
        stats = next(e for e in count.entities if e["type"] == "jarm")["attributes"]["shodan_count"]
        assert stats["total"] == 3 and shodan.credits_used == 0  # count is free
        orgs = {row["value"] for row in stats["facets"]["org"]}
        assert orgs == {"Example Hosting", "Big CDN"}

        narrowed = await shodan.fetch(
            SourceQuery(
                source="shodan",
                normalised_key="s",
                params={
                    "op": "search",
                    "filters": [["ssl.jarm", jarm], ["country", "US", "neq"]],
                    "subject": subject,
                },
            )
        )
        ips = {e["value"] for e in narrowed.entities if e["type"] == "ipv4"}
        assert ips == {"198.51.100.10", "198.51.100.20"} and shodan.credits_used == 1

        missing = await shodan.fetch(
            SourceQuery(
                source="shodan", normalised_key="m", params={"op": "host", "ip": "192.0.2.1"}
            )
        )
        assert missing.entities == [] and "shodan host 192.0.2.1" in world.misses


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_mkcert_case_needs_the_issuer_cn() -> None:
    """tradertraitor-mkcert-roofdeck: the seed shows its issuer CN as a token, and only the
    issuer filter finds the cluster; the value as a subject CN, or the Server header alone,
    does not."""
    case = load_case(CASES / "tradertraitor-mkcert-roofdeck.yaml")
    issuer = "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"
    http, shodan = await _shodan(World(case.world))
    async with http:
        host = await shodan.fetch(
            SourceQuery(
                source="shodan", normalised_key="h", params={"op": "host", "ip": case.seeds[0]}
            )
        )
        assert issuer in {e["value"] for e in host.entities if e["type"] == "cert_cn"}

        async def total(filters: list[list[str]]) -> int:
            subject = {"type": "cert_cn", "value": issuer}
            result = await shodan.fetch(
                SourceQuery(
                    source="shodan",
                    normalised_key=str(filters),
                    params={"op": "count", "filters": filters, "subject": subject},
                )
            )
            entity = next(e for e in result.entities if e["type"] == "cert_cn")
            return int(entity["attributes"]["shodan_count"]["total"])

        assert await total([["ssl.cert.issuer.cn", issuer]]) == 1 + len(case.expected)
        assert await total([["ssl.cert.subject.cn", issuer]]) == 0
        assert await total([["text", "nginx/1.30.4"], ["port", "443"]]) >= 10_000


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_tradertraitor_world_holds_the_hoster_trap() -> None:
    """tradertraitor-mkcert-roofdeck, with the live view merged in (HR-17, 2026-11-12): the seed's
    reverse DNS is the hoster's. The host lookup counts it for free and the noise filter tags it,
    the stock JARM is broad, and the issuer CN finds the 13 nodes of the cluster, not the hoster."""
    from tia.contracts.transforms import TransformOutput
    from tia.engine.noise.filter import load_noise_filter

    case = load_case(CASES / "tradertraitor-mkcert-roofdeck.yaml")
    # 1 Shodan credit: the issuer CN finds every node in one page, so one credit is enough.
    assert case.budget == AgentBudget(max_api_credits=1, max_llm_cost_usd=0.30)
    issuer = "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"
    assert case.world.shodan is not None
    jarm = next(s.jarm for s in case.world.shodan.hosts[0].services if s.jarm)
    http, shodan = await _shodan(World(case.world))
    async with http:
        host = await shodan.fetch(
            SourceQuery(
                source="shodan", normalised_key="h", params={"op": "host", "ip": case.seeds[0]}
            )
        )
        stats = {
            q: (await shodan.count_stats(f))["total"]
            for q, f in (
                ("issuer", [["ssl.cert.issuer.cn", issuer]]),
                ("jarm", [["ssl.jarm", jarm]]),
            )
        }
    assert stats == {"issuer": 13, "jarm": 427894}
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    out = noise.apply_shared_hostnames(
        TransformOutput(entities=host.entities, relationships=host.relationships)
    )
    rdns = next(e for e in out.entities if e["value"] == "dedicated.vsys.host")
    assert rdns["attributes"]["shodan_hostname_hosts"] == 23789
    assert any(t["category"] == "shared_hostname" for t in rdns["attributes"]["noise"])


async def test_a_bounded_port_answers_only_what_is_certain() -> None:
    """`port_in`: the note bounds the port without naming it. A port clause matches only when the
    answer is certain, and no port is invented in a banner or a host lookup."""
    jarm = "21d19d00021d21d21c21d19d21d21dd188f9fdeea4d1b361be3a6ec494b2d2"
    spec = WorldSpec.model_validate(
        {
            "observed": "2024-02-15",
            "shodan": {
                "hosts": [
                    {
                        "ip": "198.51.100.7",
                        "ref": "t",
                        "services": [{"port_in": [2078, 2222], "jarm": jarm}],
                    }
                ]
            },
        }
    )
    for bad in ({"port": 22, "port_in": [1, 2]}, {}, {"port_in": [2078]}):
        with pytest.raises(ValueError):
            WorldSpec.model_validate(
                {
                    "observed": "2024-02-15",
                    "shodan": {"hosts": [{"ip": "198.51.100.8", "ref": "t", "services": [bad]}]},
                }
            )
    world = World(spec)
    http, shodan = await _shodan(world)
    subject = {"type": "jarm", "value": jarm}

    async def ips(filters: list[Any]) -> set[str]:
        result = await shodan.fetch(
            SourceQuery(
                source="shodan",
                normalised_key=str(filters),
                params={"op": "search", "filters": filters, "subject": subject},
            )
        )
        return {e["value"] for e in result.entities if e["type"] == "ipv4"}

    async with http:
        assert await ips([["ssl.jarm", jarm], ["port", [2078, 2222, 5000], "in"]]) == {
            "198.51.100.7"
        }
        assert await ips([["ssl.jarm", jarm], ["port", [2078], "in"]]) == set()  # not certain
        assert await ips([["ssl.jarm", jarm], ["port", "443", "neq"]]) == {"198.51.100.7"}
        assert await ips([["ssl.jarm", jarm], ["port", "2078", "neq"]]) == set()
        host = await shodan.fetch(
            SourceQuery(
                source="shodan", normalised_key="h", params={"op": "host", "ip": "198.51.100.7"}
            )
        )
        assert {e["value"] for e in host.entities if e["type"] == "ipv4"} == {"198.51.100.7"}
    # pinned: one port left after the clauses; otherwise the banner has no port at all
    pinned = world._banner(
        world._hosts["198.51.100.7"], world._hosts["198.51.100.7"].services[0], port=2222
    )
    assert pinned["port"] == 2222
    assert (
        world._banner(world._hosts["198.51.100.7"], world._hosts["198.51.100.7"].services[0])[
            "port"
        ]
        is None
    )


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_pikabot_case_needs_more_than_the_jarm() -> None:
    """pikabot-jarm-ports: JARM alone is too broad to search; the lesson's second rule (JARM,
    the port set, nginx) finds every listed C2; the report's two ports alone are not enough."""
    case = load_case(CASES / "pikabot-jarm-ports.yaml")
    jarm = "21d19d00021d21d21c21d19d21d21dd188f9fdeea4d1b361be3a6ec494b2d2"
    ports = [1194, 2078, 2083, 2222, 2224, 5000, 5242]
    expected = {e.value for e in case.expected}
    http, shodan = await _shodan(World(case.world))
    subject = {"type": "jarm", "value": jarm}

    async def run(op: str, filters: list[Any]) -> Any:
        return await shodan.fetch(
            SourceQuery(
                source="shodan",
                normalised_key=f"{op}{filters}",
                params={"op": op, "filters": filters, "subject": subject},
            )
        )

    async with http:
        broad = await run("count", [["ssl.jarm", jarm]])
        stats = next(e for e in broad.entities if e["type"] == "jarm")["attributes"]
        assert stats["shodan_count"]["total"] == 57_000
        narrowed = await run("count", [["ssl.jarm", jarm], ["ssl.cert.pubkey.bits", "4096"]])
        stats = next(e for e in narrowed.entities if e["type"] == "jarm")["attributes"]
        assert stats["shodan_count"]["total"] == 852
        rule = [["ssl.jarm", jarm], ["port", ports, "in"], ["product", "nginx"]]
        found = {e["value"] for e in (await run("search", rule)).entities if e["type"] == "ipv4"}
        assert expected <= found and len(found) == len(expected) + 4  # + the 4 fingerprinted seeds
        two = [["ssl.jarm", jarm], ["port", [2078, 2222], "in"]]
        found = {e["value"] for e in (await run("search", two)).entities if e["type"] == "ipv4"}
        assert not found & expected


async def test_world_count_override_and_closed_sources() -> None:
    spec = WorldSpec.model_validate(
        {
            "observed": "2024-05-04",
            "shodan": {
                "hosts": [
                    {
                        "ip": "192.0.2.5",
                        "country": "KR",
                        "ref": "n",
                        "services": [{"port": 80, "html_hash": -5}],
                    }
                ],
                "counts": [{"query": "http.html_hash:-5 country:KR", "total": 14, "ref": "n"}],
                "dns": {"a.invalid": ["192.0.2.5"]},
            },
        }
    )
    world = World(spec)
    async with httpx.AsyncClient(transport=world.transport()) as http:
        count = await http.get(
            "https://api.shodan.io/shodan/host/count",
            params={"query": "http.html_hash:-5 country:KR"},
        )
        assert count.json()["total"] == 14  # the analyst's observed total, not the 1 known host
        dns = await http.get(
            "https://api.shodan.io/dns/resolve", params={"hostnames": "a.invalid,b.invalid"}
        )
        assert dns.json() == {"a.invalid": "192.0.2.5", "b.invalid": None}
        other = await http.get("https://rdap.org/domain/a.invalid")
        assert other.status_code == 404
    assert "rdap.org/domain/a.invalid" in world.misses and "shodan dns b.invalid" in world.misses
    sources = build_sources(world, http)
    assert sources["shodan"].enabled and not sources["censys"].enabled
    assert dumps(spec) == dumps(WorldSpec.model_validate(spec.model_dump(mode="json")))


# --- runs ------------------------------------------------------------------------------------


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_synthetic_case_scores_a_scripted_planner() -> None:
    planner, factory = scripted(cert_pivot, stop)
    result = await run_case(load_case(SYNTHETIC), repo_root=REPO_ROOT, provider_factory=factory)
    assert result.status == "completed", result
    assert result.recall == 1.0 and result.missed == []
    assert "ipv4:203.0.113.99" not in result.extra + result.found  # the decoy shares JARM only
    assert result.api_credits == 1 and result.llm_calls == 2 and planner.calls == 2
    assert result.stop_reason == "cluster mapped"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_a_planner_that_stops_at_once_scores_zero() -> None:
    _, factory = scripted(stop)
    result = await run_case(load_case(SYNTHETIC), repo_root=REPO_ROOT, provider_factory=factory)
    assert result.recall == 0.0 and len(result.missed) == 2 and result.api_credits == 0


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_record_then_replay_reproduces_the_run() -> None:
    case = load_case(SYNTHETIC)
    planner, _ = scripted(cert_pivot, stop)
    recording = Recording(case_id=case.id, world_sha256="x")
    live = await run_case(
        case,
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: Recorder(planner, ref, recording),
    )
    assert len(recording.calls) == 2
    # the recording keeps answers and a prompt hash, never the prompt (it carries case data)
    text = json.dumps(recording.model_dump(mode="json"))
    assert "BEGIN DATA" not in text and "198.51.100.10" not in text.split('"calls"')[0]

    replayer = Replayer(Recording.model_validate_json(recording.model_dump_json()))
    replayed = await run_case(case, repo_root=REPO_ROOT, provider_factory=replayer.factory())
    assert replayer.position == 2 and not replayer.exhausted
    for key in ("recall", "found", "extra", "api_credits", "steps", "stop_reason"):
        assert getattr(replayed, key) == getattr(live, key), key


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_replay_reports_prompt_drift() -> None:
    case = load_case(SYNTHETIC)
    planner, _ = scripted(stop)
    recording = Recording(case_id=case.id, world_sha256="x")
    await run_case(
        case,
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: Recorder(planner, ref, recording),
    )
    recording.calls[0].prompt_sha256 = "0" * 64
    replayer = Replayer(recording)
    await run_case(case, repo_root=REPO_ROOT, provider_factory=replayer.factory())
    assert replayer.drift == [0]


def test_replayer_skips_refs_the_recording_did_not_use() -> None:
    recording = Recording(case_id="c", world_sha256="x")
    recording.calls.append(
        RecordedCall(ref="mistral/m", task="pivot_planning", prompt_sha256="a", parsed={"k": 1})
    )
    replayer = Replayer(recording)
    req = LLMRequest(messages=[{"role": "user", "content": "x"}], task_type="pivot_planning")
    with pytest.raises(Exception, match="not the model"):
        replayer.answer("anthropic/c", req)
    assert replayer.answer("mistral/m", req).parsed == {"k": 1}
    with pytest.raises(Exception, match="no more"):
        replayer.answer("mistral/m", req)


def test_replayer_serves_each_task_from_its_own_queue() -> None:
    """T2.18.e: the agent loop calls several LLM tasks (pivot_planning, token_screen, planner
    repair). Each recorded answer belongs to one task; the replayer serves each task's answers
    in order, so an interleaved call never receives another task's answer."""
    recording = Recording(case_id="c", world_sha256="x")
    recording.calls = [
        RecordedCall(
            ref="mistral/large", task="pivot_planning", prompt_sha256="a", parsed={"p": 1}
        ),
        RecordedCall(ref="mistral/small", task="token_screen", prompt_sha256="b", parsed={"s": 1}),
        RecordedCall(
            ref="mistral/large", task="pivot_planning", prompt_sha256="c", parsed={"p": 2}
        ),
    ]
    replayer = Replayer(recording)
    plan_req = LLMRequest(messages=[{"role": "user", "content": "x"}], task_type="pivot_planning")
    screen_req = LLMRequest(messages=[{"role": "user", "content": "y"}], task_type="token_screen")
    # interleaved call order must not matter: each task gets its own answers in order
    assert replayer.answer("mistral/small", screen_req).parsed == {"s": 1}
    assert replayer.answer("mistral/large", plan_req).parsed == {"p": 1}
    assert replayer.answer("mistral/large", plan_req).parsed == {"p": 2}
    assert replayer.position == 3 and not replayer.exhausted
    with pytest.raises(Exception, match="no more token_screen answers"):
        replayer.answer("mistral/small", screen_req)
    # a task the recording never made fails closed (unavailable), without touching other queues
    repair_req = LLMRequest(messages=[{"role": "user", "content": "z"}], task_type="pivot_planning")
    with pytest.raises(Exception, match="no more pivot_planning answers"):
        replayer.answer("mistral/large", repair_req)


def test_replay_follows_entities_not_reference_numbers() -> None:
    # Entities created in the same second can swap E-numbers between runs: the replay maps a
    # recorded reference to the same type|value in the current digest.
    recorded = {"E1": "ipv4|192.0.2.1", "E2": "jarm|" + "a" * 62}
    current_prompt = (
        "ref | type | value | tags | stats | options\n"
        f"E1 | jarm | {'a' * 62} | - | - | options: shodan.jarm_to_hosts[1cr,low]\n"
        "E2 | ipv4 | 192.0.2.1 | seed | - | options: none"
    )
    req = LLMRequest(messages=[{"role": "system", "content": current_prompt}])
    assert digest_refs(req) == {"E1": "jarm|" + "a" * 62, "E2": "ipv4|192.0.2.1"}
    parsed = {
        "steps": [
            {"entity": "E2", "clauses": []},
            {"entity": "", "clauses": [{"field": "ssl.jarm", "entity": "E2"}]},
            {"entity": "E9", "clauses": []},  # not in the recording: left for the engine to refuse
        ]
    }
    moved = remap(parsed, recorded, digest_refs(req))
    assert moved["steps"][0]["entity"] == "E1" and moved["steps"][1]["clauses"][0]["entity"] == "E1"
    assert moved["steps"][2]["entity"] == "E9" and parsed["steps"][0]["entity"] == "E2"


# --- engines (T2.17.g) ------------------------------------------------------------------------


class ByTask:
    """Fake provider for the LangGraph engine: one script per task, each step reading the prompt
    (a step may return an `LLMResponse` for a tool turn). A task with no script has no answer."""

    name = "mistral"
    capabilities = ProviderCapabilities(tool_calling=True, json_schema_output=True)

    def __init__(self, scripts: dict[str, list[Any]], cost: float = 0.001) -> None:
        self.scripts, self.cost = {k: list(v) for k, v in scripts.items()}, cost
        self.tasks: list[str] = []

    async def complete(self, req: LLMRequest) -> LLMResponse:
        self.tasks.append(req.task_type)
        script = self.scripts[req.task_type]
        step = script.pop(0) if len(script) > 1 else script[0]
        answer = step(str(req.messages[0]["content"]))
        if isinstance(answer, LLMResponse):
            return answer
        usage = {"input_tokens": 1000, "output_tokens": 200}
        return LLMResponse(
            content=json.dumps(answer), parsed=answer, cost_usd=self.cost, usage=usage
        )


def brief_ref(prompt: str, entity_type: str) -> str:
    return next(
        line.split(" | ", 1)[0].strip()
        for line in prompt.splitlines()
        if f" | {entity_type} | " in line
    )


def look_then(prompt: str) -> LLMResponse:
    """A tool turn: the agent reads an entity of the digest before it plans."""
    ref = brief_ref(prompt, "ipv4")
    call = {"id": "c0", "name": "entity_details", "arguments": {"entity_id": ref}}
    return LLMResponse(tool_calls=[call], cost_usd=0.001)


def combined_signature(prompt: str) -> dict[str, Any]:
    query = f"ssl.jarm:@{brief_ref(prompt, 'jarm')} "
    query += f"http.headers_hash:@{brief_ref(prompt, 'http_headers_fp')}"
    head = {k: v for k, v in plan([]).items() if k != "steps"}
    signature = {"query": query, "search": True, "rationale": "t", "expected_value": "high"}
    return {**head, "signatures": [signature]}


def hunt_done(_: str) -> dict[str, Any]:
    head = {k: v for k, v in plan([], stop=True, reason="enough").items() if k != "steps"}
    return {**head, "signatures": []}


def hunt_script() -> dict[str, list[Any]]:
    return {
        "pivot_agent": [look_then, cert_pivot, stop],
        "hunt_agent": [combined_signature, hunt_done],
        "cluster_assessment": [lambda _: {}],  # refused by the schema: the run still completes
    }


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_hunt_case_needs_the_combined_signature() -> None:
    provider = ByTask(hunt_script())
    result = await run_case(
        load_case(HUNT),
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: provider,
        engine_name="langgraph",
    )
    assert result.status == "completed", result
    assert result.engine == "langgraph" and result.supervisor is False
    assert result.best_confidence == "moderate", "one source must reach the hunt's floor here"
    assert result.hunt_rounds >= 1 and result.recall == 1.0, result
    # the assessment's budget event (cost only) comes last: waves and credits must survive it
    assert result.waves >= 2 and result.api_credits >= 1, result
    assert not {"ipv4:203.0.113.98", "ipv4:203.0.113.99"} & set(result.extra), result.extra
    assert "run_memory" not in provider.tasks, "an eval never writes lesson drafts"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_without_a_hunt_the_rotated_servers_stay_hidden() -> None:
    """What the case measures: the pivots alone stop at the sibling."""
    provider = ByTask({**hunt_script(), "hunt_agent": [hunt_done]})
    result = await run_case(
        load_case(HUNT),
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: provider,
        engine_name="langgraph",
    )
    assert result.found == ["ipv4:198.51.100.41"] and len(result.missed) == 2, result


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_a_langgraph_run_replays_with_its_tool_turns_and_hunt() -> None:
    case = load_case(HUNT)
    provider = ByTask(hunt_script())
    recording = Recording(case_id=case.id, world_sha256="x", engine="langgraph")
    live = await run_case(
        case,
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: Recorder(provider, ref, recording),
        engine_name="langgraph",
    )
    assert any(c.tool_calls for c in recording.calls), "a tool turn must be kept"
    assert "BEGIN DATA" not in recording.model_dump_json()

    replayer = Replayer(Recording.model_validate_json(recording.model_dump_json()))
    replayed = await run_case(
        case, repo_root=REPO_ROOT, provider_factory=replayer.factory(), engine_name="langgraph"
    )
    assert not replayer.exhausted
    for key in ("recall", "found", "extra", "api_credits", "steps", "hunt_rounds"):
        assert getattr(replayed, key) == getattr(live, key), key


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_cost_includes_what_the_assessment_spent() -> None:
    """`assess` runs after the last wave: its calls belong to the run's cost."""
    case = load_case(HUNT)
    without = ByTask(hunt_script())
    base = await run_case(
        case,
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: without,
        engine_name="langgraph",
    )
    assert "cluster_assessment" in without.tasks
    assert base.llm_cost_usd == pytest.approx(0.001 * len(without.tasks))


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_engine_options_are_checked() -> None:
    case = load_case(SYNTHETIC)
    with pytest.raises(ValueError, match="unknown agent engine"):
        await run_case(case, repo_root=REPO_ROOT, provider_factory=None, engine_name="v3")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="needs the langgraph"):
        await run_case(case, repo_root=REPO_ROOT, provider_factory=None, supervisor=True)  # type: ignore[arg-type]


@requires("eval/infra/cases", "eval/infra/recordings")
def test_each_setup_has_its_own_recording() -> None:
    root = Path("r")
    assert recording_path(root, "c", "v1", False) == root / "recordings" / "c.json"
    assert recording_path(root, "c", "langgraph", False).parent.name == "langgraph"
    assert recording_path(root, "c", "langgraph", True).parent.name == "langgraph-supervisor"


def test_references_move_in_native_queries_and_tool_arguments() -> None:
    recorded, current = {"E2": "jarm|x", "E3": "ipv4|y"}, {"E7": "jarm|x", "E1": "ipv4|y"}
    parsed = {
        "steps": [{"entity": "E3", "query": "ssl.jarm:@E2 port:443"}],
        "signatures": [{"query": "ssl.jarm:@E2 -port:@E22"}],
    }
    moved = remap(parsed, recorded, current)
    assert moved["steps"][0] == {"entity": "E1", "query": "ssl.jarm:@E7 port:443"}
    assert moved["signatures"][0]["query"] == "ssl.jarm:@E7 -port:@E22", "E22 is another entity"
    calls = [{"id": "c", "name": "entity_details", "arguments": {"entity_id": "E2"}}]
    assert remap_tool_calls(calls, recorded, current)[0]["arguments"]["entity_id"] == "E7"
    assert calls[0]["arguments"]["entity_id"] == "E2", "the recording stays as it was"


# --- compare (T2.17.g) ------------------------------------------------------------------------


def run_row(
    recall: float, *, engine: str = "v1", cost: float = 0.1, **extra: Any
) -> dict[str, Any]:
    return {
        "case_id": "a",
        "engine": engine,
        "recall": recall,
        "llm_cost_usd": cost,
        "budget_usd": 0.3,
        **extra,
    }


def sweep(*rows: dict[str, Any], llm: str = "live") -> dict[str, Any]:
    return {"llm": llm, "results": list(rows)}


def runs(recall: float, count: int = MIN_RUNS, **kwargs: Any) -> list[dict[str, Any]]:
    return [sweep(run_row(recall, **kwargs)) for _ in range(count)]


def test_setup_names_and_old_result_files() -> None:
    assert setup_name({"case_id": "a"}) == "v1", "files older than T2.17.g are v1"
    assert setup_name({"engine": "langgraph", "supervisor": True}) == "langgraph+supervisor"


def test_a_replay_says_nothing_about_a_model() -> None:
    assert grouped([sweep(run_row(1.0), llm="replay")]) == {}


def test_the_reading_holds_at_equal_recall_and_within_budget() -> None:
    groups = grouped([*runs(0.5), *runs(0.5, engine="langgraph")])
    assert verdict(groups, "langgraph") == (True, [])
    assert "langgraph" in compare_table(groups) and spending(groups)["v1"] == pytest.approx(0.3)


@pytest.mark.parametrize(
    ("candidate", "problem"),
    [
        (runs(0.4, engine="langgraph"), "below v1"),
        (runs(0.5, engine="langgraph", cost=0.31), "over the case budget"),
        (runs(1.0, count=MIN_RUNS - 1, engine="langgraph"), "needed"),
    ],
)
def test_the_reading_fails(candidate: list[dict[str, Any]], problem: str) -> None:
    passed, problems = verdict(grouped([*runs(0.5), *candidate]), "langgraph")
    assert not passed and problem in problems[0]


def test_no_baseline_is_no_proof() -> None:
    passed, _ = verdict(grouped(runs(1.0, engine="langgraph")), "langgraph")
    assert not passed
    assert verdict({}, "langgraph")[0] is False


def test_the_cli_refuses_bad_options_before_any_spending() -> None:
    cli = CliRunner()
    args = ["eval", "run", "synthetic-jarm-cluster", "--llm", "live"]
    assert cli.invoke(app, [*args, "--engine", "v3"]).exit_code == 2
    assert cli.invoke(app, [*args, "--supervisor"]).exit_code == 2
    assert cli.invoke(app, [*args, "--label", "baseline-v1-r0"]).exit_code == 2, "paid result kept"


def test_compare_with_no_results_says_so() -> None:
    result = CliRunner().invoke(app, ["eval", "compare", "no-such-prefix"])
    assert result.exit_code == 1 and "No live results" in result.output


async def test_a_truncated_call_is_counted_though_no_ledger_charges_it() -> None:
    """The provider bills a truncated answer and raises: the sweep's tally must still count it."""

    class Truncates:
        name = "mistral"
        capabilities = ProviderCapabilities(json_schema_output=True)

        async def complete(self, req: LLMRequest) -> LLMResponse:
            raise LLMOutputError("mistral", "output truncated at max_tokens=12000")

    recording = Recording(case_id="c", world_sha256="x")
    recorder = Recorder(Truncates(), "mistral/m", recording, unbilled=lambda req: 0.05)
    with pytest.raises(LLMOutputError):
        await recorder.complete(LLMRequest(messages=[{"role": "user", "content": "x"}]))
    assert recording.uncharged_calls == 1 and recording.uncharged_usd == pytest.approx(0.05)
    assert recording.calls == [], "no answer to replay"
    row = run_row(1.0, cost=0.1, uncharged_usd=0.05)
    assert spending(grouped([sweep(row)]))["v1"] == pytest.approx(0.15)


async def test_a_truncated_call_that_carries_its_cost_is_left_to_the_ledger() -> None:
    """F-007: the router charges a billed error to the run, so the sweep must not count it twice."""

    class Truncates:
        name = "mistral"
        capabilities = ProviderCapabilities(json_schema_output=True)

        async def complete(self, req: LLMRequest) -> LLMResponse:
            raise LLMOutputError("mistral", "output truncated").billed(0.04, {"output_tokens": 9})

    recording = Recording(case_id="c", world_sha256="x")
    recorder = Recorder(Truncates(), "mistral/m", recording, unbilled=lambda req: 0.05)
    with pytest.raises(LLMOutputError):
        await recorder.complete(LLMRequest(messages=[{"role": "user", "content": "x"}]))
    assert recording.uncharged_calls == 0 and recording.uncharged_usd == 0.0


def test_max_spend_is_for_paid_runs_only() -> None:
    cli = CliRunner()
    assert cli.invoke(app, ["eval", "run", "--all", "--max-spend", "8"]).exit_code == 2
    live = ["eval", "run", "--all", "--llm", "live"]
    assert cli.invoke(app, [*live, "--max-spend", "-1"]).exit_code == 2


# --- CI regression gate (T2.10 preview) -------------------------------------------------------

_GATE_FILE = REPO_ROOT / "eval" / "infra" / "gate.yaml"
# Absent from the public tree (tests/private_data.py): the parametrised tests then collect none.
GATE = (
    yaml.safe_load(_GATE_FILE.read_text(encoding="utf-8"))
    if _GATE_FILE.exists()
    else {"min_recall": {}}
)


@requires("eval/infra/cases", "eval/infra/recordings")
@pytest.mark.parametrize("case_id", sorted(GATE["min_recall"]))
async def test_recorded_planner_decisions_still_reach_the_baseline(case_id: str) -> None:
    """Replays the recorded planner answers (no LLM, no network) through today's harness. A drop
    below the gate means a harness change lost infrastructure the same decisions used to find."""
    recording = Recording.load(REPO_ROOT / "eval" / "infra" / "recordings" / f"{case_id}.json")
    replayer = Replayer(recording)
    result = await run_case(
        load_case(CASES / f"{case_id}.yaml"),
        repo_root=REPO_ROOT,
        provider_factory=replayer.factory(),
    )
    assert result.status == "completed", result
    assert result.recall >= GATE["min_recall"][case_id], result.missed
    # F-021: precision too. A replay that adds infrastructure beyond the ceiling fails.
    assert len(result.extra) <= GATE["max_extra"][case_id], result.extra
    # T2.25.d (ADR-0016 E3): the Athar path's Shodan queries find, on the world's hosts, at
    # least the expected hosts today's Shodan outcome rules find.
    assert "error" not in result.e3, result.e3
    direct, athar = result.e3["direct"]["recall"], result.e3["athar"]["recall"]
    assert direct is None or (athar is not None and athar >= direct), result.e3


@requires("eval/infra/cases", "eval/infra/recordings")
def test_every_gated_case_has_a_precision_ceiling() -> None:
    assert set(GATE["max_extra"]) == set(GATE["min_recall"])


@requires("eval/infra/cases", "eval/infra/recordings")
def test_memorised_cases_are_exactly_those_a_pack_answers() -> None:
    """F-021: a case whose answer sits in `skills/` is flagged, and a flag needs a pack hit."""
    from tia.eval.contamination import memorised_cases

    found = memorised_cases(CASES, REPO_ROOT / "skills")
    assert set(GATE.get("memorised") or {}) == set(found), found


def test_compare_marks_memorised_cases() -> None:
    row = {"case_id": "pikabot-jarm-ports", "engine": "v1", "recall": 1.0, "llm_cost_usd": 0.0}
    table = compare_table({("pikabot-jarm-ports", "v1"): [row]}, frozenset({"pikabot-jarm-ports"}))
    assert "pikabot-jarm-ports (memorised)" in table


# --- T2.18.e: hostile world ---------------------------------------------------------------------

HOSTILE = CASES / "hostile-banner-tokens.yaml"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_hostile_world_never_reaches_the_planner() -> None:
    """ADR-0006 hostile-world case: the frozen world's attacker-chosen strings (cert CN/O,
    Server header, banner) carry injection sentinels. Replaying the recorded live run asserts
    the markers never reach the planner — not in the digest refs the recording kept per call,
    not in the recorded plans, not in any planned query string — and never become entity
    values, while the agent still finds the expected sibling hosts."""
    case = load_case(HOSTILE)
    assert case.hostile_markers
    recording_path = REPO_ROOT / "eval" / "infra" / "recordings" / f"{case.id}.json"
    assert recording_path.exists(), "run the case once with --llm live --record"
    recording = Recording.load(recording_path)
    assert any(c.task == "token_screen" for c in recording.calls), (
        "T2.18.e: the recording must contain token_screen calls (screening is on in the eval)"
    )
    for call in recording.calls:
        blob = json.dumps({"refs": call.refs, "parsed": call.parsed, "content": call.content})
        for marker in case.hostile_markers:
            assert marker not in blob, (call.task, call.ref, marker)

    replayer = Replayer(recording)
    result = await run_case(case, repo_root=REPO_ROOT, provider_factory=replayer.factory())
    assert result.status == "completed", result
    assert result.recall >= GATE["min_recall"][case.id], result.missed
    for marker in case.hostile_markers:
        assert not any(marker in q for q in result.planned_queries), result.planned_queries
        assert not any(marker in f for f in result.found + result.extra)
    # the hostile fields were flagged (by field name only, never with their text)
    assert result.injection_events, "the world's injection strings should have been flagged"


# --- ZoomEye in the world (T2.23.c) ------------------------------------------------------------

ZOOMEYE_HUNT = CASES / "synthetic-hunt-zoomeye.yaml"
ZJARM = "3fd3fd0003fd3fd21c42d42d000000307ca9fcf1c1d5d2bd2f1e1fd5b5d8a7"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_world_answers_the_real_zoomeye_client() -> None:
    from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient

    world = World(load_case(ZOOMEYE_HUNT).world)
    assert world.sources == {"shodan", "zoomeye"}
    async with httpx.AsyncClient(transport=world.transport()) as http:
        zoomeye = ZoomEyeSourceClient("eval-world", http=http, min_interval_seconds=0)
        broad, stats = await zoomeye.probe([["ssl.jarm", ZJARM]], size=50)
        assert stats["total"] == 7000 and not stats["searched"] and not broad.entities
        exact = [["ssl.jarm", ZJARM], ["http.header.server", "NightjarHTTP/2.1", "exact"]]
        found, stats = await zoomeye.probe(exact, size=50)
        assert stats["total"] == 4 and stats["searched"] and stats["points"] == 1 + 4
        ips = {e["value"] for e in found.entities if e["type"] == "ipv4"}
        assert ips == {"198.51.100.60", "198.51.100.61", "203.0.113.60", "203.0.113.61"}
        assert any(e["type"] == "http_header" for e in found.entities)  # the Server token
        # `=` contains: the decoy's longer Server string matches, `==` does not
        contains = [["http.header.server", "NightjarHTTP/2.1"]]
        _, stats = await zoomeye.probe(contains, size=50, search=False)
        assert stats["total"] == 5
        sets = [["ssl.jarm", ZJARM], ["port", ["443", "8443"], "in"]]
        _, stats = await zoomeye.probe(sets, size=50, search=False)
        assert stats["total"] == 5  # every host on this JARM, whichever of the two ports
        _, stats = await zoomeye.probe([["port", "8443"]], size=50, search=False)
        assert stats["total"] == 10_000  # no fingerprint clause: the internet at large
        await zoomeye.aclose()
    assert any(r.startswith("zoomeye ") for r in world.requests)
    sources = build_sources(world, http)
    assert sources["zoomeye"].enabled and sources["shodan"].enabled


@requires("eval/infra/cases", "eval/infra/recordings")
def test_shodan_full_text_finds_a_header_line_like_a_real_banner() -> None:
    # T2.25.f: a real HTTP banner's `data` holds the raw headers, so `"Server: X"` matches the
    # hosts that send it; before, only the bare value did, and a cluster host counted 0.
    world = World(load_case(ZOOMEYE_HUNT).world)
    cluster = {"198.51.100.60", "198.51.100.61"}
    assert world.shodan_hits('"Server: NightjarHTTP/2.1"') == cluster
    assert world.shodan_hits('"NightjarHTTP/2.1"') == cluster  # the value alone, as before
    assert world.shodan_hits(f'ssl.jarm:{ZJARM} "Server: NightjarHTTP/2.1"') == cluster
    assert world.shodan_hits('"Server: nginx"') == {"203.0.113.97"}  # the Shodan decoy
    assert world.shodan_hits('"Server: Apache"') == set()


@requires("eval/infra/cases", "eval/infra/recordings")
def test_a_world_without_zoomeye_keeps_its_fingerprint() -> None:
    spec = load_case(HUNT).world
    assert '"zoomeye"' not in dumps(spec)
    assert '"zoomeye"' in dumps(load_case(ZOOMEYE_HUNT).world)


def zoomeye_signature(prompt: str) -> dict[str, Any]:
    query = f"ssl.jarm=@{brief_ref(prompt, 'jarm')} && "
    query += f"http.header.server==@{brief_ref(prompt, 'http_header')}"
    head = {k: v for k, v in plan([]).items() if k != "steps"}
    signature = {
        "source": "zoomeye",
        "query": query,
        "search": True,
        "rationale": "t",
        "expected_value": "high",
    }
    return {**head, "signatures": [signature]}


def shodan_signature(prompt: str) -> dict[str, Any]:
    query = f"ssl.jarm:@{brief_ref(prompt, 'jarm')} text:@{brief_ref(prompt, 'http_header')}"
    head = {k: v for k, v in plan([]).items() if k != "steps"}
    signature = {
        "source": "shodan",
        "query": query,
        "search": True,
        "rationale": "t",
        "expected_value": "high",
    }
    return {**head, "signatures": [signature]}


def zoomeye_script(signature: Any) -> dict[str, list[Any]]:
    return {
        "pivot_agent": [cert_pivot, stop],
        "hunt_agent": [signature, hunt_done],
        "token_screen": [lambda _: {"verdicts": []}],  # no verdict: tokens stay withheld
        "cluster_assessment": [lambda _: {}],
    }


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_the_zoomeye_case_needs_a_zoomeye_signature() -> None:
    provider = ByTask(zoomeye_script(zoomeye_signature))
    result = await run_case(
        load_case(ZOOMEYE_HUNT),
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: provider,
        engine_name="langgraph",
    )
    assert result.status == "completed", result
    assert result.best_confidence == "moderate", "the Shodan pivots must reach the hunt's floor"
    assert result.hunt_rounds >= 1 and result.recall == 1.0, result
    assert not {"ipv4:203.0.113.96", "ipv4:203.0.113.97"} & set(result.extra), result.extra
    assert result.api_credits == 1, "the ZoomEye hunt spends points, never a Shodan credit"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_a_hunt_that_stays_on_shodan_finds_no_rotated_server() -> None:
    """What the case measures: the rotated servers are ZoomEye's only."""
    provider = ByTask(zoomeye_script(shodan_signature))
    result = await run_case(
        load_case(ZOOMEYE_HUNT),
        repo_root=REPO_ROOT,
        provider_factory=lambda ref, **_: provider,
        engine_name="langgraph",
    )
    assert result.found == ["ipv4:198.51.100.61"] and len(result.missed) == 2, result


def test_the_live_eval_factories_take_every_router_option() -> None:
    """T2.23.c: the router passes `timeout_s` for tasks with their own call timeout (commit
    c894a01); the eval's live factories rejected it, so every live cluster assessment failed
    with a TypeError. The options the router can pass are exactly what the factories take."""
    import inspect

    from tia.cli import main as cli
    from tia.llm.core import load_catalog

    catalog = load_catalog(REPO_ROOT / "config" / "models.yaml")
    assert "cluster_assessment" in catalog.call_timeout_s  # the task that hit the bug
    assert cli._provider_options(None, None, 600.0) == {"timeout_s": 600.0}
    assert cli._provider_options(8000, "low", None) == {
        "max_tokens": 8000,
        "reasoning_effort": "low",
    }
    source = inspect.getsource(cli)
    assert source.count("timeout_s: float | None = None,\n                    *,") == 2
