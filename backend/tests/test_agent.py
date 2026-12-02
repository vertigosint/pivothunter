"""Agentic mode (T1.19): deterministic e2e with a scripted planner + recorded sources.

Done-when: expected graph; the planner cannot use non-catalog transforms, unknown references
or raw query strings; budget exhaustion pauses the run.

Every test here and in test_steering.py runs on both engines (`both_engines`): that is the
parity check of the LangGraph harness (T2.17.c, ADR-0005 "the tests cover both").
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from langgraph.checkpoint.memory import InMemorySaver
from sqlalchemy import select

from tests.conftest import login
from tests.test_query import shodan_client
from tests.test_runs import FakeSource, crtsh_result, parse_sse, seed, wire
from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.models import AuditEvent, Entity
from tia.engine.runs import RunStatus, execute_run
from tia.llm.core import Catalog
from tia.llm.egress import load_egress_policy
from tia.llm.factory import db_audit_sink
from tia.llm.prompts import PromptLoader
from tia.llm.router import LLMRouter
from tia.skills.store import FileSkillStore

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA1 = "594834a1e3528a6a598aa3829773328421f6f295"
ENGINE = {"name": "v1"}


@pytest.fixture(params=["v1", "langgraph"], autouse=True)
def both_engines(request: pytest.FixtureRequest) -> Iterator[str]:
    ENGINE["name"] = request.param
    yield request.param
    ENGINE["name"] = "v1"


class ScriptedPlanner:
    """Fake LLM provider: each call reads the digest it was given and returns the next plan."""

    name = "mistral"
    capabilities = ProviderCapabilities(json_schema_output=True)

    def __init__(self, script: list[Callable[[str], dict[str, Any]]], cost: float = 0.0005):
        self.script, self.cost, self.calls = list(script), cost, 0
        self.prompts: list[str] = []
        self.messages: list[str] = []  # every message of each call, joined

    async def complete(self, req: LLMRequest) -> LLMResponse:
        system = str(req.messages[0]["content"])
        self.prompts.append(system)
        self.messages.append("\n".join(str(m.get("content")) for m in req.messages))
        plan = self.script[min(self.calls, len(self.script) - 1)](system)
        self.calls += 1
        return LLMResponse(
            content=json.dumps(plan),
            parsed=plan,
            cost_usd=self.cost,
            usage={"input_tokens": 1000, "output_tokens": 200},
        )


def ref_with_option(digest: str, option: str) -> str:
    for line in digest.splitlines():
        if option in line.split("options:", 1)[-1]:
            return line.split(" | ", 1)[0].strip()
    raise AssertionError(f"no entity offers {option}\n{digest}")


def token_ref(digest: str) -> str:
    return next(
        line.split(" | ", 1)[0].strip() for line in digest.splitlines() if " | cert_cn | " in line
    )


def plan(steps: list[dict[str, Any]], *, stop: bool = False, reason: str = "") -> dict[str, Any]:
    return {
        "evaluation": [{"step": "W0", "verdict": "strong", "note": "certificates found"}],
        "hypothesis": "Single operator reusing one certificate across hosts.",
        "confidence": "moderate",
        "stop": stop,
        "stop_reason": reason,
        "steps": steps,
    }


def transform(tid: str, ref: str) -> dict[str, Any]:
    return {
        "kind": "transform",
        "transform_id": tid,
        "entity": ref,
        "clauses": [],
        "rationale": "test",
        "expected_value": "high",
    }


def query(clauses: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "kind": "query",
        "transform_id": "",
        "entity": "",
        "clauses": clauses,
        "rationale": "test",
        "expected_value": "medium",
    }


def native_query(text: str) -> dict[str, Any]:
    """T2.18.d: a `query` step in Shodan native syntax (pivot_planning@v3)."""
    return {
        "kind": "query",
        "transform_id": "",
        "entity": "",
        "clauses": [],
        "query": text,
        "rationale": "test",
        "expected_value": "medium",
    }


def crtsh_source() -> FakeSource:
    class Crt(FakeSource):
        async def fetch(self, q: SourceQuery) -> SourceResult:
            self.calls += 1
            if q.params.get("op") == "cert":
                return SourceResult(
                    entities=[
                        {
                            "type": "x509_certificate",
                            "value": q.params["entity_value"],
                            "attributes": {"sha1": SHA1, "sha256": "ab" * 32},
                        }
                    ],
                    relationships=[],
                )
            return crtsh_result()

    return Crt("crtsh", SourceResult(entities=[], relationships=[]))


def rdap_source() -> FakeSource:
    return FakeSource(
        "rdap",
        SourceResult(
            entities=[{"type": "nameserver", "value": "ns1.example.net", "attributes": {}}],
            relationships=[
                {
                    "type": "uses_nameserver",
                    "src": "example.com",
                    "dst": "ns1.example.net",
                    "attributes": {},
                }
            ],
        ),
    )


def agent_deps(app: Any, factory: Any, planner: ScriptedPlanner) -> Any:
    deps, _ = wire(app, factory, {"crtsh": crtsh_source(), "rdap": rdap_source()})
    catalog = Catalog.model_validate(
        {
            "providers": {
                "mistral": {"secret": "mistral", "models": {"m": {"input": 1, "output": 1}}}
            },
            "tasks": {
                "pivot_planning": ["mistral/m"],
                "pivot_agent": ["mistral/m"],
                "hunt_agent": ["mistral/m"],
                "agent_supervisor": ["mistral/m"],
                "cluster_assessment": ["mistral/m"],
                "run_memory": ["mistral/m"],
            },
            # Explicit ceilings: without them the router judges each call at the providers'
            # 16k default (code review F-061), and the budget scenarios below assume 4k.
            "max_tokens": {"pivot_planning": 4096, "pivot_agent": 4096, "hunt_agent": 4096},
        }
    )
    deps.router = LLMRouter(
        catalog,
        load_egress_policy(REPO_ROOT / "config" / "egress_policy.yaml"),
        lambda ref, **_: planner,
        db_audit_sink(factory),  # same audit wiring as build_engine_deps
    )
    deps.prompts = PromptLoader(REPO_ROOT / "prompts")
    deps.skills = FileSkillStore([REPO_ROOT / "skills"], max_tokens_per_load=2000)
    deps.agent_engine = ENGINE["name"]
    saver = InMemorySaver()  # one per test: a resume must find the thread of the paused run
    deps.agent_checkpointer = lambda: nullcontext(saver)
    return deps


async def start(client: AsyncClient, h: dict[str, str], case_id: str, **budget: Any) -> uuid.UUID:
    created = await client.post(
        f"/api/v1/cases/{case_id}/agent/runs", json={"budget": budget}, headers=h
    )
    assert created.status_code == 202, created.text
    assert created.json()["mode"] == "agentic"
    return uuid.UUID(created.json()["id"])


async def test_agent_e2e_expected_graph_and_guardrails(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner(
        [
            lambda d: plan(
                [
                    transform(
                        "crtsh.cert_fingerprint", ref_with_option(d, "crtsh.cert_fingerprint")
                    ),
                    transform("evil.exfiltrate", "E1"),  # not in the catalog
                    transform("crtsh.cert_fingerprint", "E999"),  # invented reference
                    query(
                        [{"field": "vuln", "op": "eq", "entity": "", "value": "CVE-2024-1"}]
                    ),  # field
                ]
            ),
            lambda d: plan([], stop=True, reason="hypothesis answered"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    shodan = FakeSource("shodan", SourceResult(entities=[], relationships=[]))
    deps.sources = {**deps.sources, "shodan": shodan}  # enabled: query steps get validated
    h = {"x-csrf-token": await login(client, app)}
    case_id, seed_id = await seed(client, h, "example.com")

    est = (await client.post(f"/api/v1/cases/{case_id}/agent/estimate", json={}, headers=h)).json()
    # rdap + crt.sh + the free passive Shodan DNS resolve (T2.14)
    assert est["seeds"] == {"domain": 1} and est["estimate"]["enrichment_steps"] == 3
    assert est["planner_available"] is True and est["estimate"]["enrichment_credits"] == 0

    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    types = [e[1] for e in events]

    # wave 0 enrichment ran both free playbook transforms on the seed, before any LLM call
    first_llm = types.index("hypothesis_updated")
    enrich = [e[2]["transform_id"] for e in events[:first_llm] if e[1] == "pivot_result"]
    assert enrich == [
        "rdap.domain_registration",
        "crtsh.domain_to_certs",
        "shodan.domain_resolve",  # free passive DNS enrichment (T2.14)
    ]
    # v2 consults packs through its tools, on demand: `test_agent_graph.py` covers that event.
    assert ("skill_consulted" in types) is (ENGINE["name"] == "v1") and planner.calls == 2
    # the planner saw typed facts in a DATA block, never raw source text
    assert "BEGIN DATA" in planner.prompts[0] and "issuer_name" not in planner.prompts[0]

    rejected = [e[2]["reason"] for e in events if e[1] == "pivot_skipped"]
    assert any("'evil.exfiltrate' is not an open option" in r for r in rejected)
    assert any("unknown entity reference 'E999'" in r for r in rejected)
    assert any("field 'vuln' is not allowed" in r for r in rejected)
    # no rejected step ever reached a source: the only call is the free enrichment DNS op
    assert all(q.params.get("op") in ("dns_resolve", "dns_domain") for q in shodan.queries)
    wave1 = [e[2] for e in events if e[1] == "pivot_result" and e[2].get("wave") == 1]
    assert [r["transform_id"] for r in wave1] == ["crtsh.cert_fingerprint"]
    assert types[-1] == "run_completed" and events[-1][2]["stop_reason"] == "hypothesis answered"
    hypo = next(e[2] for e in events if e[1] == "hypothesis_updated")
    assert hypo["served_by"] == "mistral/m" and hypo["confidence"] == "moderate"

    async with factory() as session:
        certs = list(await session.scalars(select(Entity).where(Entity.type == "x509_certificate")))
        assert any((c.attributes or {}).get("sha1") == SHA1 for c in certs)
        ns = await session.scalar(select(Entity).where(Entity.value == "ns1.example.net"))
        assert ns is not None
        llm_rows = list(
            await session.scalars(select(AuditEvent).where(AuditEvent.category == "llm"))
        )
        assert len(llm_rows) == 2 and all(r.payload["outcome"] == "ok" for r in llm_rows)


async def test_raw_query_strings_cannot_break_out(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    hostile = 'x" port:22 -org:"y'
    planner = ScriptedPlanner(
        [
            lambda d: plan([query([{"field": "org", "op": "eq", "entity": "", "value": hostile}])]),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    shodan = FakeSource("shodan", SourceResult(entities=[], relationships=[]))
    deps.sources = {**deps.sources, "shodan": shodan}  # enabled, but must never be called
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    reasons = [e["data"]["reason"] for e in events if e["event_type"] == "pivot_skipped"]
    assert any("invalid query" in r for r in reasons) or any(
        "Shodan is not configured" in r for r in reasons
    )
    # The only Shodan calls are the free enrichment DNS ops; the hostile query never reached
    # a rendered request (no `query` param, no search/count op).
    assert all(q.params.get("op") in ("dns_resolve", "dns_domain") for q in shodan.queries)


async def test_planner_native_query_step_runs_and_records_literal_origins(
    client: AsyncClient, memory_app: Any
) -> None:
    """T2.18.d: a `query` step in native syntax is parsed, re-rendered canonically and executed;
    the run event carries the canonical query and each literal's origin (planner), never the
    raw text."""
    from tests.test_query import shodan_client

    app, factory = memory_app
    seen: list[str] = []
    planner = ScriptedPlanner(
        [
            lambda d: plan([native_query('ssl:"Mythic" port:443')]),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    deps.sources = {**deps.sources, "shodan": shodan_client(3, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    planned = [
        e["data"] for e in events if e["event_type"] == "pivot_planned" and e["data"].get("query")
    ]
    assert planned and planned[0]["query"] == 'ssl:"Mythic" port:443'
    assert planned[0]["literals"] == [
        {"field": "ssl", "op": "eq", "origin": "planner"},
        {"field": "port", "op": "eq", "origin": "planner"},
    ]
    assert any(e["event_type"] == "pivot_result" for e in events)  # the query really ran


async def test_native_query_parse_error_gets_one_repair_attempt(
    client: AsyncClient, memory_app: Any
) -> None:
    """T2.18.d: a native query the parser refuses (unknown filter) goes back to the planner once
    with the safe message; the corrected plan is the one executed."""
    from tests.test_query import shodan_client

    app, factory = memory_app
    seen: list[str] = []
    planner = ScriptedPlanner(
        [
            lambda d: plan([native_query('ssl.cert.subject.o:"x" port:443')]),  # refused filter
            lambda d: plan([native_query('ssl:"Mythic" port:443')]),  # repair answer
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    deps.sources = {**deps.sources, "shodan": shodan_client(3, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    reasons = [e["data"]["reason"] for e in events if e["event_type"] == "pivot_skipped"]
    assert any(
        "invalid native query" in r and "ssl.cert.subject.o" in r and "allowed:" in r
        for r in reasons
    )
    planned = [
        e["data"]["query"]
        for e in events
        if e["event_type"] == "pivot_planned" and e["data"].get("query")
    ]
    assert planned == ['ssl:"Mythic" port:443']  # only the repaired plan ran
    assert planner.calls == 3  # wave 1 + one repair + wave 2: exactly one repair attempt


async def test_native_query_repair_off_means_no_second_call(
    client: AsyncClient, memory_app: Any
) -> None:
    """Eval replay (order-based Replayer) sets planner_query_repair=False: a parse error is a
    plain rejection, no extra LLM call."""
    from tests.test_query import shodan_client

    app, factory = memory_app
    planner = ScriptedPlanner(
        [
            lambda d: plan([native_query("foo:bar")]),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    deps.planner_query_repair = False  # tia/eval/runner.py does the same
    deps.sources = {**deps.sources, "shodan": shodan_client(3, [])}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=1)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    reasons = [e["data"]["reason"] for e in events if e["event_type"] == "pivot_skipped"]
    assert any("invalid native query" in r for r in reasons)
    assert planner.calls == 1  # no repair call; the run stops (no valid step left in wave 1)


async def test_llm_budget_exhaustion_pauses(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner(
        [
            lambda d: plan(
                [transform("crtsh.cert_fingerprint", ref_with_option(d, "crtsh.cert_fingerprint"))]
            )
        ],
        cost=0.02,
    )
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_llm_cost_usd=0.01, max_waves=5)
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    stream = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    assert stream[-1][1] == "run_paused" and "LLM budget" in stream[-1][2]["reason"]
    run = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert run["status"] == "paused" and run["checkpoints"]["agent_state"]["wave"] == 2
    assert planner.calls == 1  # never called again once the budget was spent


async def test_planning_stops_to_keep_the_assessment_reserve(
    client: AsyncClient, memory_app: Any
) -> None:
    """Real case 2026-11-13: the waves left $0.03 and a cluster went unassessed. Planning now
    stops (the run completes, it does not pause) while the reserve is still there."""
    app, factory = memory_app
    planner = ScriptedPlanner(
        [
            lambda d: plan(
                [transform("crtsh.cert_fingerprint", ref_with_option(d, "crtsh.cert_fingerprint"))]
            )
        ],
        cost=0.06,
    )
    deps = agent_deps(app, factory, planner)
    deps.agent_assess = True
    deps.assess_reserve_usd = 0.10
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_llm_cost_usd=0.20, max_waves=5)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    assert events[-1][1] == "run_completed"
    # Wave 1 cost $0.06: $0.14 left, minus the next wave's estimate, is under the reserve.
    assert "for the assessment" in events[-1][2]["stop_reason"]
    assert planner.calls == 1


async def test_the_analyst_library_reaches_the_planner_on_mistral_only(
    client: AsyncClient, memory_app: Any
) -> None:
    """T1.35 (ADR-0010): an entry whose trigger the case holds is in the planner's prompt, the
    feed names it, and the call is `analyst_methodology` (the egress policy keeps it on
    Mistral). With the library off (tests, eval) nothing is injected."""
    from sqlalchemy import select

    from tia.db.models import AuditEvent, Case
    from tia.feedback.library import save_entry

    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    async with factory() as session:
        await save_entry(
            session,
            kind="example",
            title="Example: a domain led to the operator's hosts",
            text="Example validated by the analyst: the run found the operator's infrastructure.",
            note="Pivot on the CT names first.",
            case_id=uuid.UUID(case_id),
            run_id=None,
            triggers={"domain": ["example.com"]},
            situation=[],
            key="k1",
            author="analyst",
        )
        await session.commit()

    off = await start(client, h, case_id)
    assert await execute_run(off, deps) is RunStatus.COMPLETED
    assert not any("Analyst library" in p for p in planner.prompts)

    deps.library = True
    planner.prompts.clear()
    on = await start(client, h, case_id)
    assert await execute_run(on, deps) is RunStatus.COMPLETED
    assert any(
        "Analyst library: example" in p and "Pivot on the CT names first." in p
        for p in planner.prompts
    )
    events = parse_sse((await client.get(f"/api/v1/runs/{on}/stream")).text)
    consulted = [
        e[2] for e in events if e[1] == "skill_consulted" and e[2].get("pack") == "library"
    ]
    assert len(consulted) == 1 and "example.com" not in consulted[0]["message"]
    async with factory() as session:
        rows = await session.scalars(select(AuditEvent).where(AuditEvent.category == "llm"))
        planning = [
            r.payload
            for r in rows
            if r.payload.get("task_type") in ("pivot_planning", "pivot_agent")
            and r.payload.get("outcome") == "ok"
        ]
        assert await session.get(Case, uuid.UUID(case_id)) is not None
    assert planning and "analyst_methodology" in planning[-1]["data_classes"]


async def test_agent_requires_seeds_and_llm(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    deps, _ = wire(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id = (await client.post("/api/v1/cases", json={"title": "empty"}, headers=h)).json()["id"]
    no_llm = await client.post(f"/api/v1/cases/{case_id}/agent/runs", json={}, headers=h)
    assert no_llm.status_code == 422 and "LLM" in no_llm.json()["detail"]
    deps.router, deps.prompts = object(), object()  # type: ignore[assignment]
    no_seed = await client.post(f"/api/v1/cases/{case_id}/agent/runs", json={}, headers=h)
    assert no_seed.status_code == 422 and "seed" in no_seed.json()["detail"]
    bad = await client.post(
        f"/api/v1/cases/{case_id}/agent/runs", json={"budget": {"max_waves": 99}}, headers=h
    )
    assert bad.status_code == 422


def test_enrichment_playbook_is_free_and_typed() -> None:
    from tia.engine.agent import load_enrichment
    from tia.engine.transforms.catalog import load_transform_specs

    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    playbook = load_enrichment(REPO_ROOT / "catalog" / "playbooks" / "enrichment.yaml", specs)
    assert playbook["domain"] == [
        "rdap.domain_registration",
        "crtsh.domain_to_certs",
        "shodan.domain_resolve",  # free passive DNS (T2.14)
    ]
    assert all(specs[t].cost.api_credits == 0 for ids in playbook.values() for t in ids)


def test_planner_prompt_renders() -> None:
    # The default planner context pins its prompt version (ADR-0018): "the latest file" is no
    # longer what a run loads, so this reads the default one. v6 is covered in
    # test_planner_context.py.
    from tia.engine.agent import PLANNER_CONTEXT_DEFAULT

    prompt = PromptLoader(REPO_ROOT / "prompts").load("pivot_planning", PLANNER_CONTEXT_DEFAULT)
    text = prompt.render({k: "x" for k in re.findall(r"\$([a-z_]+)", prompt.text)})
    # v3: native query steps (T2.18.d); v4: the trait-judging frame (ADR-0007, 2026-11-12).
    assert "Protocol" in text and prompt.ref == "pivot_planning@v5"
    assert "How to judge a trait" in text and "shodan_hosts=N" in text
    assert "Analyst guidance" in text and "pinned-by-analyst" in text and "$syntax" not in text


async def test_source_failure_skips_the_step_not_the_run(
    client: AsyncClient, memory_app: Any
) -> None:
    """Live finding 2026-10-31: crt.sh answered 502 and failed the whole agent run."""
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="nothing else")])
    deps = agent_deps(app, factory, planner)
    deps.sources = {**deps.sources, "crtsh": FakeSource("crtsh", RuntimeError("502 Bad Gateway"))}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    skipped = [e["data"] for e in events if e["event_type"] == "pivot_skipped"]
    assert any(
        s["reason"] == "crtsh unavailable (RuntimeError)" and s["retryable"] for s in skipped
    )
    assert any(e["event_type"] == "pivot_result" for e in events)  # rdap still ran
    assert planner.calls == 1


def test_plan_parsing_tolerates_wordy_models() -> None:
    from tia.engine.planner import MAX_TEXT, Plan

    raw = plan([])
    # Live Mistral output (2026-10-31): the step id came back decorated with the transform.
    raw["evaluation"] = [{"step": "W1S1 crtsh.cert_fingerprint", "verdict": "empty", "note": ""}]
    raw["hypothesis"] = "x" * (MAX_TEXT + 50)
    parsed = Plan.model_validate(raw)
    assert parsed.evaluation[0].step == "W1S1"
    assert len(parsed.hypothesis) == MAX_TEXT


async def test_unusable_plan_pauses_and_keeps_the_enrichment(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: {**plan([]), "confidence": "certain"}])
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    stream = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    reason = stream[-1][2]["reason"]
    assert stream[-1][1] == "run_paused" and reason.startswith("planner: unusable plan")
    assert any(kind == "pivot_result" for _, kind, _ in stream)  # wave 0 work is kept


def test_quota_and_active_transforms_are_never_offered_to_the_planner() -> None:
    """VirusTotal (1 request/day on the analyst's key) stays a manual pivot (TODO T2.02), and the
    agent stays passive: live DNS (`opsec: active`) is analyst-only (decision 2026-10-31)."""
    from datetime import UTC, datetime

    from tia.db.models import Entity
    from tia.engine.digest import build_digest
    from tia.engine.noise.filter import load_noise_filter
    from tia.engine.transforms.catalog import load_transform_specs

    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    entity = Entity(
        id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        type="domain",
        value="evil.example",
        normalised_value="evil.example",
        attributes={"seed": True},
    )
    entity.created_at = datetime.now(UTC)
    available = {s.source: True for s in specs.values()}
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    digest = build_digest([entity], specs, available, set(), noise, budget_credits=5)
    assert "rdap.domain_registration" in digest.text
    assert "virustotal." not in digest.text and "dns." not in digest.text


def test_enrichment_refuses_active_transforms(tmp_path: Path) -> None:
    from tia.engine.agent import load_enrichment
    from tia.engine.transforms.catalog import load_transform_specs

    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    playbook = tmp_path / "enrichment.yaml"
    playbook.write_text("enrichment:\n  domain: [dns.domain_resolve]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="active transform"):
        load_enrichment(playbook, specs)


async def test_a_withheld_token_used_by_reference_stays_out_of_the_prompt_and_events(
    client: AsyncClient, memory_app: Any
) -> None:
    """ADR-0006: a token the planner may not read can still be pivoted on by reference, but its
    text must not come back through the query echoed in the next prompt or in the run events."""
    app, factory = memory_app
    marker = "PWN3D-7f3a"
    planner = ScriptedPlanner(
        [
            lambda d: plan([native_query(f"ssl.cert.issuer.cn:@{token_ref(d)} port:443")]),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    seen: list[str] = []
    deps.sources = {**deps.sources, "shodan": shodan_client(500, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    async with factory() as session:
        session.add(
            Entity(
                case_id=uuid.UUID(case_id),
                type="cert_cn",
                value=marker,
                normalised_value=marker.lower(),
                attributes={"token_check": {"kind": "suspect"}},
            )
        )
        await session.commit()
    run_id = await start(client, h, case_id)

    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert seen.count("/shodan/host/count") == 1  # the pivot by reference still ran
    assert "ssl.cert.issuer.cn:<text withheld>" in planner.prompts[1]
    assert not [p for p in planner.prompts if marker in p]
    rows = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    assert marker not in json.dumps(rows)


async def test_a_non_llm_failure_in_the_assessment_skips_it(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Code review F-061: a validation or database error while assessing leaves the run
    completed, with a skipped-assessment event; it never fails the run late."""
    from tia.assessment import service

    async def one_cluster(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [object()]

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ValueError("boom")

    monkeypatch.setattr(service, "agent_clusters", one_cluster)
    monkeypatch.setattr(service, "write_cluster_assessments", broken)
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="done")])
    deps = agent_deps(app, factory, planner)
    deps.agent_assess = True
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    skipped = [e for e in events if e[1] == "pivot_skipped"]
    assert any(e[2]["reason"] == "assessment not written" for e in skipped)
    assert "ValueError" in next(e[2]["message"] for e in skipped)
    assert "boom" not in str(events), "only the error type is reported"
    assert events[-1][1] == "run_completed"


async def test_a_query_already_run_is_refused_in_a_later_wave(
    client: AsyncClient, memory_app: Any
) -> None:
    """Code review 2026-11-30: the planner only sees the last wave, so it could plan at wave 3
    the query it ran at wave 1 and pay for it again. Code keeps the run's query keys."""
    from tests.test_query import shodan_client

    app, factory = memory_app
    seen: list[str] = []
    planner = ScriptedPlanner(
        [
            lambda d: plan([native_query('ssl:"Mythic" port:443')]),
            lambda d: plan([native_query('http.title:"Login portal"')]),
            lambda d: plan(
                [native_query('ssl:"Mythic" port:443'), native_query('http.title:"Admin"')]
            ),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    deps.sources = {**deps.sources, "shodan": shodan_client(3, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=5, max_waves=4)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert seen.count("/shodan/host/search") == 3  # Mythic once, Login portal, Admin
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    skipped = [e["data"]["reason"] for e in events if e["event_type"] == "pivot_skipped"]
    assert "plan rejected: this query already ran in this run" in skipped
    # The planner learns why the step did not run (the last wave's outcome lines).
    assert planner.calls == 4
    assert "W3S1: rejected (this query already ran in this run)" in planner.messages[-1]


async def test_the_node_budget_is_checked_before_every_step(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Code review 2026-11-30: the node budget was only checked per wave, so four searches of a
    wave could add hundreds of hosts past it. The rest of the wave is skipped (retryable)."""
    from tests.test_query import shodan_client
    from tia.engine.agent import AgentSession

    checks: list[int] = []

    async def full_after_one_step(self: AgentSession) -> str | None:
        checks.append(1)
        return None if len(checks) == 1 else "300/300"

    monkeypatch.setattr(AgentSession, "_node_budget_reached", full_after_one_step)
    app, factory = memory_app
    seen: list[str] = []
    planner = ScriptedPlanner(
        [
            lambda d: plan(
                [native_query('ssl:"Mythic" port:443'), native_query('http.title:"Admin"')]
            ),
            lambda d: plan([], stop=True, reason="done"),
        ]
    )
    deps = agent_deps(app, factory, planner)
    deps.sources = {**deps.sources, "shodan": shodan_client(3, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id, max_api_credits=5)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert seen.count("/shodan/host/search") == 1
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    skipped = [e["data"] for e in events if e["event_type"] == "pivot_skipped"]
    assert any(s["reason"] == "node budget" and s["retryable"] for s in skipped)
