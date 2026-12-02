"""Tier-2 free enrichment (T2.31.a): wave 0 runs the free playbook once more on the entities
the seeds' lookups produced, so a free lookup does not cost the planner a step.

Behind `EngineDeps.tier2_enrichment` (off in the other tests and in the eval replay: it changes
what the first digest holds). Every run here goes through both engines.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from typer.testing import CliRunner

import tia.engine.agent as agent_module
from tests.conftest import login
from tests.private_data import requires
from tests.test_agent import ScriptedPlanner, agent_deps, both_engines, plan, start
from tests.test_runs import FakeSource, seed
from tia.cli.main import app as cli_app
from tia.contracts.sources import SourceQuery, SourceResult
from tia.db.models import RunSteering
from tia.engine.agent import AgentSession, AgentState, Tier2, load_enrichment, load_tier2
from tia.engine.runs import RunStatus, execute_run
from tia.engine.transforms.catalog import load_transform_specs
from tia.eval.report import baseline_of, setup_name
from tia.llm.router import CostLedger

__all__ = ["both_engines"]  # autouse fixture: every run here is on both engines

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = REPO_ROOT / "catalog" / "playbooks" / "enrichment.yaml"
STOP = [lambda d: plan([], stop=True, reason="done")]
IPS = ["198.51.100.7", "198.51.100.8", "198.51.100.9"]
HOSTNAME = "mail.example.net"  # what the second hop finds: it must never be looked up itself


class ShodanWorld(FakeSource):
    """`example.com` resolves to `ips`; every host lookup names one more domain."""

    def __init__(self, ips: list[str], *, noisy: str | None = None) -> None:
        super().__init__("shodan", SourceResult(entities=[], relationships=[]))
        self.ips, self.noisy = ips, noisy
        self.on_host: Any = None  # called before each host lookup answers

    def ops(self, op: str) -> list[str]:
        return [
            str(q.params.get("ip") or q.params.get("domain"))
            for q in self.queries
            if q.params.get("op") == op
        ]

    async def fetch(self, query: SourceQuery) -> SourceResult:
        self.calls += 1
        self.queries.append(query)
        op = query.params.get("op")
        if op == "dns_resolve" and query.params.get("domain") == "example.com":
            return SourceResult(
                entities=[
                    {
                        "type": "ipv4",
                        "value": ip,
                        # A stored noise tag, as a source normaliser or an earlier pivot sets it.
                        "attributes": {"noise": [{"category": "sinkhole"}]}
                        if ip == self.noisy
                        else {},
                    }
                    for ip in self.ips
                ],
                relationships=[
                    {"type": "resolves_to", "src": "example.com", "dst": ip, "attributes": {}}
                    for ip in self.ips
                ],
            )
        if op == "host":
            if self.on_host is not None:
                await self.on_host()
            ip = str(query.params["ip"])
            return SourceResult(
                entities=[{"type": "domain", "value": HOSTNAME, "attributes": {}}],
                relationships=[
                    {"type": "resolves_to", "src": HOSTNAME, "dst": ip, "attributes": {}}
                ],
            )
        return SourceResult(entities=[], relationships=[])


def tier2_deps(app: Any, factory: Any, shodan: ShodanWorld, *, on: bool = True) -> Any:
    """Shodan only: the seed domain gets one lookup (the resolve), each IP one (the host)."""
    planner = ScriptedPlanner(STOP)
    deps = agent_deps(app, factory, planner)
    off = SourceResult(entities=[], relationships=[])
    deps.sources = {
        **deps.sources,
        "crtsh": FakeSource("crtsh", off, enabled=False),
        "rdap": FakeSource("rdap", off, enabled=False),
        "shodan": shodan,
    }
    deps.tier2_enrichment = on
    return deps, planner


def cap(monkeypatch: pytest.MonkeyPatch, limit: int) -> None:
    real = load_tier2
    monkeypatch.setattr(
        agent_module,
        "load_tier2",
        lambda path, playbook: replace(real(path, playbook), max_entities=limit),
    )


async def events_of(client: AsyncClient, run_id: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
    rows = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    return [(r["event_type"], r["data"]) for r in rows]


async def test_the_second_hop_enriches_what_the_seeds_found_and_goes_no_further(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    shodan = ShodanWorld(IPS[:2])
    deps, planner = tier2_deps(app, factory, shodan)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    assert shodan.ops("host") == IPS[:2], "each discovered IP looked up once, for free"
    assert shodan.ops("dns_resolve") == ["example.com"], "never a third hop on what tier 2 found"
    events = await events_of(client, run_id)
    types = [t for t, _ in events]
    second = next(d for t, d in events if t == "wave_started" and d.get("tier") == 2)
    assert second["wave"] == 0 and second["entities"] == 2 and second["steps"] == 2
    assert second["over_cap"] == 0 and second["skipped_noise"] == 0
    assert "198.51.100" not in second["message"], "counts only, no value in the wave event"
    # The whole second hop runs before the planner is asked anything, and costs it no step.
    assert types.index("hypothesis_updated") > max(
        i for i, (t, d) in enumerate(events) if t == "pivot_result" and d.get("wave") == 0
    )
    planned = [d for t, d in events if t == "pivot_planned" and d.get("tier") == 2]
    assert [p["transform_id"] for p in planned] == ["shodan.ip_host"] * 2
    assert all(p["estimated_credits"] == 0 for p in planned)
    assert HOSTNAME in planner.prompts[0], "the planner starts from the enriched graph"
    assert planner.calls == 1 and not any(
        d.get("wave") == 1 for t, d in events if t == "pivot_result"
    )
    done = next(d for t, d in events if t == "run_completed")
    assert done["tier2_entities"] == 2 and done["credits_used"] == 0


async def test_off_by_default_the_seeds_only(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    shodan = ShodanWorld(IPS[:2])
    deps, planner = tier2_deps(app, factory, shodan, on=False)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = await events_of(client, run_id)
    assert shodan.ops("host") == [] and HOSTNAME not in planner.prompts[0]
    assert not any(d.get("tier") for _, d in events)
    assert "tier2_entities" not in next(d for t, d in events if t == "run_completed")


async def test_the_cap_holds_and_noise_takes_no_slot(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cap(monkeypatch, 1)
    app, factory = memory_app
    shodan = ShodanWorld(
        IPS, noisy=IPS[0]
    )  # the first candidate is a sinkhole: every pivot blocked
    deps, _ = tier2_deps(app, factory, shodan)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    assert shodan.ops("host") == [IPS[1]], "the noisy IP is skipped and the cap of 1 holds"
    events = await events_of(client, run_id)
    second = next(d for t, d in events if t == "wave_started" and d.get("tier") == 2)
    assert (second["entities"], second["skipped_noise"], second["over_cap"]) == (1, 1, 1)
    assert second["cap"] == 1 and "over the cap of 1" in second["message"]
    # Left out before any step: no event per blocked lookup floods the feed.
    assert not any(t == "pivot_skipped" for t, _ in events)
    assert next(d for t, d in events if t == "run_completed")["tier2_entities"] == 1


async def test_a_resume_repeats_nothing_and_keeps_the_cap(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cap(monkeypatch, 2)
    app, factory = memory_app
    shodan = ShodanWorld(IPS)
    deps, planner = tier2_deps(app, factory, shodan)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)

    async def pause_once() -> None:  # the analyst presses Pause during the first host lookup
        if len(shodan.ops("host")) == 1:
            async with factory() as session:
                session.add(RunSteering(run_id=run_id, action="pause", payload={}))
                await session.commit()

    shodan.on_host = pause_once
    assert await execute_run(run_id, deps) is RunStatus.PAUSED
    assert shodan.ops("host") == [IPS[0]] and planner.calls == 0
    run = (await client.get(f"/api/v1/runs/{run_id}")).json()
    assert run["checkpoints"]["agent_state"]["wave"] == 0
    assert run["checkpoints"]["agent_state"]["tier2_entities"] == 1

    resumed = await client.post(
        f"/api/v1/runs/{run_id}/steer", json={"action": "resume"}, headers=h
    )
    assert resumed.status_code == 202
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert shodan.ops("dns_resolve") == ["example.com"], "the seeds are not enriched twice"
    assert shodan.ops("host") == IPS[:2], "one lookup per IP, and the third stays over the cap"
    events = await events_of(client, run_id)
    assert next(d for t, d in events if t == "run_completed")["tier2_entities"] == 2


async def test_the_node_budget_stops_the_second_hop(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def full(self: AgentSession) -> str | None:
        return "300/300"

    monkeypatch.setattr(AgentSession, "_node_budget_reached", full)
    app, factory = memory_app
    shodan = ShodanWorld(IPS)
    deps, _ = tier2_deps(app, factory, shodan)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert shodan.ops("host") == []
    skipped = [d for t, d in await events_of(client, run_id) if t == "pivot_skipped"]
    assert [s["reason"] for s in skipped] == ["node budget"] and skipped[0]["retryable"] is True


async def test_an_excluded_entity_gets_no_second_hop(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    shodan = ShodanWorld(IPS[:2])
    deps, _ = tier2_deps(app, factory, shodan)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    run_id = await start(client, h, case_id)
    excluded = await client.post(
        f"/api/v1/runs/{run_id}/steer", json={"action": "exclude", "value": IPS[0]}, headers=h
    )
    assert excluded.status_code == 202, excluded.text
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert shodan.ops("host") == [IPS[1]]


async def test_the_estimate_shows_the_cap_only_when_on(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    deps, _ = tier2_deps(app, factory, ShodanWorld(IPS))
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    url = f"/api/v1/cases/{case_id}/agent/estimate"
    on = (await client.post(url, json={}, headers=h)).json()["estimate"]
    assert on["enrichment_tier2_entities"] == load_tier2(PLAYBOOK, _playbook()).max_entities > 0
    deps.tier2_enrichment = False
    off = (await client.post(url, json={}, headers=h)).json()["estimate"]
    assert (
        off["enrichment_tier2_entities"] == 0 and off["enrichment_steps"] == on["enrichment_steps"]
    )


# --- the playbook file --------------------------------------------------------------------


def _playbook() -> dict[str, list[str]]:
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    return load_enrichment(PLAYBOOK, specs)


def test_the_repo_playbook_sets_a_second_hop_within_the_first() -> None:
    playbook = _playbook()
    tier2 = load_tier2(PLAYBOOK, playbook)
    assert 0 < tier2.max_entities <= agent_module.TIER2_MAX_ENTITIES
    assert list(tier2.transforms)[:2] == ["ipv4", "ipv6"], "hosts first when over the cap"
    for etype, ids in tier2.transforms.items():
        assert set(ids) <= set(playbook[etype]), "tier 2 only narrows the free playbook"


def test_no_tier2_section_means_no_second_hop(tmp_path: Path) -> None:
    path = tmp_path / "enrichment.yaml"
    path.write_text("enrichment:\n  ipv4: [shodan.ip_host]\n", encoding="utf-8")
    assert load_tier2(path, {"ipv4": ["shodan.ip_host"]}) == Tier2()


@pytest.mark.parametrize(
    ("section", "problem"),
    [
        ("{max_entities: 5, transforms: {ipv4: [virustotal.ip_report]}}", "takes max_entities"),
        ("{max_entities: 101}", "from 0 to 100"),
        ("{max_entities: -1}", "from 0 to 100"),
        ("{max_entities: true}", "from 0 to 100"),
        ("{max_entities: 5, types: [url]}", "not in the playbook"),
        ("{max_entities: 5, types: [ipv4, ipv4]}", "twice"),
        ("{max_entities: 5, types: ipv4}", "are lists"),
        ("{max_entities: 5, skip: [dns.resolve_a]}", "not a playbook transform"),
        ("[5]", "takes max_entities"),
    ],
)
def test_a_tier2_section_can_only_narrow_the_playbook(
    tmp_path: Path, section: str, problem: str
) -> None:
    path = tmp_path / "enrichment.yaml"
    path.write_text(f"enrichment:\n  ipv4: [shodan.ip_host]\ntier2: {section}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=problem):
        load_tier2(path, {"ipv4": ["shodan.ip_host", "ripestat.ip_network"]})


def test_types_order_and_skip_are_applied(tmp_path: Path) -> None:
    path = tmp_path / "enrichment.yaml"
    path.write_text(
        "tier2: {max_entities: 3, types: [domain, ipv4], skip: [ripestat.ip_network]}\n",
        encoding="utf-8",
    )
    playbook = {
        "ipv4": ["shodan.ip_host", "ripestat.ip_network"],
        "domain": ["shodan.domain_resolve"],
        "asn": ["ripestat.asn_overview"],
    }
    tier2 = load_tier2(path, playbook)
    assert tier2.max_entities == 3
    assert list(tier2.transforms.items()) == [
        ("domain", ["shodan.domain_resolve"]),
        ("ipv4", ["shodan.ip_host"]),
    ]


# --- state and eval -----------------------------------------------------------------------


def test_the_checkpoint_keeps_the_count_and_refuses_a_bad_one() -> None:
    ledger = CostLedger(1.0)
    state = AgentState()
    assert "tier2_entities" not in state.as_dict(ledger), "absent unless the second hop ran"
    state.tier2_entities = 4
    restored = AgentState()
    restored.restore(state.as_dict(ledger))
    assert restored.tier2_entities == 4
    for bad in ("7", True, -3, None, 2.5):
        restored.restore({"tier2_entities": bad})
        assert restored.tier2_entities == 0
    restored.restore({"tier2_entities": 10_000})
    assert restored.tier2_entities == agent_module.TIER2_MAX_ENTITIES


def test_eval_setups_name_the_second_hop_and_compare_like_with_like() -> None:
    assert setup_name({"engine": "v1", "tier2": True}) == "v1+tier2"
    assert setup_name({"engine": "langgraph", "supervisor": True, "tier2": True}) == (
        "langgraph+supervisor+tier2"
    )
    assert baseline_of("v1+tier2") == "v1" and baseline_of("langgraph+tier2") == "langgraph"
    assert baseline_of("langgraph") == "v1"


@requires("eval/infra/cases", "eval/infra/recordings")
async def test_an_eval_run_takes_the_second_hop_only_when_asked() -> None:
    """The Kimsuky world: the seed's host lookup names a domain, which the second hop resolves
    for free before the planner's first wave. Scripted planner, nothing paid."""
    from tia.eval.case import load_case
    from tia.eval.runner import run_case

    case = load_case(REPO_ROOT / "eval" / "infra" / "cases" / "kimsuky-makeauth.yaml")
    planner = ScriptedPlanner(STOP)  # it only ever stops: one instance serves both runs
    results = {
        tier2: await run_case(
            case, repo_root=REPO_ROOT, provider_factory=lambda ref, **_: planner, tier2=tier2
        )
        for tier2 in (False, True)
    }
    assert (results[False].tier2, results[False].tier2_entities) == (False, 0)
    assert (results[True].tier2, results[True].tier2_entities) == (True, 1)
    assert results[True].steps == 0 and results[True].api_credits == 0, "free, no planner step"


def test_the_eval_cli_keeps_the_second_hop_out_of_recordings() -> None:
    cli = CliRunner()
    args = ["eval", "run", "synthetic-jarm-cluster", "--tier2"]
    assert cli.invoke(cli_app, args).exit_code == 2, "a replay has no recording of it"
    assert cli.invoke(cli_app, [*args, "--llm", "live", "--record"]).exit_code == 2
