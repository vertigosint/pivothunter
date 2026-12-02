"""Rule-chosen decisive pivot (HR-17 feedback, TraderTraitor real case, 2026-11-11).

The issuer CN of a private CA names the machine that issued the certificate. When the case
holds one (cleared, issuer role only, no noise), its Shodan pivot runs first in the wave, even
if the planner planned something else or stopped, and keeps its free count first."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import login
from tests.test_agent import ScriptedPlanner, agent_deps, plan, start, transform
from tests.test_cert_roles import CA_NAME, HOST_NAME, _host
from tests.test_hunt_agent import shodan
from tests.test_runs import seed
from tests.test_steering import events_of, refs_with_option
from tia.contracts.transforms import TransformOutput
from tia.db.models import Entity
from tia.engine.runs import RunStatus, execute_run
from tia.gateway.sources.shodan.normalise import normalise_host
from tia.graph.store import merge_output

ISSUER = "shodan.cert_issuer_cn_to_hosts"


async def _with_host(factory: Any, case_id: str, subject_cn: str, issuer_cn: str) -> None:
    entities, relationships = normalise_host(_host(subject_cn, issuer_cn))
    async with factory() as session:
        await merge_output(
            session,
            case_id=uuid.UUID(case_id),
            output=TransformOutput(entities=entities, relationships=relationships),
            source="shodan",
            transform_id="shodan.ip_host",
            query="test",
        )
        rows = await session.scalars(select(Entity).where(Entity.case_id == uuid.UUID(case_id)))
        for row in rows:  # what the token classifier does before a wave: the names are clean
            check = (row.attributes or {}).get("token_check")
            if isinstance(check, dict) and check.get("llm") == "pending":
                row.attributes = {**row.attributes, "token_check": {**check, "llm": "clean"}}
        await session.commit()


async def _run(
    client: AsyncClient, memory_app: Any, issuer_cn: str, script: list[Any], **budget: Any
) -> tuple[list[str], list[Any]]:
    app, factory = memory_app
    planner = ScriptedPlanner(script)
    deps = agent_deps(app, factory, planner)
    deps.agent_engine = "v1"
    deps.decisive_rule = True  # ADR-0007: the forced rule is opt-in (TIA_DECISIVE_RULE)
    seen: list[str] = []
    deps.sources = {**deps.sources, "shodan": shodan({"mkcert": 2}, seen)}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await _with_host(factory, case_id, HOST_NAME, issuer_cn)
    run_id = await start(client, h, case_id, max_waves=1, **budget)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    return seen, await events_of(client, run_id)


def _issuer_steps(events: list[Any]) -> list[dict[str, Any]]:
    return [d for _, t, d in events if t == "pivot_planned" and d.get("transform_id") == ISSUER]


async def test_the_issuer_cn_of_a_private_ca_runs_even_when_the_planner_stops(
    client: AsyncClient, memory_app: Any
) -> None:
    seen, events = await _run(
        client, memory_app, CA_NAME, [lambda d: plan([], stop=True, reason="enough")]
    )
    [step] = _issuer_steps(events)
    assert step["rationale"].startswith("Decisive pivot (rule)")
    # Free count first, then the search (2 hosts fit in one page).
    assert [s.split(" ", 1)[0] for s in seen] == ["count", "search"]
    assert all("ssl.cert.issuer.cn" in s for s in seen)
    assert events[-1][2]["stop_reason"] == "enough"


async def test_the_rule_goes_before_the_planners_own_steps(
    client: AsyncClient, memory_app: Any
) -> None:
    def other(d: str) -> Any:  # the planner picks a free crt.sh lookup on the seed domain
        return plan(
            [transform("crtsh.domain_to_certs", refs_with_option(d, "crtsh.domain_to_certs", 1)[0])]
        )

    _, events = await _run(client, memory_app, CA_NAME, [other])
    planned = [d["transform_id"] for _, t, d in events if t == "pivot_planned" and d.get("step")]
    assert planned[0] == ISSUER and "crtsh.domain_to_certs" in planned


@pytest.mark.parametrize(
    ("issuer", "budget"),
    [
        (HOST_NAME, {}),  # self-signed: the name is its own subject, not a CA's
        (CA_NAME, {"max_api_credits": 0}),  # no credit left: the step would only be skipped
    ],
)
async def test_no_rule_without_a_private_ca_or_a_credit(
    client: AsyncClient, memory_app: Any, issuer: str, budget: dict[str, Any]
) -> None:
    seen, events = await _run(
        client, memory_app, issuer, [lambda d: plan([], stop=True, reason="enough")], **budget
    )
    assert _issuer_steps(events) == [] and seen == []
