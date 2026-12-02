"""T2.33: a rule counted on the engine the analyst picks (`tia.rules.counting`).

Shodan's free count stays the default; Netlas, ZoomEye, Modat and Censys are counted only when
named, within the caps; a superset render is counted as an upper bound (or refused, by
policy). The engines answer with the fixtures of
their own client tests (verbatim subsets of real responses); nothing reaches the network.
"""

from __future__ import annotations

import json
from typing import Any, get_args

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests import test_censys_client as censys_world
from tests import test_modat_client as modat_world
from tests import test_netlas_client as netlas_world
from tests import test_zoomeye_client as zoomeye_world
from tests.conftest import audit_jsonl
from tests.test_case_rules import _framework_case
from tia.api.routes.rules_routes import CountEngine
from tia.athar.convert import convert, upper_bound
from tia.athar.loader import load
from tia.db.models import ApiCall
from tia.rules import counting
from tia.rules.athar import canonical

HEAD = """\
title: A rule
id: eb676741-65ea-4f68-a958-70647b398721
status: experimental
target:
  protocol: http
identifies:
  family: example
  category: offensive-tool
confidence: medium
"""
JARM = "27d27d27d00027d00042d43d00041df04c41293ba84f6efe3a613b22f983e6"
# Exact on every engine TIA runs, one alternative.
ONE = canonical(f"{HEAD}detection:\n  a:\n    tls.jarm: {JARM}\n  condition: a\n")
# Two alternatives: one joined query on ZoomEye, counted one alternative at a time.
TWO = canonical(
    f"{HEAD}detection:\n  a:\n    http.favicon.mmh3: 708578229\n"
    "  b:\n    http.title: Example C2\n  condition: a or b\n"
)
# Netlas has no favicon field: the condition is dropped, the render is a superset.
DROPPED = canonical(
    f"{HEAD}detection:\n  a:\n    http.favicon.mmh3: 708578229\n"
    "    http.title: Example C2\n  condition: a\n"
)


def _netlas(seen: list[httpx.Request], counts: list[int] | None = None) -> Any:
    answers = [(200, json.dumps({"count": n}).encode()) for n in counts or []]
    return netlas_world.client(
        {
            netlas_world.COUNT: answers
            or (200, netlas_world.load("responses_count_ip_8.8.8.8.json")),
            netlas_world.PROFILE: (200, netlas_world.load("profile_data.json")),
        },
        seen,
    )


def _count_requests(seen: list[httpx.Request]) -> list[httpx.Request]:
    return [r for r in seen if r.url.path == netlas_world.COUNT[1]]


async def _api_calls(memory_app: Any, source: str) -> list[ApiCall]:
    _, factory = memory_app
    async with factory() as session:
        return list(await session.scalars(select(ApiCall).where(ApiCall.source == source)))


def test_the_route_names_the_engines_of_the_counting_module() -> None:
    assert set(get_args(CountEngine)) == set(counting.ENGINES)
    assert next(iter(counting.ENGINES)) == "shodan"  # the free one comes first
    assert {e for e, c in counting.ENGINES.items() if c.confirm} == {"modat", "censys"}


def test_a_count_sends_one_query_per_alternative() -> None:
    assert [q.text for q in counting.plan(ONE, "netlas")] == [f"jarm:{JARM}"]
    two = counting.plan(TWO, "zoomeye")
    assert [q.text for q in two] == ['iconhash="708578229"', 'title="Example C2"']
    assert [q.clauses for q in two] == [
        [["iconhash", "708578229", "eq"]],
        [["title", "Example C2", "eq"]],
    ]
    view = convert(load(TWO)).engines["zoomeye"]
    assert len(view.queries) == 1 and len(view.branches) == 2  # one joined text, two requests


def test_a_superset_render_is_an_upper_bound_or_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    netlas = convert(load(DROPPED)).engines["netlas"]
    assert netlas.fidelity == "superset" and upper_bound(netlas)
    assert not upper_bound(convert(load(ONE)).engines["netlas"])
    # (ANALYST TUNING, queue #94) Counted, and each row says it is an upper bound.
    assert counting.COUNT_SUPERSET is True
    assert [(q.text, q.upper_bound) for q in counting.plan(DROPPED, "netlas")] == [
        ('http.title:"Example C2"', True)
    ]
    assert [q.upper_bound for q in counting.plan(ONE, "netlas")] == [False]
    # The strict policy refuses it before any request, and still counts an exact render.
    monkeypatch.setattr(counting, "COUNT_SUPERSET", False)
    with pytest.raises(counting.CountRefusedError, match="superset"):
        counting.plan(DROPPED, "netlas")
    assert len(counting.plan(ONE, "netlas")) == 1
    # No query at all is refused too, with its own words.
    with pytest.raises(counting.CountRefusedError, match="no query"):
        counting.plan(
            canonical(f"{HEAD}detection:\n  a:\n    http.favicon.mmh3: 1\n  condition: a\n"),
            "netlas",
        )


async def test_a_proposal_is_counted_on_netlas_only_when_asked(
    client: AsyncClient, memory_app: Any
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    seen: list[httpx.Request] = []
    deps.sources["netlas"] = _netlas(seen)
    deps.daily_quotas["netlas"] = 50
    url = f"/api/v1/cases/{case_id}/rules/preview"

    # Listing, checking and the default count never reach Netlas.
    listing = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    engines = {e["name"]: e for e in listing["count_engines"]}
    assert list(engines) == list(counting.ENGINES)
    assert engines["netlas"]["enabled"] and not engines["netlas"]["free"]
    assert engines["netlas"]["daily_limit"] == 50 and engines["netlas"]["used_today"] == 0
    assert not engines["zoomeye"]["enabled"] and engines["zoomeye"]["daily_limit"] is None
    assert not any(e["preferred"] for e in engines.values())
    assert (await client.post(url, json={"yaml": ONE}, headers=h)).status_code == 200
    plain = await client.post(url, json={"yaml": ONE, "count": True}, headers=h)
    assert plain.status_code == 200 and "engine_counts" not in plain.json()
    assert _count_requests(seen) == []

    counted = await client.post(
        url, json={"yaml": ONE, "count": True, "engine": "netlas"}, headers=h
    )
    assert counted.status_code == 200, counted.text
    out = counted.json()["engine_counts"]
    assert out["engine"] == "netlas" and out["unit"] == "responses"
    assert out["rows"] == [{"query": f"jarm:{JARM}", "total": 27864, "upper_bound": False}]
    assert out["requests"] == 1 and out["stopped"] is None
    assert "counts" not in counted.json()  # Shodan was not asked
    sent = _count_requests(seen)
    assert len(sent) == 1 and sent[0].url.params["q"] == f"jarm:{JARM}"

    # The request is in `api_calls` (the daily cap reads it) and in the audit, without the text.
    calls = await _api_calls(memory_app, "netlas")
    assert [(c.transform_id, c.query) for c in calls] == [("rules.count", f"jarm:{JARM}")]
    audit = (await audit_jsonl(memory_app)).replace(" ", "")
    assert '"action":"count"' in audit and '"engine":"netlas"' in audit
    assert JARM not in audit
    used = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["count_engines"]
    assert {e["name"]: e["used_today"] for e in used}["netlas"] == 1

    # The view says what a count would send, and whether it could only be an upper bound.
    view = counted.json()["engines"]["netlas"]
    assert view["alternatives"] == 1 and view["upper_bound"] is False
    assert engines["netlas"]["counts_superset"] is True

    # A superset render (Netlas has no favicon field) is counted and said to be an upper bound.
    broader = await client.post(
        url, json={"yaml": DROPPED, "count": True, "engine": "netlas"}, headers=h
    )
    assert broader.status_code == 200, broader.text
    assert broader.json()["engines"]["netlas"]["upper_bound"] is True
    assert [r["upper_bound"] for r in broader.json()["engine_counts"]["rows"]] == [True]


async def test_the_daily_cap_and_the_strict_policy_refuse_before_any_request(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    seen: list[httpx.Request] = []
    deps.sources["netlas"] = _netlas(seen)
    deps.daily_quotas["netlas"] = 0
    url = f"/api/v1/cases/{case_id}/rules/preview"

    capped = await client.post(
        url, json={"yaml": ONE, "count": True, "engine": "netlas"}, headers=h
    )
    assert capped.status_code == 422 and "daily cap: 0/0" in capped.json()["detail"]
    deps.daily_quotas["netlas"] = 50
    monkeypatch.setattr(counting, "COUNT_SUPERSET", False)
    dropped = await client.post(
        url, json={"yaml": DROPPED, "count": True, "engine": "netlas"}, headers=h
    )
    assert dropped.status_code == 422 and "superset" in dropped.json()["detail"]
    no_key = await client.post(
        url, json={"yaml": ONE, "count": True, "engine": "zoomeye"}, headers=h
    )
    assert no_key.status_code == 422 and "not configured" in no_key.json()["detail"]
    unknown = await client.post(url, json={"yaml": ONE, "count": True, "engine": "fofa"}, headers=h)
    assert unknown.status_code == 422  # not an engine TIA counts on
    assert _count_requests(seen) == []
    assert await _api_calls(memory_app, "netlas") == []


async def test_zoomeye_counts_each_alternative_with_a_one_record_probe(
    client: AsyncClient, memory_app: Any
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    seen: list[httpx.Request] = []
    page = zoomeye_world.load("search_jarm_nginx_de.json")
    deps.sources["zoomeye"] = zoomeye_world.client([(200, page)], seen)
    deps.daily_quotas["zoomeye"] = 2

    counted = await client.post(
        f"/api/v1/cases/{case_id}/rules/preview",
        json={"yaml": TWO, "count": True, "engine": "zoomeye"},
        headers=h,
    )
    assert counted.status_code == 200, counted.text
    out = counted.json()["engine_counts"]
    assert out["unit"] == "records" and out["requests"] == 2
    assert [r["query"] for r in out["rows"]] == ['iconhash="708578229"', 'title="Example C2"']
    assert {r["total"] for r in out["rows"]} == {86}
    assert [json.loads(r.content)["pagesize"] for r in seen] == [1, 1]  # a probe, never a page
    assert len(await _api_calls(memory_app, "zoomeye")) == 2
    # The day's cap is spent: the next count is refused whole.
    again = await client.post(
        f"/api/v1/cases/{case_id}/rules/preview",
        json={"yaml": ONE, "count": True, "engine": "zoomeye"},
        headers=h,
    )
    assert again.status_code == 422 and "daily cap: 2/2" in again.json()["detail"]
    assert len(seen) == 2


async def test_modat_and_censys_need_the_analysts_confirmation(
    client: AsyncClient, memory_app: Any
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    modat_seen: list[httpx.Request] = []
    censys_seen: list[httpx.Request] = []
    deps.sources["modat"] = modat_world.client(
        {
            modat_world.QUOTA: (200, modat_world.load("quotas.json")),
            modat_world.SEARCH: (200, modat_world.load("host_search_ip_8.8.8.8.json")),
        },
        modat_seen,
    )
    deps.sources["censys"] = censys_world.client(
        {
            ("POST", "/v3/global/search/query"): (
                403,
                (censys_world.FIXTURES / "search_forbidden_free_tier.json").read_bytes(),
            )
        },
        censys_seen,
    )
    deps.daily_quotas["modat"] = 10
    url = f"/api/v1/cases/{case_id}/rules/preview"

    for engine in ("modat", "censys"):
        asked = await client.post(
            url, json={"yaml": ONE, "count": True, "engine": engine}, headers=h
        )
        assert asked.status_code == 422 and "confirm it first" in asked.json()["detail"]
    assert modat_seen == [] and censys_seen == []

    modat = await client.post(
        url,
        json={"yaml": ONE, "count": True, "engine": "modat", "confirm_credits": True},
        headers=h,
    )
    assert modat.status_code == 200, modat.text
    assert modat.json()["engine_counts"]["rows"] == [
        {"query": f"tls.jarm={JARM}", "total": 1, "upper_bound": False}
    ]
    searches = [r for r in modat_seen if r.url.path == modat_world.SEARCH[1]]
    assert len(searches) == 1 and json.loads(searches[0].content)["query"] == f"tls.jarm={JARM}"
    # Only the total is read: the host the search returned is nowhere in the answer.
    assert "8.8.8.8" not in modat.text

    # A free Censys token cannot search (403, verified 2026-11-01): the count says so and
    # nothing is kept.
    censys = await client.post(
        url,
        json={"yaml": ONE, "count": True, "engine": "censys", "confirm_credits": True},
        headers=h,
    )
    assert censys.status_code == 422 and "organization" in censys.json()["detail"]
    assert len(censys_seen) == 1
    audit = (await audit_jsonl(memory_app)).replace(" ", "")
    assert '"engine":"censys"' in audit and '"stopped":true' in audit


async def test_a_validated_rule_keeps_each_engines_count(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    seen: list[httpx.Request] = []
    deps.sources["netlas"] = _netlas(seen, [42, 43])
    deps.daily_quotas["netlas"] = 50

    class FakeShodan:
        enabled = True

        async def count_stats(self, filters: list[Any], facets: Any = None) -> dict[str, Any]:
            return {"total": 7}

    monkeypatch.setattr("tia.rules.athar.ShodanSourceClient", FakeShodan)
    deps.sources["shodan"] = FakeShodan()
    saved = await client.post(f"/api/v1/cases/{case_id}/rules", json={"yaml": ONE}, headers=h)
    assert saved.status_code == 201, saved.text
    url = f"/api/v1/rules/{saved.json()['id']}/count"

    # No body: the free Shodan count, as before T2.33.
    shodan = await client.post(url, headers=h)
    assert shodan.status_code == 200 and shodan.json()["counts"]["totals"] == [7]
    assert _count_requests(seen) == []

    netlas = await client.post(url, json={"engine": "netlas"}, headers=h)
    assert netlas.status_code == 200, netlas.text
    counts = netlas.json()["counts"]
    assert counts["totals"] == [7]  # Shodan's count is still there
    assert counts["engines"]["netlas"]["rows"] == [
        {"query": f"jarm:{JARM}", "total": 42, "upper_bound": False}
    ]
    # Shodan counted again: Netlas's count stays; Netlas again: its newer total replaces it.
    assert (await client.post(url, headers=h)).json()["counts"]["engines"]["netlas"]
    newer = await client.post(url, json={"engine": "netlas"}, headers=h)
    assert newer.json()["counts"]["engines"]["netlas"]["rows"][0]["total"] == 43
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["validated"][0]
    assert listed["counts"]["engines"]["netlas"]["rows"][0]["total"] == 43
    assert listed["counts"]["breadth"][0]["breadth"] == "huntable"  # Shodan's reading only

    # A new text erases every count: none of them was made for it.
    edited = await client.put(
        f"/api/v1/rules/{saved.json()['id']}",
        json={"yaml": ONE.replace("A rule", "A rule, edited")},
        headers=h,
    )
    assert edited.status_code == 200 and edited.json()["counts"] == {}
    audit = (await audit_jsonl(memory_app)).replace(" ", "")
    assert audit.count('"action":"count"') == 2 and JARM not in audit


async def test_the_preferred_provider_is_named_never_picked(
    client: AsyncClient, memory_app: Any
) -> None:
    from tia.app_settings import RunDefaults, set_run_defaults
    from tia.engine.agent import AgentBudget

    case_id, h, deps = await _framework_case(client, memory_app)
    seen: list[httpx.Request] = []
    deps.sources["netlas"] = _netlas(seen)
    deps.daily_quotas["netlas"] = 50
    _, factory = memory_app
    async with factory() as session:
        await set_run_defaults(session, RunDefaults(agent=AgentBudget(preferred_source="netlas")))
        await session.commit()

    listing = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert [e["name"] for e in listing["count_engines"] if e["preferred"]] == ["netlas"]
    # Still nothing sent: a count without an engine is Shodan's (not configured here).
    counted = await client.post(
        f"/api/v1/cases/{case_id}/rules/preview", json={"yaml": ONE, "count": True}, headers=h
    )
    assert counted.status_code == 200 and counted.json()["counts"] is None
    assert _count_requests(seen) == []
