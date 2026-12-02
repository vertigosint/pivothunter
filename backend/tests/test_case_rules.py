"""Case rules (T2.29, ADR-0017): TIA proposes Athar rules, the analyst validates them; TIA does
not hunt with them (analyst 2026-11-30). Replaces the signature tests (T2.07, T2.25.e)."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import audit_jsonl, login
from tests.test_code_analysis_run import OWNER, REPO, CodeFake, World, hostile_files, start, wire
from tia.engine.runs import RunStatus, execute_run


async def _framework_case(client: AsyncClient, memory_app: Any) -> tuple[str, dict[str, str], Any]:
    """A framework case with one finished code analysis (the hostile test repository)."""
    app, factory = memory_app
    deps = wire(app, factory, World(hostile_files()), CodeFake())
    h = {"x-csrf-token": await login(client, app)}
    created = await start(client, h, f"https://github.com/{OWNER}/{REPO}")
    assert await execute_run(uuid.UUID(created.json()["id"]), deps) is RunStatus.COMPLETED
    return str(created.json()["case_id"]), h, deps


async def test_a_code_analysis_proposes_rules_the_analyst_validates(
    client: AsyncClient, memory_app: Any
) -> None:
    case_id, h, _ = await _framework_case(client, memory_app)
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    proposed = listed["proposed"]
    assert proposed and listed["validated"] == [] and listed["dismissed"] == []
    family = next(p for p in proposed if p["kind"] == "family")
    assert family["origin"] == "code_analysis" and family["verified"] is True
    assert family["key"].startswith("code:") and f"{OWNER}/{REPO}" in family["source"]
    assert "http.favicon.hash:56641965" in family["engines"]["shodan"]["queries"]

    # Validate as proposed.
    ok = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"proposal_key": family["key"]}, headers=h
    )
    assert ok.status_code == 201, ok.text
    rule = ok.json()
    assert (rule["status"], rule["origin"], rule["version"], rule["edited"]) == (
        "validated",
        "code_analysis",
        1,
        False,
    )
    assert rule["yaml"] == family["yaml"] and rule["verify"]["ok"] is True
    again = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"proposal_key": family["key"]}, headers=h
    )
    assert again.status_code == 422  # decided once

    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert family["key"] not in {p["key"] for p in listed["proposed"]}
    assert [r["id"] for r in listed["validated"]] == [rule["id"]]

    # Edit: a new version, the proposal kept next to it.
    edited_text = rule["yaml"].replace("status: 'experimental'", "status: 'test'")
    assert edited_text != rule["yaml"]
    edited = await client.put(f"/api/v1/rules/{rule['id']}", json={"yaml": edited_text}, headers=h)
    assert edited.status_code == 200, edited.text
    assert edited.json()["version"] == 2 and edited.json()["edited"] is True
    assert edited.json()["proposed_yaml"] == family["yaml"]
    bad = await client.put(f"/api/v1/rules/{rule['id']}", json={"yaml": "title: x"}, headers=h)
    assert bad.status_code == 422 and "not a valid Athar rule" in bad.json()["detail"]

    # Dismiss another proposal; withdraw both decisions: the proposals come back.
    other = next(p for p in proposed if p["key"] != family["key"])
    gone = await client.post(
        f"/api/v1/cases/{case_id}/rules/dismiss", json={"proposal_key": other["key"]}, headers=h
    )
    assert gone.status_code == 201
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert other["key"] not in {p["key"] for p in listed["proposed"]}
    dismissed_id = listed["dismissed"][0]["id"]
    for rid in (rule["id"], dismissed_id):
        assert (await client.delete(f"/api/v1/rules/{rid}", headers=h)).status_code == 200
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    keys = {p["key"] for p in listed["proposed"]}
    assert {family["key"], other["key"]} <= keys and listed["validated"] == []

    # The audit names the decisions with the text's SHA, never the text.
    audit = await audit_jsonl(memory_app)
    for action in ("validate", "edit", "dismiss", "withdraw"):
        assert f'"action":"{action}"' in audit.replace(" ", ""), action
    assert "56641965" not in audit


async def test_the_analyst_brings_a_rule_and_previews_it(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id, h, deps = await _framework_case(client, memory_app)
    text = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["proposed"][0]["yaml"]

    class FakeShodan:
        enabled = True
        calls = 0

        async def count_stats(self, filters: list[Any], facets: Any = None) -> dict[str, Any]:
            FakeShodan.calls += 1
            return {"total": 7}

    monkeypatch.setattr("tia.rules.athar.ShodanSourceClient", FakeShodan)
    deps.sources["shodan"] = FakeShodan()
    preview = await client.post(
        f"/api/v1/cases/{case_id}/rules/preview", json={"yaml": text, "count": True}, headers=h
    )
    assert preview.status_code == 200, preview.text
    assert preview.json()["counts"] and set(preview.json()["counts"]) == {7}
    # T2.32: each count is rated like a run outcome's rule, and the text is read as typed rows.
    assert {b["breadth"] for b in preview.json()["breadth"]} == {"huntable"}
    assert preview.json()["summary"]["selections"]
    proposal = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["proposed"][0]
    assert proposal["context"]["kind"] == "code_analysis"
    assert proposal["context"]["repository"] == f"{OWNER}/{REPO}"
    assert proposal["title"] == f"{OWNER}/{REPO} - {proposal['context']['short']}"

    brought = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"yaml": text, "name": "Mine"}, headers=h
    )
    assert brought.status_code == 201, brought.text
    assert brought.json()["origin"] == "analyst" and brought.json()["name"] == "Mine"
    counted = await client.post(f"/api/v1/rules/{brought.json()['id']}/count", headers=h)
    assert counted.status_code == 200 and set(counted.json()["counts"]["totals"]) == {7}
    mine = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["validated"][0]
    assert {b["breadth"] for b in mine["counts"]["breadth"]} == {"huntable"}
    assert mine["context"] is None  # brought by the analyst: no proposal behind it
    # A rule TIA brought in by the analyst is deleted on withdraw (no proposal to go back to).
    assert (
        await client.delete(f"/api/v1/rules/{brought.json()['id']}", headers=h)
    ).status_code == 200
    assert (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["validated"] == []

    refused = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"yaml": "not: [an athar rule"}, headers=h
    )
    assert refused.status_code == 422
    bad_key = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"proposal_key": "x:y"}, headers=h
    )
    assert bad_key.status_code == 422  # not a proposal key's shape


async def test_a_cluster_proposes_its_rules(client: AsyncClient, memory_app: Any) -> None:
    from tests.test_hunt_agent import SHA1, add_cluster
    from tests.test_runs import seed
    from tests.test_runs import wire as wire_runs

    app, factory = memory_app
    wire_runs(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await add_cluster(factory, case_id)
    proposed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["proposed"]
    assert proposed and all(p["origin"] == "cluster" for p in proposed)
    assert all(p["key"].startswith("cluster:") and "Cluster C" in p["source"] for p in proposed)
    assert any(
        f"ssl.cert.fingerprint:{SHA1}" in q
        for p in proposed
        for q in p["engines"]["shodan"]["queries"]
    )
    ok = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"proposal_key": proposed[0]["key"]}, headers=h
    )
    assert ok.status_code == 201 and ok.json()["origin"] == "cluster"

    # T2.32: a proposal says what it matches and where it comes from as typed facts, and the
    # validated rule keeps that origin while TIA still proposes it.
    first = proposed[0]
    assert first["summary"]["condition_count"] >= 1 and first["summary"]["selections"]
    context = first["context"]
    assert context["kind"] == "cluster" and context["cluster_id"].startswith("C")
    assert context["confidence"] in ("high", "moderate", "low") and context["hosts"] >= 1
    assert context["short"] and not context["short"].startswith("PivotHunter cluster")
    assert first["title"].endswith(context["short"])
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert listed["validated"][0]["context"] == context
    assert listed["validated"][0]["summary"] == first["summary"]

    # The same rule brought by the analyst: the proposals with the same Shodan queries are
    # duplicates, hidden and named on the validated rule (analyst 2026-11-30).
    assert (await client.delete(f"/api/v1/rules/{ok.json()['id']}", headers=h)).status_code == 200
    mine = await client.post(
        f"/api/v1/cases/{case_id}/rules", json={"yaml": proposed[0]["yaml"]}, headers=h
    )
    assert mine.status_code == 201
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert proposed[0]["key"] not in {p["key"] for p in listed["proposed"]}
    assert listed["validated"][0]["also_proposed"] == [proposed[0]["source"]]
    assert listed["hidden_duplicates"] == 1


async def test_rules_belong_to_pivot_and_framework_cases(
    client: AsyncClient, memory_app: Any
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}
    trends = (
        await client.post("/api/v1/cases", json={"title": "t", "kind": "trends"}, headers=h)
    ).json()["id"]
    assert (await client.get(f"/api/v1/cases/{trends}/rules")).json()["proposed"] == []
    refused = await client.post(f"/api/v1/cases/{trends}/rules", json={"yaml": "x"}, headers=h)
    assert refused.status_code == 409
    assert (await client.get(f"/api/v1/cases/{uuid.uuid4()}/rules")).status_code == 404
    assert (await client.get("/api/v1/cases/x/signatures")).status_code in (404, 422)


async def test_an_analysis_stopped_by_the_qualification_proposes_nothing(
    client: AsyncClient, memory_app: Any
) -> None:
    from sqlalchemy import select

    from tia.db.models import CodeAnalysis

    case_id, _, _ = await _framework_case(client, memory_app)
    _, factory = memory_app
    async with factory() as session:
        row = await session.scalar(select(CodeAnalysis))
        assert row is not None
        row.flags = {**(row.flags or {}), "not_analysed": True}
        await session.commit()
    assert (await client.get(f"/api/v1/cases/{case_id}/rules")).json()["proposed"] == []


# --- migration 0014 ------------------------------------------------------------------------------


def _alembic(db: Path) -> Any:
    from alembic.config import Config

    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db.as_posix()}")
    cfg.attributes["configure_logger"] = False
    return cfg


def test_migration_turns_signatures_into_rules(tmp_path: Path) -> None:
    from alembic import command

    db = tmp_path / "m.db"
    cfg = _alembic(db)
    command.upgrade(cfg, "0013_audit_append_only")
    case, entity = uuid.uuid4().hex, uuid.uuid4().hex
    sigs = {
        "literal": json.dumps(
            {"clauses": [{"field": "http.title", "op": "eq", "value": "Nightjar"}]}
        ),
        "ref": json.dumps(
            {"clauses": [{"field": "net", "op": "eq", "entity_id": str(uuid.UUID(entity))}]}
        ),
        "yara": "rule x { condition: true }",
    }
    types = {"literal": "shodan_query", "ref": "shodan_query", "yara": "vt_livehunt_yara"}
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO cases (id, title, tlp, tags, analyst, status, kind, created_at,"
            " updated_at) VALUES (?, 'c', 'AMBER', '[]', NULL, 'open', 'pivot', '2026-11-30',"
            " '2026-11-30')",
            (case,),
        )
        conn.execute(
            "INSERT INTO entities (id, case_id, type, value, normalised_value, attributes,"
            " created_at, updated_at) VALUES (?, ?, 'ipv4', '203.0.113.9', '203.0.113.9', '{}',"
            " '2026-11-30', '2026-11-30')",
            (entity, case),
        )
        for name, body in sigs.items():
            conn.execute(
                "INSERT INTO signatures (id, case_id, name, sig_type, body, validation_result,"
                " hit_count, created_at, updated_at) VALUES (?, ?, ?, ?, ?, '{}', 2,"
                " '2026-11-30', '2026-11-30')",
                (uuid.uuid4().hex, case, name, types[name], body),
            )
    command.upgrade(cfg, "head")
    with sqlite3.connect(db) as conn:
        rows = {
            r[0]: (r[1], r[2], json.loads(r[3]))
            for r in conn.execute("SELECT name, status, yaml, legacy FROM case_rules")
        }
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        columns = {r[1] for r in conn.execute("PRAGMA table_info(trend_snapshot_heuristics)")}
    assert "signatures" not in tables and "rule_id" in columns
    assert rows["literal"][0] == "validated" and "Nightjar" in (rows["literal"][1] or "")
    assert rows["ref"][0] == "validated" and "203.0.113.9" in (rows["ref"][1] or "")
    assert rows["yara"][0] == "dismissed" and rows["yara"][1] is None
    assert all(r[2]["hit_count"] == 2 and r[2]["body"] for r in rows.values())  # nothing lost

    command.downgrade(cfg, "0013_audit_append_only")
    with sqlite3.connect(db) as conn:
        back = {r[0]: r[1] for r in conn.execute("SELECT name, sig_type FROM signatures")}
    assert back == types


def _view(queries: list[str], uncovered: list[str] | None = None) -> dict[str, Any]:
    return {
        "fidelity": "exact" if not uncovered else "partial",
        "queries": queries,
        "uncovered": uncovered or [],
    }


def test_a_stricter_proposal_with_the_same_shodan_queries_stays_listed() -> None:
    """Shodan's conversion is lossy: equal Shodan queries do not make a duplicate when the
    proposal adds a condition Shodan cannot express, or a query on another engine."""
    from tia.rules.service import dedupe

    def broad() -> dict[str, Any]:
        return {"verify": {"ok": True}, "engines": {"shodan": _view(['http.title:"X"'])}}

    stricter = {
        "key": "cluster:a",
        "source": "Cluster C1",
        "engines": {
            "shodan": _view(['http.title:"X"'], ["jarm"]),
            "zoomeye": _view(['title="X" && jarm="abc"']),
        },
    }
    listed, hidden = dedupe([broad()], [stricter])
    assert listed == [stricter] and hidden == 0

    same = {"key": "cluster:b", "source": "Cluster C2", "engines": broad()["engines"]}
    rule = broad()
    listed, hidden = dedupe([rule], [same])
    assert listed == [] and hidden == 1 and rule["also_proposed"] == ["Cluster C2"]


def test_a_broken_validated_rule_hides_nothing_and_every_twin_is_named() -> None:
    from tia.rules.service import dedupe

    engines = {"shodan": _view(["port:443"])}
    broken = {"verify": {"ok": False}, "engines": engines}
    proposal = {"key": "cluster:a", "source": "Cluster C1", "engines": engines}
    listed, hidden = dedupe([broken], [proposal])
    assert listed == [proposal] and hidden == 0 and "also_proposed" not in broken

    first = {"verify": {"ok": True}, "engines": engines}
    second = {"verify": {"ok": True}, "engines": engines}
    listed, hidden = dedupe([first, second], [proposal])
    assert listed == [] and hidden == 1
    assert first["also_proposed"] == second["also_proposed"] == ["Cluster C1"]


async def test_a_cluster_rule_shodan_counts_above_the_threshold_is_not_proposed(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2.25.j (measure 3 of T2.25.i: two cluster rules on 75,623 and 268,847 hosts): each
    cluster proposal is counted for free on read, cached per process; one above the prevalence
    threshold on every Shodan query is listed apart with its counts, never proposed."""
    from tests.test_hunt_agent import add_cluster
    from tests.test_runs import seed
    from tests.test_runs import wire as wire_runs
    from tia.rules import athar as rules_athar

    app, factory = memory_app
    deps, _ = wire_runs(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await add_cluster(factory, case_id)
    plain = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert plain["proposed"] and plain["too_broad"] == []  # no Shodan key: proposed, uncounted

    class FakeShodan:
        enabled = True
        calls = 0
        total = 268_847

        async def count_stats(self, filters: list[Any], facets: Any = None) -> dict[str, Any]:
            FakeShodan.calls += 1
            return {"total": FakeShodan.total}

    monkeypatch.setattr("tia.rules.athar.ShodanSourceClient", FakeShodan)
    monkeypatch.setattr(rules_athar, "_COUNT_CACHE", {})
    deps.sources["shodan"] = FakeShodan()
    listed = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert listed["proposed"] == []
    keys = {p["key"] for p in plain["proposed"]}
    assert {b["key"] for b in listed["too_broad"]} == keys
    first = listed["too_broad"][0]
    assert set(first["counts"]) == {268_847} and first["breadth"][0]["breadth"] == "too_broad"
    calls = FakeShodan.calls
    assert 0 < calls <= 8  # MAX_NEW_COUNTS per read
    again = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert again["too_broad"] == listed["too_broad"] and FakeShodan.calls == calls  # cached

    # A huntable count keeps the rule proposed, with its counts.
    monkeypatch.setattr(rules_athar, "_COUNT_CACHE", {})
    FakeShodan.total = 12
    huntable = (await client.get(f"/api/v1/cases/{case_id}/rules")).json()
    assert {p["key"] for p in huntable["proposed"]} == keys and huntable["too_broad"] == []


def test_too_broad_needs_every_query_counted_above_the_threshold() -> None:
    from tia.rules.athar import too_broad

    assert too_broad([5000, 2000], 1000)
    assert not too_broad([5000, 12], 1000)  # one alternative is huntable
    assert not too_broad([5000, None], 1000)  # one is uncounted
    assert not too_broad([], 1000) and not too_broad(None, 1000)
    assert not too_broad([5000], None)
