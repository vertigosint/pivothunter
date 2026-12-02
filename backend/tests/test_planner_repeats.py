"""The pivot planner never runs the same query twice in a run (code review 2026-11-30).

The planner only sees the last wave's outcome lines, so it could plan, at wave 3, the query it
ran at wave 1, and spend a step and a credit on it again. Code keeps the run's query keys.
"""

from __future__ import annotations

import uuid

from tia.engine.agent import AgentSession, AgentState
from tia.engine.digest import Digest
from tia.engine.planner import REPEATED_QUERY, Plan, run_query_key, validate_plan

JARM = "2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da"


def _plan(*queries: str) -> Plan:
    return Plan.model_validate(
        {
            "hypothesis": "h",
            "confidence": "low",
            "stop": False,
            "steps": [
                {"kind": "query", "entity": "E1", "query": q, "rationale": "r"} for q in queries
            ],
        }
    )


def _digest() -> Digest:
    return Digest(text="", refs={"E1": uuid.uuid4()}, types={"E1": "jarm"})


def test_a_query_already_run_in_this_run_is_refused() -> None:
    digest = _digest()
    first = validate_plan(_plan("ssl.jarm:@E1"), digest, wave=1, max_steps=4, query_available=True)
    assert len(first.steps) == 1 and first.steps[0].query is not None
    ran = [run_query_key(first.steps[0].query)]

    again = validate_plan(
        _plan("ssl.jarm:@E1", f"ssl.jarm:{JARM}"),
        digest,
        wave=3,
        max_steps=4,
        query_available=True,
        ran_queries=ran,
    )
    assert again.rejected == [("W3S1", REPEATED_QUERY)]
    assert [s.step_id for s in again.steps] == ["W3S2"]  # a literal is another query
    assert AgentSession.repeat_lines(again.rejected) == [f"W3S1: rejected ({REPEATED_QUERY})"]


def test_the_same_query_twice_in_one_plan_runs_once() -> None:
    validated = validate_plan(
        _plan("ssl.jarm:@E1", "ssl.jarm:@E1"), _digest(), wave=1, max_steps=4, query_available=True
    )
    assert [s.step_id for s in validated.steps] == ["W1S1"]
    assert validated.rejected == [("W1S2", "duplicate step")]
    assert AgentSession.repeat_lines(validated.rejected) == []  # nothing new for the prompt


def test_the_run_s_query_keys_survive_a_pause() -> None:
    keys = ["a" * 64, "b" * 64]
    state = AgentState(queried=keys)

    class _Ledger:
        spent_usd = 0.0

    saved = state.as_dict(_Ledger())  # type: ignore[arg-type]
    restored = AgentState()
    restored.restore(saved)
    assert restored.queried == keys
    restored.restore({"queried": [*keys, "not a sha", 3]})
    assert restored.queried == keys
    restored.restore({"queried": "not a list"})
    assert restored.queried == []
    assert "queried" not in AgentState().as_dict(_Ledger())  # type: ignore[arg-type]
