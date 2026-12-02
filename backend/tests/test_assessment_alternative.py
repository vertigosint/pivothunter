"""Alternative explanation in cluster assessments (T2.31.k).

A draft named what ties a cluster and what is generic, never the best explanation that is not
"one operator" (one hoster, one kit, a default). With `EngineDeps.assessment_alternative` the
prompt (`cluster_assessment@v7`) asks for it, the schema requires it, and the validator holds it
to the narrative's rules. Off by default: v5 and its schema, as the eval recordings hold them.

v7 (2026-12-01) widens the list v6 offered, before any of them was sent to a model: infrastructure
that is not the adversary's (a sinkhole, a vendor's hosts) and different tenants over time.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import login
from tests.test_assessment import (
    ScriptedWriter,
    answer,
    assess_deps,
    check,
    evidence_ids,
    graph_with_cluster,
    pack_fixture,
    start,
)
from tia.assessment.service import (
    ASSESSMENT_PROMPT_ALTERNATIVE,
    ASSESSMENT_PROMPT_DEFAULT,
    assessment_prompt,
)
from tia.assessment.writer import (
    ASSESSMENT_SCHEMA,
    ASSESSMENT_SCHEMA_ALTERNATIVE,
    MAX_ALTERNATIVE,
    AssessmentDraft,
)
from tia.db.models import Assessment
from tia.engine.runs import RunStatus, execute_run
from tia.llm.prompts import PromptLoader

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPLANATION = (
    "Both domains could sit behind one hosting reseller that issues one certificate for its "
    "customers [E:4][E:5]."
)
RULE_OUT = "The certificate is counted on no other customer of that reseller in scan data [E:3]."


# --- the validator ----------------------------------------------------------------------------


def test_a_cited_alternative_with_a_passive_rule_out_passes() -> None:
    result = check(pack_fixture(), alternative=(EXPLANATION, RULE_OUT))
    assert result.ok, result.errors
    assert {3, 4, 5} <= result.cited, "its citations count like the narrative's"
    assert check(pack_fixture()).ok, "not asked: nothing to check"


@pytest.mark.parametrize(
    "alternative",
    [
        (
            "Both domains could be seized names that a security vendor points at one sinkhole "
            "[E:4][E:5].",
            "Registration data showing both domains still held by their first registrant "
            "[E:4][E:5].",
        ),
        (
            "The two domains could have held the certificate at different times, under "
            "different owners [E:4][E:5].",
            "Certificate and resolution dates that place both in the same weeks [E:3].",
        ),
    ],
)
def test_the_alternatives_v7_adds_pass_the_validator(alternative: tuple[str, str]) -> None:
    # Not the adversary's infrastructure, and different tenants over time: the wording the
    # prompt invites must not trip the attribution or the active-step rules.
    result = check(pack_fixture(), alternative=alternative)
    assert result.ok, result.errors


@pytest.mark.parametrize(
    ("alternative", "problem"),
    [
        (("", RULE_OUT), "alternative explanation is empty"),
        (("   ", RULE_OUT), "alternative explanation is empty"),
        (("One reseller could host both domains.", RULE_OUT), "cites no evidence"),
        ((EXPLANATION, ""), "no rule-out"),
        (("The reseller also hosts [E:99].", RULE_OUT), "cites E:99, which is not in the evidence"),
        (
            ("Both also resolve to 203.0.113.77, a shared front [E:4].", RULE_OUT),
            "203.0.113.77",
        ),
        (("login-portal.example is a reseller's default name.", RULE_OUT), "login-portal.example"),
        ((EXPLANATION, "Connect to the hosts and grab their banners [E:3]."), "active action"),
    ],
)
def test_the_alternative_is_held_to_the_narratives_rules(
    alternative: tuple[str, str], problem: str
) -> None:
    result = check(pack_fixture(), alternative=alternative)
    assert not result.ok and any(problem in error for error in result.errors), result.errors


# --- the schema and the prompt ------------------------------------------------------------


def test_the_schema_requires_it_only_when_asked() -> None:
    assert "alternative" not in ASSESSMENT_SCHEMA["properties"]
    assert "alternative" not in ASSESSMENT_SCHEMA["required"]
    assert ASSESSMENT_SCHEMA_ALTERNATIVE["required"][-1] == "alternative"
    shape = ASSESSMENT_SCHEMA_ALTERNATIVE["properties"]["alternative"]
    assert shape["required"] == ["explanation", "rule_out"]
    assert shape["additionalProperties"] is False
    base = {
        "summary": "s",
        "narrative": "n",
        "likelihood": "likely",
        "confidence": "low",
    }
    assert AssessmentDraft.model_validate(base).alternative is None
    long = AssessmentDraft.model_validate(
        {**base, "alternative": {"explanation": "x" * 9000, "rule_out": "y" * 9000}}
    )
    assert long.alternative is not None
    assert len(long.alternative.explanation) == MAX_ALTERNATIVE
    assert len(long.alternative.rule_out) == 400


def test_the_default_prompt_is_pinned_and_v7_asks_for_the_alternative() -> None:
    loader = PromptLoader(REPO_ROOT / "prompts")
    assert (ASSESSMENT_PROMPT_DEFAULT, ASSESSMENT_PROMPT_ALTERNATIVE) == (5, 7)
    old = loader.load("cluster_assessment", ASSESSMENT_PROMPT_DEFAULT)
    new = loader.load("cluster_assessment", ASSESSMENT_PROMPT_ALTERNATIVE)
    assert "`alternative`" not in old.text and "`alternative`" in new.text
    assert "`rule_out`" in new.text and "passive" in new.text
    for name in (
        "one hoster or reseller",
        "one kit or framework run by unrelated operators",
        "infrastructure that is not the adversary's: a sinkhole",
        "different tenants over time",
        "chance on a common default",
    ):
        assert name in new.text, name
    assert "Name no organisation the evidence does not show" in new.text
    # It only adds: every line of v5 is still there, in order (one rule line is extended).
    remaining = iter(new.text.splitlines())
    for line in old.text.splitlines():
        assert any(candidate.startswith(line) for candidate in remaining), line
    rendered = new.render({k: "x" for k in re.findall(r"\$([a-z_]+)", new.text)})
    assert "$" not in rendered


def test_v7_changes_the_alternative_item_of_v6_and_nothing_else() -> None:
    # v6 was never sent to a model; it stays as written (a prompt file is never edited in place).
    loader = PromptLoader(REPO_ROOT / "prompts")
    v6 = loader.load("cluster_assessment", 6).text
    v7 = loader.load("cluster_assessment", 7).text

    def around(text: str) -> tuple[str, str, str]:
        head, _, rest = text.partition("- `alternative`:")
        item, _, tail = rest.partition("- `summary`:")
        assert head and item and tail
        return head, item, tail

    (head6, item6, tail6), (head7, item7, tail7) = around(v6), around(v7)
    assert (head6, tail6) == (head7, tail7)
    assert item6 != item7 and "sinkhole" not in item6 and "tenants" not in item6
    # The link windows the new alternative reads are what the evidence pack prints.
    assert "`seen …` windows" in item7 and "`undated`" in item7


# --- end to end ---------------------------------------------------------------------------


def with_alternative(system: str, explanation: str | None = None) -> dict[str, Any]:
    link = evidence_ids(system, "link")[0]
    return {
        **answer(system),
        "decisive": [],
        "generic": [],
        "alternative": {
            "explanation": explanation
            or f"A reseller could issue these certificates for unrelated customers [E:{link}].",
            "rule_out": f"Scan data showing the certificates on this seed only [E:{link}].",
        },
    }


async def assess(
    client: AsyncClient, memory_app: Any, script: list[Any], *, alternative: bool
) -> tuple[ScriptedWriter, str, dict[str, str], Any]:
    app, factory = memory_app
    writer = ScriptedWriter(script)
    deps = assess_deps(app, factory, writer)
    deps.assessment_alternative = alternative
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)
    started = await start(client, h, case_id, budget={"max_clusters": 1})
    assert started.status_code == 202, started.text
    run_id = uuid.UUID(started.json()["run"]["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    return writer, case_id, h, factory


async def test_an_assessment_argues_the_alternative_up_to_the_report(
    client: AsyncClient, memory_app: Any
) -> None:
    writer, case_id, h, factory = await assess(
        client,
        memory_app,
        # First answer: no alternative at all. The validator's refusal goes back, then a full one.
        [lambda s: answer(s), lambda s: with_alternative(s)],
        alternative=True,
    )
    assert writer.calls == 2
    assert "alternative: field required" in writer.prompts[1]
    assert "`alternative`" in writer.prompts[0], "the v7 prompt asked for it"

    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert listed[0]["status"] == "accepted"
    assert listed[0]["alternative"]["explanation"].startswith("A reseller could issue")
    assert listed[0]["alternative"]["rule_out"].startswith("Scan data showing")
    async with factory() as session:
        row = await session.scalar(select(Assessment))
    assert row is not None and row.attributes["prompt"] == "cluster_assessment@v7"
    assert row.attributes["alternative"]["explanation"] == listed[0]["alternative"]["explanation"]

    exported = await client.post(f"/api/v1/cases/{case_id}/reports", json={}, headers=h)
    text = exported.json()["markdown"]
    assert "**Alternative explanation** (the best reading that is not one operator" in text
    assert "A reseller could issue these certificates for unrelated customers [E:" in text
    assert "What would rule it out: Scan data showing the certificates on this seed only" in text


async def test_an_uncited_alternative_is_rejected_like_any_claim(
    client: AsyncClient, memory_app: Any
) -> None:
    uncited = "A reseller could issue these certificates for unrelated customers."
    writer, case_id, _, _ = await assess(
        client,
        memory_app,
        [lambda s: with_alternative(s, uncited)],  # twice: the repair repeats the fault
        alternative=True,
    )
    assert writer.calls == 2
    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert listed[0]["status"] == "rejected"
    assert any("alternative explanation cites no evidence" in e for e in listed[0]["errors"])


async def test_off_by_default_nothing_is_asked_and_nothing_is_kept(
    client: AsyncClient, memory_app: Any
) -> None:
    # The model volunteers an alternative nobody asked for, uncited: it is dropped, not stored.
    writer, case_id, h, factory = await assess(
        client,
        memory_app,
        [lambda s: with_alternative(s, "An uncited aside about a reseller.")],
        alternative=False,
    )
    assert writer.calls == 1 and "`alternative`" not in writer.prompts[0]
    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert listed[0]["status"] == "accepted" and listed[0]["alternative"] is None
    async with factory() as session:
        row = await session.scalar(select(Assessment))
    assert row is not None and row.attributes["prompt"] == "cluster_assessment@v5"
    assert row.attributes["alternative"] is None
    exported = await client.post(f"/api/v1/cases/{case_id}/reports", json={}, headers=h)
    assert "Alternative explanation" not in exported.json()["markdown"]


async def test_the_prompt_choice_follows_the_flag(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    deps = assess_deps(app, factory, ScriptedWriter([lambda s: answer(s)]))
    assert assessment_prompt(deps).ref == "cluster_assessment@v5"
    deps.assessment_alternative = True
    assert assessment_prompt(deps).ref == "cluster_assessment@v7"
    deps.prompts = None
    with pytest.raises(RuntimeError, match="no LLM provider"):
        assessment_prompt(deps)
