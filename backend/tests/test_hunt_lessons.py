"""Hunt lessons (T2.19.d, analyst option a): a lesson reaches the planner only when the case
holds its fingerprint, and the call then stays on Mistral (`analyst_methodology`)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import login
from tests.private_data import requires
from tests.test_agent import REPO_ROOT, ScriptedPlanner, agent_deps, plan, start
from tests.test_runs import seed
from tia.db.models import AuditEvent, Entity
from tia.engine.runs import RunStatus, execute_run
from tia.graph.vocabulary import EntityType
from tia.skills.store import FileSkillStore, SkillError, load_pack

PIKABOT_JARM = "21d19d00021d21d21c21d19d21d21dd188f9fdeea4d1b361be3a6ec494b2d2"
OTHER_JARM = "2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da"


@requires("skills/c2-families")
def test_the_pikabot_reference_declares_its_trigger() -> None:
    store = FileSkillStore([REPO_ROOT / "skills"], max_tokens_per_load=2000)
    assert store.trigger_types(["c2-families"]) == {"jarm"}
    hit = store.triggered_references(["c2-families"], {"jarm": {PIKABOT_JARM}})
    assert hit == [("c2-families", "pikabot")]
    assert store.triggered_references(["c2-families"], {"jarm": {OTHER_JARM}}) == []
    assert store.triggered_references(["c2-families"], {"domain": {PIKABOT_JARM}}) == []
    assert store.triggered_references(["no-such-pack"], {"jarm": {PIKABOT_JARM}}) == []


@pytest.mark.parametrize(
    "applies_when",
    ["applies_when: jarm", "applies_when:\n  jarm: []", "applies_when:\n  jarm: [1]"],
)
def test_a_malformed_trigger_rejects_the_pack(tmp_path: Path, applies_when: str) -> None:
    pack = tmp_path / "lessons"
    (pack / "references").mkdir(parents=True)
    (pack / "SKILL.md").write_text("---\nname: lessons\n---\n# x\n", encoding="utf-8")
    (pack / "references" / "a.md").write_text(f"---\n{applies_when}\n---\n# a\n", "utf-8")
    with pytest.raises(SkillError):
        load_pack(pack, max_tokens=500)


async def _add_jarm(factory: Any, case_id: str, value: str) -> None:
    async with factory() as session:
        session.add(
            Entity(
                id=uuid.uuid4(),
                case_id=uuid.UUID(case_id),
                type=EntityType.JARM.value,
                value=value,
                normalised_value=value,
                attributes={},
            )
        )
        await session.commit()


async def _planner_run(client: AsyncClient, memory_app: Any, jarm: str) -> tuple[str, list[Any]]:
    app, factory = memory_app
    planner = ScriptedPlanner([lambda d: plan([], stop=True, reason="enough")])
    deps = agent_deps(app, factory, planner)
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    await _add_jarm(factory, case_id, jarm)
    run_id = await start(client, h, case_id)
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    async with factory() as session:
        rows = list(await session.scalars(select(AuditEvent).where(AuditEvent.category == "llm")))
    return planner.prompts[0], rows


@requires("skills/c2-families")
async def test_the_lesson_reaches_the_planner_when_the_case_holds_its_fingerprint(
    client: AsyncClient, memory_app: Any
) -> None:
    prompt, rows = await _planner_run(client, memory_app, PIKABOT_JARM)
    assert "Lesson c2-families/pikabot" in prompt
    assert "port:1194,2078,2083,2222,2224,5000,5242" in prompt
    # The analyst's methodology: the egress policy keeps the call on Mistral.
    assert "analyst_methodology" in rows[0].payload["data_classes"]


async def test_an_unrelated_case_never_sees_the_lesson(
    client: AsyncClient, memory_app: Any
) -> None:
    prompt, rows = await _planner_run(client, memory_app, OTHER_JARM)
    assert "Lesson c2-families" not in prompt and "2224" not in prompt
    # The planner's packs (infra-pivoting, source-shodan) are public since the open-source release
    # (2026-12-01, explicit `data_class` mark): without a lesson the call carries no methodology.
    # With one, it does (test_the_lesson_reaches_the_planner_when_the_case_holds_its_fingerprint).
    assert "analyst_methodology" not in rows[0].payload["data_classes"]
