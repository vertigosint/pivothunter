from tia.contracts.events import RunEventType
from tia.contracts.stubs import StubHuntExecutor, StubLLMProvider


def test_run_event_types_complete() -> None:
    expected = {
        "wave_started",
        "hypothesis_updated",
        "pivot_planned",
        "pivot_executing",
        "pivot_result",
        "pivot_skipped",
        "skill_consulted",
        "injection_flagged",
        "budget_update",
        "assessment_written",
        "run_paused",
        "run_completed",
    }
    assert {e.value for e in RunEventType} == expected


async def test_stub_llm() -> None:
    from tia.contracts.llm import LLMRequest

    provider = StubLLMProvider()
    resp = await provider.complete(LLMRequest(messages=[{"role": "user", "content": "hi"}]))
    assert resp.content == "stub"


async def test_stub_hunt_executor() -> None:
    from tia.contracts.hunt import HuntQueryRequest

    ex = StubHuntExecutor()
    result = await ex.execute(HuntQueryRequest(cql="*"))
    assert result.status == "stub"
