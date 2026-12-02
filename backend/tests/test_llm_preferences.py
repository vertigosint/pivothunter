"""Settings UI (T1.27): the preferred model goes first, and the egress policy still applies."""

from __future__ import annotations

from tests.test_llm_router import OSINT, USER, FakeProvider, catalog, policy
from tia.contracts.llm import LLMRequest
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.router import CostLedger, LLMRouter


async def test_the_preferred_model_goes_first_and_the_policy_still_applies() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    prefs: dict[str, str] = {"t": "mistral/m"}

    async def preferences() -> dict[str, str]:
        return prefs

    outcomes: dict[str, LLMError | float] = {"anthropic/c": 0.01, "mistral/m": 0.01}
    r = LLMRouter(
        catalog("anthropic/c", "mistral/m"),
        policy(),
        lambda ref: FakeProvider(ref, outcomes[ref], calls),
        preferences=preferences,
    )
    assert await r.ordered_chain("t") == ["mistral/m", "anthropic/c"]
    routed = await r.complete(
        "t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0)
    )
    assert routed.served_by == "mistral/m"

    # A catalog model outside the chain may be preferred, never one missing from the catalog.
    prefs["t"] = "local/l"
    assert await r.ordered_chain("t") == ["local/l", "anthropic/c", "mistral/m"]
    prefs["t"] = "openai/gpt"
    assert await r.ordered_chain("t") == ["anthropic/c", "mistral/m"]

    # The egress policy still blocks a preferred provider.
    prefs["t"] = "anthropic/c"
    calls.clear()
    routed = await r.complete(
        "t",
        LLMRequest(messages=USER),
        data_classes={DataClass.CASE_METADATA},
        ledger=CostLedger(1.0),
    )
    assert routed.served_by == "mistral/m" and [c[0] for c in calls] == ["mistral/m"]


async def test_an_unreadable_preference_leaves_the_configured_chain() -> None:
    async def broken() -> dict[str, str]:
        raise RuntimeError("database down")

    r = LLMRouter(
        catalog("anthropic/c", "mistral/m"),
        policy(),
        lambda ref: FakeProvider(ref, 0.01, []),
        preferences=broken,
    )
    assert await r.ordered_chain("t") == ["anthropic/c", "mistral/m"]
