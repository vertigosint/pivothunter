"""LLM router (T1.05): egress policy blocks, fallback chain, run budget, prompts, audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.db.models import AuditEvent
from tia.llm.core import Catalog, load_catalog
from tia.llm.egress import DataClass, EgressPolicy, load_egress_policy
from tia.llm.errors import (
    LLMBudgetError,
    LLMError,
    LLMQuotaError,
    LLMRefusalError,
    LLMTransientError,
    LLMUnavailableError,
)
from tia.llm.factory import build_router, db_audit_sink
from tia.llm.prompts import PromptError, PromptLoader
from tia.llm.router import CostLedger, LLMPolicyError, LLMRouter
from tia.secrets.store import FileSecretStore

REPO_ROOT = Path(__file__).resolve().parents[2]
USER = [{"role": "user", "content": "hello"}]
OSINT = {DataClass.PUBLIC_OSINT}


class FakeProvider:
    def __init__(self, ref: str, outcome: LLMError | float, calls: list[tuple[str, LLMRequest]]):
        self.name = ref.split("/")[0]
        self.capabilities = ProviderCapabilities()
        self._ref, self._outcome, self._calls = ref, outcome, calls

    async def complete(self, req: LLMRequest) -> LLMResponse:
        self._calls.append((self._ref, req))
        if isinstance(self._outcome, LLMError):
            raise self._outcome
        return LLMResponse(content="ok", usage={"input_tokens": 1}, cost_usd=self._outcome)


def catalog(*chain: str) -> Catalog:
    return Catalog.model_validate(
        {
            "providers": {
                "anthropic": {"secret": "anthropic", "models": {"c": {"input": 1, "output": 1}}},
                "mistral": {"secret": "mistral", "models": {"m": {"input": 1, "output": 1}}},
                "local": {"secret": "none", "models": {"l": {"input": 0, "output": 0}}},
            },
            "tasks": {"t": list(chain)},
        }
    )


def policy() -> EgressPolicy:
    return EgressPolicy.model_validate(
        {
            "classes": [c.value for c in DataClass],
            "providers": {
                "anthropic": {
                    "kind": "cloud",
                    "allow": ["public_osint"],
                    "redact": ["corp_telemetry"],
                },
                "mistral": {"kind": "cloud", "allow": ["public_osint", "case_metadata"]},
                "local": {
                    "kind": "local",
                    "allow": ["public_osint", "case_metadata", "corp_telemetry"],
                },
            },
        }
    )


def router(
    outcomes: dict[str, LLMError | float],
    calls: list[tuple[str, LLMRequest]],
    events: list[dict[str, Any]],
    *chain: str,
) -> LLMRouter:
    async def audit(event: dict[str, Any]) -> None:
        events.append(event)

    return LLMRouter(
        catalog(*chain), policy(), lambda ref: FakeProvider(ref, outcomes[ref], calls), audit
    )


async def test_policy_violation_is_blocked_and_nothing_sent() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    r = router({"anthropic/c": 0.01, "mistral/m": 0.01}, calls, events, "anthropic/c", "mistral/m")
    with pytest.raises(LLMPolicyError):
        await r.complete(
            "t",
            LLMRequest(messages=USER),
            data_classes={DataClass.CORP_TELEMETRY},
            ledger=CostLedger(1.0),
        )
    assert calls == []  # spec §5.3: blocked, not warned
    assert [e["outcome"] for e in events] == ["blocked", "blocked"]
    assert events[0]["violations"] == ["corp_telemetry"]


async def test_blocked_provider_is_skipped_for_an_allowed_one() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    r = router({"anthropic/c": 0.01, "mistral/m": 0.02}, calls, events, "anthropic/c", "mistral/m")
    routed = await r.complete(
        "t",
        LLMRequest(messages=USER),
        data_classes={DataClass.CASE_METADATA},
        ledger=CostLedger(1.0),
    )
    assert routed.served_by == "mistral/m"
    assert [c[0] for c in calls] == ["mistral/m"]


async def test_secrets_class_never_leaves() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    r = router({"local/l": 0.0}, calls, [], "local/l")
    with pytest.raises(LLMPolicyError):
        await r.complete(
            "t",
            LLMRequest(messages=USER),
            data_classes={DataClass.PUBLIC_OSINT, DataClass.SECRETS},
            ledger=CostLedger(1.0),
        )
    assert calls == []


def test_policy_file_cannot_allow_secrets(tmp_path: Path) -> None:
    bad = tmp_path / "egress.yaml"
    bad.write_text(
        "classes: [secrets]\nproviders:\n  x: {kind: cloud, allow: [secrets]}\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="secrets"):
        load_egress_policy(bad)


async def test_fallback_on_retryable_errors_with_audit_trail() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    r = router(
        {"anthropic/c": LLMQuotaError("anthropic", "no credit"), "mistral/m": 0.003},
        calls,
        events,
        "anthropic/c",
        "mistral/m",
    )
    ledger = CostLedger(1.0)
    routed = await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert routed.served_by == "mistral/m"
    assert routed.attempts == [
        {"ref": "anthropic/c", "outcome": "LLMQuotaError"},
        {"ref": "mistral/m", "outcome": "ok"},
    ]
    assert [e["outcome"] for e in events] == ["error", "ok"]
    assert events[1]["cost_usd"] == 0.003 and events[0]["data_classes"] == ["public_osint"]
    assert ledger.spent_usd == 0.003 and ledger.by_model == {"mistral/m": 0.003}


async def test_non_retryable_error_stops_the_chain() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    r = router(
        {"anthropic/c": LLMRefusalError("anthropic", "declined"), "mistral/m": 0.01},
        calls,
        [],
        "anthropic/c",
        "mistral/m",
    )
    with pytest.raises(LLMRefusalError):
        await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0))
    assert [c[0] for c in calls] == ["anthropic/c"]


async def test_all_retryable_failures_raise_the_last_error() -> None:
    r = router(
        {
            "anthropic/c": LLMUnavailableError("anthropic", "no key"),
            "mistral/m": LLMQuotaError("mistral", "no credit"),
        },
        [],
        [],
        "anthropic/c",
        "mistral/m",
    )
    with pytest.raises(LLMQuotaError):
        await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0))


async def test_run_budget_caps_each_call_and_stops_when_spent() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    r = router({"mistral/m": 0.6}, calls, [], "mistral/m")
    ledger = CostLedger(1.0)
    await r.complete(
        "t", LLMRequest(messages=USER, budget_usd=5.0), data_classes=OSINT, ledger=ledger
    )
    await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert [c[1].budget_usd for c in calls] == [1.0, pytest.approx(0.4)]
    assert ledger.spent_usd == 1.2 and ledger.remaining_usd == 0
    with pytest.raises(LLMBudgetError):
        await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert len(calls) == 2


async def test_too_expensive_model_is_skipped_for_a_cheaper_one() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    r = router(
        {"anthropic/c": LLMBudgetError("anthropic", "worst case too high"), "mistral/m": 0.01},
        calls,
        [],
        "anthropic/c",
        "mistral/m",
    )
    routed = await r.complete(
        "t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(0.05)
    )
    assert routed.served_by == "mistral/m"


async def test_data_classes_must_be_declared_and_task_known() -> None:
    r = router({"mistral/m": 0.0}, [], [], "mistral/m")
    with pytest.raises(ValueError):
        await r.complete("t", LLMRequest(messages=USER), data_classes=set(), ledger=CostLedger(1))
    with pytest.raises(LLMUnavailableError):
        await r.complete(
            "nope", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1)
        )


# --- prompts ------------------------------------------------------------------------------


def test_prompt_loader_versions_and_render(tmp_path: Path) -> None:
    (tmp_path / "triage").mkdir()
    (tmp_path / "triage" / "v1.md").write_text("old $x", encoding="utf-8")
    (tmp_path / "triage" / "v2.md").write_bytes(b"Classify $indicator.\r\n")
    (tmp_path / "triage" / "notes.md").write_text("ignored", encoding="utf-8")
    loader = PromptLoader(tmp_path)
    assert loader.versions("triage") == [1, 2]
    latest = loader.load("triage")
    assert latest.ref == "triage@v2" and latest.text == "Classify $indicator.\n"
    assert latest.render({"indicator": "$STR_1"}) == "Classify $STR_1.\n"
    assert loader.load("triage", 1).text == "old $x"
    with pytest.raises(PromptError):
        latest.render({})
    for bad in ("../etc", "Triage", "a"):
        with pytest.raises(PromptError):
            loader.load(bad)
    with pytest.raises(PromptError):
        loader.load("triage", 9)


def test_prompt_loader_rejects_oversize(tmp_path: Path) -> None:
    (tmp_path / "big").mkdir()
    (tmp_path / "big" / "v1.md").write_bytes(b"x" * (64 * 1024 + 1))
    with pytest.raises(PromptError):
        PromptLoader(tmp_path).load("big")


# --- repo config + wiring -----------------------------------------------------------------


def test_repo_egress_policy_blocks_telemetry_for_cloud_providers() -> None:
    pol = load_egress_policy(REPO_ROOT / "config" / "egress_policy.yaml")
    cat = load_catalog(REPO_ROOT / "config" / "models.yaml")
    for provider in cat.providers:
        assert pol.violations(provider, {DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA}) == set()
        assert pol.violations(provider, {DataClass.CORP_TELEMETRY}) == {DataClass.CORP_TELEMETRY}
    assert PromptLoader(REPO_ROOT / "prompts").load("health_check").version >= 1


async def test_build_router_without_keys_reports_unavailable(tmp_path: Path) -> None:
    r = build_router(REPO_ROOT, FileSecretStore(tmp_path))
    with pytest.raises(LLMUnavailableError):
        await r.complete(
            "generic", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(0.1)
        )


async def test_db_audit_sink_writes_rows(memory_app: Any) -> None:
    _, session_factory = memory_app
    sink = db_audit_sink(session_factory)
    await sink(
        {
            "task_type": "generic",
            "ref": "mistral/mistral-small-2603",
            "data_classes": ["public_osint"],
            "outcome": "ok",
            "cost_usd": 0.0001,
            "prompt": "health_check@v1",
            "prompt_sha256": "ab" * 32,
        }
    )
    async with session_factory() as session:
        row = (await session.scalars(select(AuditEvent).where(AuditEvent.category == "llm"))).one()
    assert row.payload["provider"] == "mistral" and row.payload["outcome"] == "ok"
    assert row.payload["prompt"] == "health_check@v1"


async def test_task_max_tokens_reach_the_provider_factory() -> None:
    seen: list[dict[str, Any]] = []

    def factory(ref: str, **kwargs: Any) -> FakeProvider:
        seen.append({"ref": ref, **kwargs})
        return FakeProvider(ref, 0.0, [])

    cat = catalog("mistral/m")
    cat.max_tokens["t"] = 4000
    r = LLMRouter(cat, policy(), factory)
    await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0))
    assert seen == [{"ref": "mistral/m", "max_tokens": 4000}]


async def test_reasoning_effort_reaches_only_the_configured_model() -> None:
    seen: list[dict[str, Any]] = []

    def factory(ref: str, **kwargs: Any) -> FakeProvider:
        seen.append({"ref": ref, **kwargs})
        return FakeProvider(ref, 0.0, [])

    cat = catalog("mistral/m")
    cat.reasoning_effort["t"] = {"mistral/m": "low"}
    cat.reasoning_effort["other"] = {"mistral/m": "high"}
    r = LLMRouter(cat, policy(), factory)
    await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0))
    assert seen == [{"ref": "mistral/m", "reasoning_effort": "low"}]


def test_the_planner_reasons_at_low_effort_in_the_shipped_catalog() -> None:
    from tia.llm.core import load_catalog

    cat = load_catalog(Path(__file__).resolve().parents[2] / "config" / "models.yaml")
    for task in ("pivot_planning", "pivot_agent", "hunt_agent"):
        assert cat.reasoning_effort[task] == {"mistral/mistral-large-4-0": "low"}
        assert "mistral/mistral-large-4-0" in cat.tasks[task]


def test_the_lowest_effort_a_task_sets_for_a_model() -> None:
    cat = catalog("mistral/m")
    assert cat.lowest_effort("mistral/m") is None, "no task sets one: nothing is sent"
    cat.reasoning_effort["assess"] = {"mistral/m": "medium"}
    cat.reasoning_effort["deep"] = {"mistral/m": "high", "anthropic/c": "high"}
    assert cat.lowest_effort("mistral/m") == "medium"
    cat.reasoning_effort["plan"] = {"mistral/m": "low"}
    assert cat.lowest_effort("mistral/m") == "low"
    assert cat.lowest_effort("anthropic/c") == "high"
    assert cat.lowest_effort("local/l") is None
    shipped = load_catalog(REPO_ROOT / "config" / "models.yaml")
    assert shipped.lowest_effort("mistral/mistral-large-4-0") == "low"
    assert shipped.lowest_effort("mistral/mistral-small-2603") is None


def test_the_ping_leaves_room_for_a_reasoning_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live 2026-12-01: at 256 tokens and no effort, Mistral Large 4 spent the ceiling reasoning
    and the ping said "output truncated" on a working account."""
    from typer.testing import CliRunner

    import tia.cli.main as cli
    import tia.llm.factory as factory

    built: list[dict[str, Any]] = []

    class Answering(FakeProvider):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            assert req.budget_usd == 0.05
            return LLMResponse(
                content="{}", parsed={"ok": True, "model_family": "x"}, usage={}, cost_usd=0.0005
            )

    def build(cat: Catalog, ref: str, secrets: Any, **kwargs: Any) -> FakeProvider:
        built.append({"ref": ref, **kwargs})
        # The call budget still covers the worst case of the dearest model in the catalog.
        assert all(
            cat.price(*r.split("/")).worst_case(200, kwargs["max_tokens"]) < 0.05
            for r in cat.model_refs()
        )
        return Answering(ref, 0.0, [])

    monkeypatch.setattr(factory, "build_provider", build)
    monkeypatch.setattr(cli, "_secret_store", lambda store: object())
    runner = CliRunner()

    result = runner.invoke(cli.app, ["llm", "ping", "mistral/mistral-large-4-0"])
    assert result.exit_code == 0, result.output
    assert "OK mistral/mistral-large-4-0" in result.output
    result = runner.invoke(cli.app, ["llm", "ping", "mistral/mistral-small-2603"])
    assert result.exit_code == 0, result.output
    assert built == [
        {"ref": "mistral/mistral-large-4-0", "max_tokens": 1024, "reasoning_effort": "low"},
        {"ref": "mistral/mistral-small-2603", "max_tokens": 1024, "reasoning_effort": None},
    ]
    assert cli.PING_MAX_TOKENS == 1024


async def test_a_stalled_provider_falls_through_after_the_call_timeout() -> None:
    """Live 2026-10-31: one planner call took ~24 min. The router caps each call."""
    import asyncio

    class Stalled(FakeProvider):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            await asyncio.sleep(30)
            raise AssertionError("never reached")

    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []

    async def audit(event: dict[str, Any]) -> None:
        events.append(event)

    def factory(ref: str) -> FakeProvider:
        if ref == "anthropic/c":
            return Stalled(ref, 0.0, calls)
        return FakeProvider(ref, 0.002, calls)

    r = LLMRouter(
        catalog("anthropic/c", "mistral/m"), policy(), factory, audit, call_timeout_s=0.05
    )
    routed = await r.complete(
        "t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0)
    )
    assert routed.served_by == "mistral/m"
    assert routed.attempts[0] == {"ref": "anthropic/c", "outcome": "LLMTransientError"}


async def test_a_task_can_wait_longer_than_the_default_call_timeout() -> None:
    """HR-17 2026-11-16: a slow model needed more than 300 s for one assessment. The catalog's
    per-task `call_timeout_s` replaces the router default for that task only."""
    import asyncio

    class Slow(FakeProvider):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            await asyncio.sleep(0.2)
            return await super().complete(req)

    calls: list[tuple[str, LLMRequest]] = []

    async def audit(event: dict[str, Any]) -> None:
        return None

    options: list[dict[str, Any]] = []

    def factory(ref: str, **kw: Any) -> FakeProvider:
        options.append(kw)
        return Slow(ref, 0.0, calls)

    cat = catalog("anthropic/c", "mistral/m")
    cat.tasks["slow"] = ["anthropic/c", "mistral/m"]
    cat.call_timeout_s["slow"] = 5.0
    r = LLMRouter(cat, policy(), factory, audit, call_timeout_s=0.05)
    routed = await r.complete(
        "slow", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0)
    )
    assert routed.served_by == "anthropic/c"  # waited past the 0.05 s default
    assert options == [{"timeout_s": 5.0}]  # the provider's own read timeout follows
    with pytest.raises(LLMTransientError):  # the other task keeps the router default
        await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=CostLedger(1.0))


def test_the_catalog_refuses_a_nonsense_call_timeout() -> None:
    raw = catalog("mistral/m").model_dump()
    for bad in (0, -1, 3600):
        with pytest.raises(ValidationError):
            Catalog.model_validate(raw | {"call_timeout_s": {"t": bad}})


# --- Billed failures (code review F-007) --------------------------------------------------


def billed(error: LLMError, cost: float) -> LLMError:
    return error.billed(cost, {"input_tokens": 10, "output_tokens": 20})


async def test_a_billed_failure_is_charged_before_the_fallback() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    r = router(
        {"anthropic/c": billed(LLMTransientError("anthropic", "x"), 0.03), "mistral/m": 0.01},
        calls,
        events,
        "anthropic/c",
        "mistral/m",
    )
    ledger = CostLedger(1.0)
    routed = await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert routed.served_by == "mistral/m"
    assert ledger.spent_usd == pytest.approx(0.04) and ledger.calls == 2
    assert ledger.by_model == {"anthropic/c": 0.03, "mistral/m": 0.01}
    assert events[0]["outcome"] == "error" and events[0]["cost_usd"] == 0.03
    assert events[0]["cost_estimated"] is False and events[0]["output_tokens"] == 20


async def test_a_billed_non_retryable_failure_is_charged_then_raised() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    truncated = billed(LLMRefusalError("anthropic", "declined"), 0.02)
    r = router({"anthropic/c": truncated}, calls, events, "anthropic/c")
    ledger = CostLedger(1.0)
    with pytest.raises(LLMRefusalError):
        await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert ledger.spent_usd == pytest.approx(0.02) and ledger.estimated_usd == 0.0


async def test_an_unbilled_failure_charges_nothing() -> None:
    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []
    r = router(
        {"anthropic/c": LLMQuotaError("anthropic", "x"), "mistral/m": 0.01},
        calls,
        events,
        "anthropic/c",
        "mistral/m",
    )
    ledger = CostLedger(1.0)
    await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    assert ledger.by_model == {"mistral/m": 0.01}
    assert "cost_usd" not in events[0]


async def test_a_timed_out_call_is_charged_at_its_worst_case_as_an_estimate() -> None:
    import asyncio

    from tia.llm.core import DEFAULT_MAX_TOKENS, estimate_tokens, parse_messages

    class Stalled(FakeProvider):
        async def complete(self, req: LLMRequest) -> LLMResponse:
            await asyncio.sleep(30)
            raise AssertionError("never reached")

    calls: list[tuple[str, LLMRequest]] = []
    events: list[dict[str, Any]] = []

    async def audit(event: dict[str, Any]) -> None:
        events.append(event)

    def factory(ref: str) -> FakeProvider:
        if ref == "anthropic/c":
            return Stalled(ref, 0.0, calls)
        return FakeProvider(ref, 0.002, calls)

    cat = catalog("anthropic/c", "mistral/m")
    r = LLMRouter(cat, policy(), factory, audit, call_timeout_s=0.05)
    ledger = CostLedger(1.0)
    await r.complete("t", LLMRequest(messages=USER), data_classes=OSINT, ledger=ledger)
    tokens = estimate_tokens(parse_messages("anthropic", USER), [])
    worst = cat.price("anthropic", "c").worst_case(tokens, DEFAULT_MAX_TOKENS)
    assert ledger.by_model["anthropic/c"] == pytest.approx(worst)
    assert ledger.estimated_usd == pytest.approx(worst)
    assert ledger.spent_usd == pytest.approx(worst + 0.002)
    assert events[0]["cost_estimated"] is True


def test_every_task_has_an_explicit_output_ceiling() -> None:
    """Code review F-061: the budget checks read `max_tokens`; a task without one would be
    judged on a guess."""
    cat = load_catalog(REPO_ROOT / "config" / "models.yaml")
    missing = sorted(set(cat.tasks) - set(cat.max_tokens))
    assert missing == [], f"add max_tokens for {missing} in config/models.yaml"
