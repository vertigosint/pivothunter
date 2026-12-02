"""LLM router (T1.05): task -> fallback chain, egress policy, per-run cost ledger, audit.

For each call the caller declares the data classes it carries. Each provider in the task's chain
is tried in order:

- skipped (and audited as `blocked`) when the egress policy forbids one of those classes;
- skipped on a `retryable` error (no key, no credit, rate limit, outage), so the next one serves;
- a non-retryable error (refusal, bad output, bad request) stops the chain at once; a model
  too expensive for the remaining budget is skipped so a cheaper one can serve.

Every billed attempt is charged to the run's ledger, failed ones too (code review F-007): a
provider error carries what was billed before it, and a call cut by the timeout is charged at its
worst case, labelled `estimated`.

Nothing is sent when no provider qualifies (`LLMPolicyError`) or the run budget is spent.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import structlog

from tia.contracts.llm import LLMProvider, LLMRequest, LLMResponse
from tia.llm.core import DEFAULT_MAX_TOKENS, Catalog, estimate_tokens, parse_messages, parse_tools
from tia.llm.egress import DataClass, EgressPolicy
from tia.llm.errors import LLMBudgetError, LLMError, LLMTransientError, LLMUnavailableError
from tia.llm.prompts import Prompt

log = structlog.get_logger(__name__)

ProviderFactory = Callable[..., LLMProvider]  # (ref, *, max_tokens=None) -> provider
AuditSink = Callable[[dict[str, Any]], Awaitable[None]]
Preferences = Callable[[], Awaitable[Mapping[str, str]]]  # task -> preferred provider/model


class LLMPolicyError(LLMError):
    """Every provider in the chain is forbidden by the egress policy: nothing was sent."""


@dataclass
class CostLedger:
    """Hard per-run budget (spec §5.4/§6.4). One ledger per workflow run."""

    budget_usd: float
    spent_usd: float = 0.0
    calls: int = 0
    by_model: dict[str, float] = field(default_factory=dict)
    # Part of `spent_usd` that is a worst-case estimate (a call cut by the timeout, F-007).
    estimated_usd: float = 0.0

    @property
    def remaining_usd(self) -> float:
        return max(0.0, self.budget_usd - self.spent_usd)

    def charge(self, ref: str, cost: float, *, estimated: bool = False) -> None:
        self.calls += 1
        self.spent_usd = round(self.spent_usd + cost, 6)
        self.by_model[ref] = round(self.by_model.get(ref, 0.0) + cost, 6)
        if estimated:
            self.estimated_usd = round(self.estimated_usd + cost, 6)


@dataclass(frozen=True)
class RoutedResponse:
    response: LLMResponse
    served_by: str
    attempts: list[dict[str, str]]


class LLMRouter:
    def __init__(
        self,
        catalog: Catalog,
        policy: EgressPolicy,
        factory: ProviderFactory,
        audit: AuditSink | None = None,
        *,
        call_timeout_s: float = 300.0,
        preferences: Preferences | None = None,
    ) -> None:
        self.catalog = catalog
        # Wall-clock cap per provider call, retries included: a stalled provider (seen live on
        # 2026-10-31: one planner call took ~24 min) falls through to the next model or pauses
        # the run instead of holding a worker. The provider may still bill a cancelled call.
        self.call_timeout_s = call_timeout_s
        self.policy = policy
        self._factory = factory
        self._audit = audit
        # Settings UI (T1.27): the analyst's preferred model per task, tried first. It only
        # reorders the configured chain, so the egress policy and budgets still apply to it.
        self._preferences = preferences

    def chain(self, task: str) -> list[str]:
        chain = self.catalog.tasks.get(task)
        if not chain:
            raise LLMUnavailableError("router", f"no model chain for task {task!r} in models.yaml")
        return chain

    async def ordered_chain(self, task: str) -> list[str]:
        """The task's chain with the analyst's preferred model first (if it is a catalog model)."""
        chain = self.chain(task)
        if self._preferences is None:
            return chain
        try:
            preferred = (await self._preferences()).get(task)
        except Exception:  # a settings read must never stop a call; the configured chain runs
            log.warning("llm.preferences_unreadable", task=task)
            return chain
        if not preferred or not self.catalog.has_model(preferred):
            return chain
        return [preferred, *(ref for ref in chain if ref != preferred)]

    async def complete(
        self,
        task: str,
        request: LLMRequest,
        *,
        data_classes: set[DataClass],
        ledger: CostLedger,
        prompt: Prompt | None = None,
    ) -> RoutedResponse:
        if not data_classes:
            raise ValueError("declare the data classes this call carries (spec §5.3)")
        attempts: list[dict[str, str]] = []
        last_error: LLMError | None = None
        for ref in await self.ordered_chain(task):
            provider_name = ref.split("/", 1)[0]
            event: dict[str, Any] = {
                "task_type": task,
                "ref": ref,
                "data_classes": sorted(c.value for c in data_classes),
                "prompt": prompt.ref if prompt else None,
                "prompt_sha256": prompt.sha256 if prompt else None,
            }
            violations = self.policy.violations(provider_name, data_classes)
            if violations:
                attempts.append({"ref": ref, "outcome": "blocked"})
                await self._emit(event | {"outcome": "blocked", "violations": sorted(violations)})
                continue
            if ledger.remaining_usd <= 0:
                await self._emit(event | {"outcome": "budget_exhausted"})
                raise LLMBudgetError("router", f"run budget ${ledger.budget_usd:.2f} is spent")
            cap = ledger.remaining_usd
            if request.budget_usd is not None:
                cap = min(cap, request.budget_usd)
            call = request.model_copy(update={"task_type": task, "budget_usd": cap})
            try:
                options: dict[str, Any] = {}
                limit = self.catalog.max_tokens.get(task)
                if limit:
                    options["max_tokens"] = limit
                effort = self.catalog.reasoning_effort.get(task, {}).get(ref)
                if effort:
                    options["reasoning_effort"] = effort
                timeout_s = self.catalog.call_timeout_s.get(task, self.call_timeout_s)
                if task in self.catalog.call_timeout_s:
                    options["timeout_s"] = timeout_s
                provider = self._factory(ref, **options)
                try:
                    response = await asyncio.wait_for(provider.complete(call), timeout=timeout_s)
                except TimeoutError:
                    # The provider may bill a cancelled call: charge its worst case.
                    timed_out = LLMTransientError(
                        provider_name, f"no answer within {timeout_s:.0f}s"
                    )
                    timed_out.cost_usd = self._worst_case(ref, call, limit)
                    timed_out.cost_estimated = True
                    raise timed_out from None
            except LLMError as exc:
                attempts.append({"ref": ref, "outcome": type(exc).__name__})
                failed: dict[str, Any] = {"outcome": "error", "error": type(exc).__name__}
                if exc.cost_usd > 0:
                    ledger.charge(ref, exc.cost_usd, estimated=exc.cost_estimated)
                    failed |= {"cost_usd": exc.cost_usd, "cost_estimated": exc.cost_estimated}
                    for key in ("input_tokens", "output_tokens"):
                        if key in exc.usage:
                            failed[key] = exc.usage[key]
                await self._emit(event | failed)
                log.warning("llm.route_attempt_failed", ref=ref, error=type(exc).__name__)
                # A cheaper model further down the chain may still fit the remaining budget.
                if not exc.retryable and not isinstance(exc, LLMBudgetError):
                    raise
                last_error = exc
                continue
            ledger.charge(ref, response.cost_usd)
            attempts.append({"ref": ref, "outcome": "ok"})
            await self._emit(
                event
                | {
                    "outcome": "ok",
                    "cost_usd": response.cost_usd,
                    "input_tokens": response.usage.get("input_tokens", 0),
                    "output_tokens": response.usage.get("output_tokens", 0),
                }
            )
            return RoutedResponse(response=response, served_by=ref, attempts=attempts)

        if last_error is None:
            raise LLMPolicyError(
                "router", f"egress policy forbids every provider for {task!r}; nothing was sent"
            )
        raise last_error

    def _worst_case(self, ref: str, call: LLMRequest, max_tokens: int | None) -> float:
        """Worst case of one attempt of `call` on `ref`, priced from the catalog."""
        provider, _, model = ref.partition("/")
        try:
            price = self.catalog.price(provider, model)
            tokens = estimate_tokens(
                parse_messages(provider, call.messages), parse_tools(provider, call.tools)
            )
        except LLMError:
            return 0.0
        return round(price.worst_case(tokens, max_tokens or DEFAULT_MAX_TOKENS), 6)

    async def _emit(self, event: dict[str, Any]) -> None:
        if self._audit is not None:
            await self._audit(event)
