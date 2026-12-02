"""Provider-neutral LLM errors. Messages never contain keys, prompts or model output."""

from __future__ import annotations


class LLMError(Exception):
    """Base class. `retryable` tells the router whether a fallback model is worth trying.

    `cost_usd` is what the provider billed before the call failed (a truncated answer, a refusal,
    repairs that never validated), summed over every attempt; the router charges it to the run's
    ledger (code review F-007). `cost_estimated` marks a worst-case figure (a timed-out call)."""

    retryable = False

    def __init__(self, provider: str, message: str) -> None:
        super().__init__(f"{provider}: {message}")
        self.provider = provider
        self.cost_usd = 0.0
        self.cost_estimated = False
        self.usage: dict[str, int] = {}

    def billed(self, cost_usd: float, usage: dict[str, int]) -> LLMError:
        """Attach what was billed before this error (never lowers a figure already set)."""
        if cost_usd > self.cost_usd:
            self.cost_usd = round(cost_usd, 6)
            self.usage = dict(usage)
        return self


class LLMUnavailableError(LLMError):
    """No key configured, or the model is not in the catalog: the provider is disabled."""

    retryable = True


class LLMAuthError(LLMError):
    """The key was rejected (401/403)."""

    retryable = True


class LLMQuotaError(LLMError):
    """No credit left / billing issue. Distinct from rate limiting: waiting will not help."""

    retryable = True


class LLMRateLimitError(LLMError):
    retryable = True


class LLMTransientError(LLMError):
    """Network failure, timeout or 5xx after the adapter's own retries."""

    retryable = True


class LLMRefusalError(LLMError):
    """The model declined (Anthropic `stop_reason: refusal`)."""


class LLMOutputError(LLMError):
    """Output unusable: truncated, not JSON, or still invalid against the schema after repairs."""


class LLMBudgetError(LLMError):
    """The worst-case cost of the call exceeds the request's `budget_usd`; nothing was sent."""


class LLMRequestError(LLMError):
    """The request itself is malformed (bad message shape, 400 from the provider)."""
