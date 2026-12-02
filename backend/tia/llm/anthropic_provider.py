"""Claude adapter (T1.03) on the official `anthropic` SDK, Messages API.

Docs: https://platform.claude.com/docs/en/api/messages (structured outputs via
`output_config.format`, tool use, stop reasons, errors). Current models (Opus/Sonnet 5.5) reject
forced `tool_choice` and disabled thinking, so the adapter sends neither: thinking stays adaptive
and depth is set with `output_config.effort`.
"""

from __future__ import annotations

from typing import Any, Literal

import anthropic
import structlog
from anthropic.types import Message as ClaudeMessage

from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.llm.core import (
    DEFAULT_MAX_TOKENS,
    MAX_SCHEMA_REPAIRS,
    Message,
    ModelPrice,
    Tool,
    add_usage,
    check_budget,
    check_repair_budget,
    estimate_tokens,
    parse_messages,
    parse_structured,
    parse_tools,
    repair_failed,
    repair_tokens,
    schema_validator,
)
from tia.llm.errors import (
    LLMAuthError,
    LLMError,
    LLMOutputError,
    LLMQuotaError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMRequestError,
    LLMTransientError,
    LLMUnavailableError,
)

log = structlog.get_logger(__name__)

Effort = Literal["low", "medium", "high", "xhigh", "max"]
PROVIDER = "anthropic"


class AnthropicProvider:
    name = PROVIDER

    def __init__(
        self,
        api_key: str | None,
        model: str,
        price: ModelPrice,
        *,
        effort: Effort | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        timeout_s: float = 120.0,
        client: anthropic.AsyncAnthropic | None = None,
    ) -> None:
        if client is None and not api_key:
            raise LLMUnavailableError(
                PROVIDER, "no API key (set it in Settings > Keys, or `tia secrets set anthropic`)"
            )
        self.model = model
        self.price = price
        self.effort = effort
        self.max_tokens = max_tokens
        self.capabilities = ProviderCapabilities(
            tool_calling=True, json_schema_output=True, max_context=price.context, vision=True
        )
        # Explicit key only: never fall back to env vars or `ant` profiles on the host.
        self._client = client or anthropic.AsyncAnthropic(
            api_key=api_key, timeout=timeout_s, max_retries=2
        )

    async def complete(self, req: LLMRequest) -> LLMResponse:
        messages = parse_messages(PROVIDER, req.messages)
        tools = parse_tools(PROVIDER, req.tools)
        validator = schema_validator(PROVIDER, req.response_schema)
        input_estimate = estimate_tokens(messages, tools)
        check_budget(PROVIDER, self.price, req.budget_usd, input_estimate, self.max_tokens)

        system, wire = _to_wire(messages)
        usage: dict[str, int] = {}
        output_config: dict[str, Any] = {}
        if self.effort:
            output_config["effort"] = self.effort
        if req.response_schema is not None:
            output_config["format"] = {"type": "json_schema", "schema": req.response_schema}

        try:
            for attempt in range(MAX_SCHEMA_REPAIRS + 1):
                reply = await self._call(system, wire, tools, output_config, usage)
                text, tool_calls = _read(reply)
                if validator is None or tool_calls:
                    break
                parsed, hint = parse_structured(PROVIDER, text, validator)
                if parsed is not None:
                    return self._response(text, [], parsed, usage, attempt)
                if attempt == MAX_SCHEMA_REPAIRS:
                    raise repair_failed(PROVIDER)
                repair = hint or "Return only the JSON object."
                input_estimate += repair_tokens(text, repair)
                check_repair_budget(
                    PROVIDER, self.price, req.budget_usd, usage, input_estimate, self.max_tokens
                )
                wire += [
                    {"role": "assistant", "content": [{"type": "text", "text": text or "(empty)"}]},
                    {"role": "user", "content": repair},
                ]
        except LLMError as exc:  # billed attempts are charged to the run (F-007)
            raise exc.billed(self.price.cost(usage), usage) from None
        return self._response(text, tool_calls, None, usage, attempt)

    def _response(
        self,
        text: str | None,
        tool_calls: list[dict[str, Any]],
        parsed: dict[str, Any] | None,
        usage: dict[str, int],
        attempt: int,
    ) -> LLMResponse:
        cost = self.price.cost(usage)
        usage["attempts"] = attempt + 1
        log.info(
            "llm.call",
            provider=PROVIDER,
            model=self.model,
            cost_usd=cost,
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
        )
        return LLMResponse(
            content=text, tool_calls=tool_calls, parsed=parsed, usage=usage, cost_usd=cost
        )

    async def _call(
        self,
        system: str | None,
        wire: list[dict[str, Any]],
        tools: list[Tool],
        output_config: dict[str, Any],
        usage: dict[str, int],
    ) -> ClaudeMessage:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": wire,
        }
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters}
                for t in tools
            ]
        if output_config:
            kwargs["output_config"] = output_config
        try:
            reply: ClaudeMessage = await self._client.messages.create(**kwargs)
        except anthropic.APIError as exc:
            raise _map_error(exc) from None
        # Usage first: a refused or truncated answer is still billed (F-007).
        add_usage(usage, _usage(reply))
        if reply.stop_reason == "refusal":
            category = getattr(reply.stop_details, "category", None) if reply.stop_details else None
            raise LLMRefusalError(
                PROVIDER, f"model declined (category: {category or 'unspecified'})"
            )
        if reply.stop_reason == "max_tokens":
            raise LLMOutputError(PROVIDER, f"output truncated at max_tokens={self.max_tokens}")
        return reply


def _to_wire(messages: list[Message]) -> tuple[str | None, list[dict[str, Any]]]:
    """Canonical -> Messages API: system text goes top-level, tool results are user blocks."""
    system = "\n\n".join(m.content for m in messages if m.role == "system") or None
    wire: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "system":
            continue
        if m.role == "assistant":
            blocks: list[dict[str, Any]] = []
            if m.content:
                blocks.append({"type": "text", "text": m.content})
            blocks += [
                {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments}
                for c in m.tool_calls
            ]
            wire.append({"role": "assistant", "content": blocks})
        elif m.role == "tool":
            block = {
                "type": "tool_result",
                "tool_use_id": m.tool_call_id,
                "content": m.content,
                "is_error": m.is_error,
            }
            # All results of one assistant turn must travel in a single user message.
            if wire and wire[-1]["role"] == "user" and isinstance(wire[-1]["content"], list):
                wire[-1]["content"].append(block)
            else:
                wire.append({"role": "user", "content": [block]})
        else:
            wire.append({"role": "user", "content": m.content})
    return system, wire


def _read(reply: ClaudeMessage) -> tuple[str | None, list[dict[str, Any]]]:
    texts: list[str] = []
    calls: list[dict[str, Any]] = []
    for block in reply.content:
        if block.type == "text":
            texts.append(block.text)
        elif block.type == "tool_use":
            args = block.input if isinstance(block.input, dict) else {}
            calls.append({"id": block.id, "name": block.name, "arguments": args})
    return ("".join(texts) or None), calls


def _usage(reply: ClaudeMessage) -> dict[str, int]:
    u = reply.usage
    out = {"input_tokens": u.input_tokens, "output_tokens": u.output_tokens}
    for key in ("cache_read_input_tokens", "cache_creation_input_tokens"):
        value = getattr(u, key, None)
        if value:
            out[key] = int(value)
    return out


def _map_error(exc: anthropic.APIError) -> LLMError:
    if isinstance(exc, anthropic.AuthenticationError | anthropic.PermissionDeniedError):
        return LLMAuthError(PROVIDER, "API key rejected")
    if isinstance(exc, anthropic.RateLimitError):
        return LLMRateLimitError(PROVIDER, "rate limited (after SDK retries)")
    if isinstance(exc, anthropic.APIStatusError):
        message = str(getattr(exc, "message", "")).lower()
        if "credit balance" in message or exc.status_code == 402:
            return LLMQuotaError(PROVIDER, "no API credit left (Plans & Billing in the Console)")
        if exc.status_code >= 500:
            return LLMTransientError(PROVIDER, f"server error {exc.status_code}")
        if exc.status_code == 404:
            return LLMUnavailableError(PROVIDER, "model not found for this key")
        return LLMRequestError(PROVIDER, f"request rejected ({exc.status_code})")
    if isinstance(exc, anthropic.APIConnectionError):  # includes timeouts
        return LLMTransientError(PROVIDER, "network error or timeout")
    return LLMError(PROVIDER, type(exc).__name__)
