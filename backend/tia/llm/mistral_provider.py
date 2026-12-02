"""Mistral adapter (T1.04): chat completions over HTTPS, no SDK.

Docs: https://docs.mistral.ai/api/ (POST /v1/chat/completions), function calling
https://docs.mistral.ai/capabilities/function_calling/ (tools, `tool_calls[].function.arguments`
as a JSON string, results as `role: tool` + `tool_call_id`), custom structured output
(`response_format: {type: json_schema, json_schema: {name, schema, strict}}`), checked live on
2026-10-30. Mistral does not return a price, so `cost_usd` is computed from config/models.yaml.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import structlog

from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.gateway.sources.base import is_transient_http_error, with_retry
from tia.llm.core import (
    DEFAULT_MAX_TOKENS,
    MAX_SCHEMA_REPAIRS,
    Message,
    ModelPrice,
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
    LLMRequestError,
    LLMTransientError,
    LLMUnavailableError,
)

log = structlog.get_logger(__name__)

PROVIDER = "mistral"
ENDPOINT = "https://api.mistral.ai/v1/chat/completions"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


# Default read timeout of one request. Mistral sends nothing until the answer is complete, so a
# task that may take longer sets its own (`call_timeout_s` in config/models.yaml).
MISTRAL_READ_TIMEOUT_S = 120.0


class MistralProvider:
    name = PROVIDER

    def __init__(
        self,
        api_key: str | None,
        model: str,
        price: ModelPrice,
        *,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        reasoning_effort: str | None = None,
        timeout_s: float = MISTRAL_READ_TIMEOUT_S,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key:
            raise LLMUnavailableError(
                PROVIDER, "no API key (set it in Settings > Keys, or `tia secrets set mistral`)"
            )
        self.model = model
        self.price = price
        self.max_tokens = max_tokens
        self.reasoning_effort = reasoning_effort
        self.capabilities = ProviderCapabilities(
            tool_calling=True, json_schema_output=True, max_context=price.context
        )
        self._headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
        self._timeout = httpx.Timeout(timeout_s, connect=10.0)
        self._transport = transport

    async def complete(self, req: LLMRequest) -> LLMResponse:
        messages = parse_messages(PROVIDER, req.messages)
        tools = parse_tools(PROVIDER, req.tools)
        validator = schema_validator(PROVIDER, req.response_schema)
        input_estimate = estimate_tokens(messages, tools)
        check_budget(PROVIDER, self.price, req.budget_usd, input_estimate, self.max_tokens)

        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [_to_wire(m) for m in messages],
        }
        if self.reasoning_effort:  # per task and model, config/models.yaml `reasoning_effort`
            body["reasoning_effort"] = self.reasoning_effort
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]
        if req.response_schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "response", "schema": req.response_schema, "strict": True},
            }

        usage: dict[str, int] = {}
        try:
            for attempt in range(MAX_SCHEMA_REPAIRS + 1):
                choice = await self._call(body, usage)
                text, tool_calls = _read(choice)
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
                body["messages"] = [
                    *body["messages"],
                    {"role": "assistant", "content": text or "(empty)"},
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
            cost_estimated=not self.price.verified,
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
        )
        return LLMResponse(
            content=text, tool_calls=tool_calls, parsed=parsed, usage=usage, cost_usd=cost
        )

    async def _call(self, body: dict[str, Any], usage: dict[str, int]) -> dict[str, Any]:
        async def once() -> dict[str, Any]:
            async with (
                httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client,
                client.stream("POST", ENDPOINT, json=body, headers=self._headers) as response,
            ):
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw += chunk
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise LLMOutputError(PROVIDER, "response exceeds the size cap")
                if response.status_code >= 400:
                    response.raise_for_status()
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    raise LLMTransientError(PROVIDER, "non-JSON response body") from None
            if not isinstance(data, dict):
                raise LLMOutputError(PROVIDER, "unexpected response shape")
            return data

        try:
            data = await with_retry(once, retry_on=is_transient_http_error)
        except httpx.HTTPStatusError as exc:
            raise _map_status(exc.response.status_code) from None
        except httpx.TransportError:
            raise LLMTransientError(PROVIDER, "network error or timeout") from None

        u = data.get("usage") or {}
        add_usage(
            usage,
            {
                "input_tokens": int(u.get("prompt_tokens", 0)),
                "output_tokens": int(u.get("completion_tokens", 0)),
            },
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LLMOutputError(PROVIDER, "response has no choices")
        choice: dict[str, Any] = choices[0]
        if choice.get("finish_reason") == "length":
            raise LLMOutputError(PROVIDER, f"output truncated at max_tokens={self.max_tokens}")
        return choice


def _to_wire(m: Message) -> dict[str, Any]:
    if m.role == "tool":
        return {
            "role": "tool",
            "content": m.content,
            "tool_call_id": m.tool_call_id,
            "name": m.name or "tool",
        }
    out: dict[str, Any] = {"role": m.role, "content": m.content}
    if m.role == "assistant" and m.tool_calls:
        out["tool_calls"] = [
            {
                "id": c.id,
                "type": "function",
                "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
            }
            for c in m.tool_calls
        ]
    return out


def _read(choice: dict[str, Any]) -> tuple[str | None, list[dict[str, Any]]]:
    message = choice.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):  # chunked content: keep the answer, drop reasoning chunks
        content = "".join(
            str(p.get("text", ""))
            for p in content
            if isinstance(p, dict) and p.get("type", "text") == "text"
        )
    calls: list[dict[str, Any]] = []
    for call in message.get("tool_calls") or []:
        fn = call.get("function") or {}
        raw_args = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        except json.JSONDecodeError:
            raise LLMOutputError(PROVIDER, "tool call arguments are not valid JSON") from None
        if not isinstance(args, dict):
            raise LLMOutputError(PROVIDER, "tool call arguments must be an object")
        calls.append(
            {"id": str(call.get("id", "")), "name": str(fn.get("name", "")), "arguments": args}
        )
    return (content or None), calls


def _map_status(status: int) -> LLMError:
    if status in (401, 403):
        return LLMAuthError(PROVIDER, "API key rejected")
    if status == 402:
        return LLMQuotaError(PROVIDER, "payment required / no credit")
    if status == 429:
        return LLMRateLimitError(PROVIDER, "rate limited (after retries)")
    if status >= 500:
        return LLMTransientError(PROVIDER, f"server error {status}")
    if status == 404:
        return LLMUnavailableError(PROVIDER, "model not found for this key")
    return LLMRequestError(PROVIDER, f"request rejected ({status})")
