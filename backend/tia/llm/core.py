"""Shared adapter logic: catalog, pricing, canonical message checks, structured-output repair."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.llm.errors import LLMBudgetError, LLMOutputError, LLMRequestError, LLMUnavailableError

# Spec §5.1: bounded repair loop for structured output (max 2 retries after the first try).
MAX_SCHEMA_REPAIRS = 2
DEFAULT_MAX_TOKENS = 16_000
EFFORT_ORDER = ("low", "medium", "high")  # reasoning effort, lowest first
_REPAIR_ECHO_CHARS = 300


@dataclass(frozen=True)
class ModelPrice:
    """USD per million tokens."""

    input: float
    output: float
    cache_read: float | None = None
    context: int = 128_000
    verified: bool = False

    def cost(self, usage: dict[str, int]) -> float:
        cache_read = usage.get("cache_read_input_tokens", 0)
        cache_rate = self.cache_read if self.cache_read is not None else self.input * 0.1
        total = (
            usage.get("input_tokens", 0) * self.input
            + usage.get("cache_creation_input_tokens", 0) * self.input * 1.25
            + cache_read * cache_rate
            + usage.get("output_tokens", 0) * self.output
        )
        return round(total / 1_000_000, 6)

    def worst_case(self, input_tokens: int, max_tokens: int) -> float:
        return (input_tokens * self.input + max_tokens * self.output) / 1_000_000


class _ModelEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: float = Field(ge=0)
    output: float = Field(ge=0)
    cache_read: float | None = Field(default=None, ge=0)
    context: int = Field(default=128_000, gt=0)
    verified: bool = False


class _ProviderEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret: str
    models: dict[str, _ModelEntry]


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: dict[str, _ProviderEntry]
    tasks: dict[str, list[str]] = Field(default_factory=dict)
    # Per-task output ceiling: also bounds the worst-case cost checked against budgets.
    max_tokens: dict[str, int] = Field(default_factory=dict)
    # Per-task, per-model reasoning effort ({task: {"provider/model": level}}), sent only to that
    # model (Mistral's `reasoning_effort`, https://docs.mistral.ai/capabilities/reasoning,
    # checked 2026-11-12: Mistral Large 4 takes low / medium / high).
    reasoning_effort: dict[str, dict[str, Literal["low", "medium", "high"]]] = Field(
        default_factory=dict
    )
    # Per-task wall-clock limit of one call, in seconds (the router's default otherwise). A long
    # answer from a slow reasoning model needs more than the default (HR-17, 2026-11-16).
    call_timeout_s: dict[str, Annotated[float, Field(gt=0, le=1800)]] = Field(default_factory=dict)

    def price(self, provider: str, model: str) -> ModelPrice:
        entry = self.providers.get(provider)
        if entry is None or model not in entry.models:
            raise LLMUnavailableError(provider, f"model {model!r} is not in config/models.yaml")
        m = entry.models[model]
        return ModelPrice(m.input, m.output, m.cache_read, m.context, m.verified)

    def has_model(self, ref: str) -> bool:
        provider, _, model = ref.partition("/")
        entry = self.providers.get(provider)
        return entry is not None and model in entry.models

    def model_refs(self) -> list[str]:
        return [f"{p}/{m}" for p, entry in self.providers.items() for m in entry.models]

    def lowest_effort(self, ref: str) -> str | None:
        """The lowest reasoning effort a task configures for `ref`; None when no task sets one.

        For a call outside any task (the health check): a reasoning model left at its default
        effort can spend a small output ceiling on thinking alone."""
        levels = {efforts[ref] for efforts in self.reasoning_effort.values() if ref in efforts}
        return next((level for level in EFFORT_ORDER if level in levels), None)


def load_catalog(path: Path) -> Catalog:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return Catalog.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ValueError(f"invalid LLM catalog {path}: {exc}") from exc


# --- canonical messages -------------------------------------------------------------------


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    arguments: dict[str, Any]


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None
    is_error: bool = False


class Tool(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    description: str = Field(min_length=1, max_length=4096)
    parameters: dict[str, Any]


def parse_messages(provider: str, raw: list[dict[str, Any]]) -> list[Message]:
    try:
        messages = [Message.model_validate(m) for m in raw]
    except ValidationError as exc:
        raise LLMRequestError(
            provider, f"invalid message shape: {exc.error_count()} error(s)"
        ) from None
    if not any(m.role == "user" for m in messages):
        raise LLMRequestError(provider, "at least one user message is required")
    for m in messages:
        if m.role == "tool" and not m.tool_call_id:
            raise LLMRequestError(provider, "tool messages need tool_call_id")
    return messages


def parse_tools(provider: str, raw: list[dict[str, Any]] | None) -> list[Tool]:
    try:
        return [Tool.model_validate(t) for t in raw or []]
    except ValidationError as exc:
        raise LLMRequestError(
            provider, f"invalid tool definition: {exc.error_count()} error(s)"
        ) from None


def schema_validator(provider: str, schema: dict[str, Any] | None) -> Draft202012Validator | None:
    if schema is None:
        return None
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise LLMRequestError(
            provider, f"response_schema is not a valid JSON schema: {exc.message}"
        ) from None
    return Draft202012Validator(schema)


def estimate_tokens(messages: list[Message], tools: list[Tool]) -> int:
    """Conservative pre-flight estimate (~3 chars/token) for the budget check."""
    chars = sum(
        len(m.content) + len(json.dumps([c.arguments for c in m.tool_calls])) for m in messages
    )
    chars += sum(len(t.description) + len(json.dumps(t.parameters)) for t in tools)
    return math.ceil(chars / 3) + 16 * len(messages)


def check_budget(
    provider: str, price: ModelPrice, budget_usd: float | None, input_tokens: int, max_tokens: int
) -> None:
    if budget_usd is None:
        return
    worst = price.worst_case(input_tokens, max_tokens)
    if worst > budget_usd:
        raise LLMBudgetError(
            provider, f"worst-case cost ${worst:.4f} exceeds the call budget ${budget_usd:.4f}"
        )


def repair_tokens(previous_output: str | None, hint: str) -> int:
    """How much a repair attempt adds to the input: the rejected answer and the hint."""
    return math.ceil((len(previous_output or "") + len(hint)) / 3) + 32


def check_repair_budget(
    provider: str,
    price: ModelPrice,
    budget_usd: float | None,
    usage: dict[str, int],
    input_tokens: int,
    max_tokens: int,
) -> None:
    """Before a repair attempt: its worst case must fit in what the call has not spent yet
    (code review F-007). `check_budget` priced one attempt; repairs add up to two more."""
    if budget_usd is None:
        return
    check_budget(provider, price, budget_usd - price.cost(usage), input_tokens, max_tokens)


def parse_structured(
    provider: str, text: str | None, validator: Draft202012Validator
) -> tuple[dict[str, Any] | None, str | None]:
    """Return (parsed, None) or (None, repair hint for the model)."""
    if not text:
        return None, "The reply was empty. Return only the JSON object."
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"The reply was not valid JSON ({exc.msg}). Return only the JSON object."
    if not isinstance(data, dict):
        return None, "The reply must be a JSON object, not an array or scalar."
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        where = "/".join(str(p) for p in first.path) or "(root)"
        hint = f"The JSON does not match the schema at {where}: {first.message}"
        return None, hint[:_REPAIR_ECHO_CHARS] + ". Return the corrected JSON object only."
    return data, None


def repair_failed(provider: str) -> LLMOutputError:
    # The hint quotes model output (possibly attacker-influenced), so it never reaches logs.
    return LLMOutputError(
        provider, f"structured output still invalid after {MAX_SCHEMA_REPAIRS} repairs"
    )


def add_usage(total: dict[str, int], usage: dict[str, int]) -> None:
    for key, value in usage.items():
        total[key] = total.get(key, 0) + value
