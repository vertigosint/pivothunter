from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel, Field


class LLMRequest(BaseModel):
    messages: list[dict[str, Any]]
    tools: list[dict[str, Any]] | None = None
    response_schema: dict[str, Any] | None = None
    budget_usd: float | None = None
    task_type: str = "generic"


class LLMResponse(BaseModel):
    content: str | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    parsed: dict[str, Any] | None = None
    usage: dict[str, int] = Field(default_factory=dict)
    cost_usd: float = 0.0


class ProviderCapabilities(BaseModel):
    tool_calling: bool = False
    json_schema_output: bool = False
    max_context: int = 128_000
    vision: bool = False


class LLMProvider(Protocol):
    """Provider-agnostic LLM adapter (spec §5.1)."""

    name: str
    capabilities: ProviderCapabilities

    async def complete(self, req: LLMRequest) -> LLMResponse: ...
