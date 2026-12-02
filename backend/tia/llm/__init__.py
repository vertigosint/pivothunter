"""LLM layer (spec §5): provider adapters behind the frozen `LLMProvider` contract.

Canonical, provider-neutral shapes carried by `LLMRequest` / `LLMResponse` (adapters translate):

- message: ``{"role": "system" | "user" | "assistant" | "tool", "content": str}``
  - assistant turns may add ``"tool_calls": [{"id", "name", "arguments": dict}]``
  - tool turns carry ``"tool_call_id"`` and ``"name"``; ``"is_error": true`` marks a failed tool
- tool: ``{"name": str, "description": str, "parameters": <JSON schema object>}``
- response tool call: ``{"id": str, "name": str, "arguments": dict}``
- usage: ``input_tokens``, ``output_tokens`` and, when reported, ``cache_read_input_tokens``,
  ``cache_creation_input_tokens``; ``attempts`` counts schema-repair round trips.
"""
