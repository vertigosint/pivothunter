"""LLM adapters (T1.03 Claude, T1.04 Mistral): wire format, structured output, tools, errors, cost.

Both adapters run their real HTTP stack against a mock transport: the Anthropic SDK through an
`httpx2` MockTransport, Mistral through an `httpx` one.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anthropic
import httpx
import httpx2
import pytest

from tia.contracts.llm import LLMRequest
from tia.llm.anthropic_provider import AnthropicProvider
from tia.llm.core import ModelPrice, load_catalog
from tia.llm.errors import (
    LLMAuthError,
    LLMBudgetError,
    LLMOutputError,
    LLMQuotaError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMRequestError,
    LLMTransientError,
    LLMUnavailableError,
)
from tia.llm.mistral_provider import MistralProvider

FIXTURES = Path(__file__).parent / "fixtures" / "llm"
REPO_ROOT = Path(__file__).resolve().parents[2]
PRICE = ModelPrice(input=1.0, output=5.0, verified=True)
SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["benign", "suspicious", "malicious"]},
        "confidence": {"type": "string", "enum": ["low", "moderate", "high"]},
    },
    "required": ["verdict", "confidence"],
    "additionalProperties": False,
}
TOOL = {
    "name": "lookup_ip",
    "description": "Passive lookup of an IPv4 address.",
    "parameters": {
        "type": "object",
        "properties": {"ip": {"type": "string"}},
        "required": ["ip"],
        "additionalProperties": False,
    },
}
USER = [
    {"role": "system", "content": "Classify the indicator."},
    {"role": "user", "content": "Indicator: example.com"},
]


def fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


# --- Mistral ------------------------------------------------------------------------------


def mistral(
    responder: Callable[[dict[str, Any]], httpx.Response], sent: list[dict[str, Any]]
) -> MistralProvider:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://api.mistral.ai/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-key"
        body = json.loads(request.content)
        sent.append(body)
        return responder(body)

    return MistralProvider(
        "test-key", "mistral-small-2603", PRICE, transport=httpx.MockTransport(handler)
    )


def text_reply(content: str | list[dict[str, Any]]) -> httpx.Response:
    body = fixture("mistral_structured.json")
    body["choices"][0]["message"]["content"] = content
    return httpx.Response(200, json=body)


async def test_mistral_structured_output_from_live_fixture() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: httpx.Response(200, json=fixture("mistral_structured.json")), sent)
    resp = await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert resp.parsed == {"verdict": "benign", "confidence": "high"}
    assert resp.usage == {"input_tokens": 35, "output_tokens": 16, "attempts": 1}
    assert resp.cost_usd == pytest.approx((35 * 1.0 + 16 * 5.0) / 1e6)
    fmt = sent[0]["response_format"]
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["strict"] is True
    assert sent[0]["messages"][0] == {"role": "system", "content": "Classify the indicator."}


async def test_mistral_reasoning_chunks_are_not_part_of_the_answer() -> None:
    # Shape seen live on mistral-large-4-0 (2026-10-31): a thinking chunk, then the answer.
    content = [
        {
            "type": "thinking",
            "thinking": [{"type": "text", "text": 'Maybe {"verdict": "malicious"}?'}],
            "text": "stray reasoning text",
        },
        {"type": "text", "text": '{"verdict": "benign", "confidence": "high"}'},
    ]
    provider = mistral(lambda _: text_reply(content), [])
    resp = await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert resp.parsed == {"verdict": "benign", "confidence": "high"}
    assert resp.content == '{"verdict": "benign", "confidence": "high"}'


async def test_mistral_reasoning_effort_is_sent_only_when_configured() -> None:
    # Analyst 2026-11-12: the planner reasons at `low` (config/models.yaml `reasoning_effort`).
    sent: list[dict[str, Any]] = []
    reply = lambda _: httpx.Response(200, json=fixture("mistral_structured.json"))  # noqa: E731
    await mistral(reply, sent).complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert "reasoning_effort" not in sent[0]
    low = mistral(reply, sent)
    low.reasoning_effort = "low"
    await low.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert sent[1]["reasoning_effort"] == "low"


async def test_mistral_tool_call_from_live_fixture() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: httpx.Response(200, json=fixture("mistral_tool_call.json")), sent)
    resp = await provider.complete(LLMRequest(messages=USER, tools=[TOOL]))
    assert resp.tool_calls == [
        {"id": "SFkZQ3kMp", "name": "lookup_ip", "arguments": {"ip": "198.51.100.23"}}
    ]
    assert sent[0]["tools"][0]["function"]["name"] == "lookup_ip"


async def test_mistral_tool_round_trip_wire_format() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply("done"), sent)
    history = [
        *USER,
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "c1", "name": "lookup_ip", "arguments": {"ip": "198.51.100.23"}}],
        },
        {"role": "tool", "tool_call_id": "c1", "name": "lookup_ip", "content": "AS64500"},
    ]
    await provider.complete(LLMRequest(messages=history, tools=[TOOL]))
    wire = sent[0]["messages"]
    assert wire[2]["tool_calls"][0]["function"]["arguments"] == '{"ip": "198.51.100.23"}'
    assert wire[3] == {
        "role": "tool",
        "content": "AS64500",
        "tool_call_id": "c1",
        "name": "lookup_ip",
    }


async def test_mistral_schema_repair_then_success() -> None:
    replies = iter(
        ["not json", '{"verdict": "evil"}', '{"verdict": "malicious", "confidence": "low"}']
    )
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply(next(replies)), sent)
    resp = await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert resp.parsed == {"verdict": "malicious", "confidence": "low"}
    assert resp.usage["attempts"] == 3 and resp.usage["input_tokens"] == 3 * 35
    assert "not match the schema" in sent[2]["messages"][-1]["content"]


async def test_mistral_schema_repair_is_bounded() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply("still not json"), sent)
    with pytest.raises(LLMOutputError) as err:
        await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert len(sent) == 3
    assert "still not json" not in str(err.value)  # model output never reaches error text


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, LLMAuthError),
        (402, LLMQuotaError),
        (404, LLMUnavailableError),
        (422, LLMRequestError),
        (429, LLMRateLimitError),
        (503, LLMTransientError),
    ],
)
async def test_mistral_error_mapping(
    status: int, error: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: httpx.Response(status, json={"message": "nope"}), sent)
    with pytest.raises(error) as err:
        await provider.complete(LLMRequest(messages=USER))
    assert "test-key" not in str(err.value)
    assert len(sent) == (3 if status in (429, 503) else 1)  # only transient errors are retried


async def test_mistral_truncation_and_oversize() -> None:
    def truncated(_: dict[str, Any]) -> httpx.Response:
        body = fixture("mistral_structured.json")
        body["choices"][0]["finish_reason"] = "length"
        return httpx.Response(200, json=body)

    with pytest.raises(LLMOutputError, match="truncated"):
        await mistral(truncated, []).complete(LLMRequest(messages=USER))
    huge = httpx.Response(200, content=b"x" * (4 * 1024 * 1024 + 10))
    with pytest.raises(LLMOutputError, match="size cap"):
        await mistral(lambda _: huge, []).complete(LLMRequest(messages=USER))


def test_mistral_requires_key() -> None:
    with pytest.raises(LLMUnavailableError):
        MistralProvider(None, "mistral-small-2603", PRICE)


# --- Anthropic ----------------------------------------------------------------------------


def claude(
    responder: Callable[[dict[str, Any]], httpx2.Response], sent: list[dict[str, Any]], **kw: Any
) -> AnthropicProvider:
    def handler(request: httpx2.Request) -> httpx2.Response:
        assert str(request.url).startswith("https://api.anthropic.com/v1/messages")
        # SDK 2.x authenticates with a Bearer header and API version 2026-10-21.
        assert request.headers["authorization"] == "Bearer test-key"
        body = json.loads(request.content)
        sent.append(body)
        return responder(body)

    client = anthropic.AsyncAnthropic(
        api_key="test-key",
        max_retries=0,
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    return AnthropicProvider(None, "claude-haiku-5-5", PRICE, client=client, **kw)


async def test_claude_structured_output_request_shape() -> None:
    sent: list[dict[str, Any]] = []
    provider = claude(
        lambda _: httpx2.Response(200, json=fixture("anthropic_structured.json")),
        sent,
        effort="low",
    )
    resp = await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert resp.parsed == {"verdict": "benign", "confidence": "high"}
    assert resp.cost_usd == pytest.approx((42 * 1.0 + 14 * 5.0) / 1e6)
    body = sent[0]
    assert body["system"] == "Classify the indicator."
    assert body["messages"] == [{"role": "user", "content": "Indicator: example.com"}]
    assert body["output_config"] == {
        "effort": "low",
        "format": {"type": "json_schema", "schema": SCHEMA},
    }
    # Current models reject these: the adapter must never send them.
    assert "thinking" not in body and "tool_choice" not in body and "temperature" not in body


async def test_claude_tool_use_and_result_batching() -> None:
    sent: list[dict[str, Any]] = []
    provider = claude(lambda _: httpx2.Response(200, json=fixture("anthropic_tool_use.json")), sent)
    resp = await provider.complete(LLMRequest(messages=USER, tools=[TOOL]))
    assert resp.content == "Looking it up."
    assert resp.tool_calls == [
        {"id": "toolu_synthetic01", "name": "lookup_ip", "arguments": {"ip": "198.51.100.23"}}
    ]
    assert sent[0]["tools"][0]["input_schema"] == TOOL["parameters"]

    history = [
        *USER,
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "a", "name": "lookup_ip", "arguments": {"ip": "198.51.100.23"}},
                {"id": "b", "name": "lookup_ip", "arguments": {"ip": "203.0.113.9"}},
            ],
        },
        {"role": "tool", "tool_call_id": "a", "content": "AS64500"},
        {"role": "tool", "tool_call_id": "b", "content": "timeout", "is_error": True},
    ]
    await provider.complete(LLMRequest(messages=history, tools=[TOOL]))
    wire = sent[1]["messages"]
    assert [b["type"] for b in wire[1]["content"]] == ["tool_use", "tool_use"]
    results = wire[2]["content"]  # both results in ONE user message
    assert [r["tool_use_id"] for r in results] == ["a", "b"] and results[1]["is_error"] is True


async def test_claude_refusal_and_truncation() -> None:
    def refusal(_: dict[str, Any]) -> httpx2.Response:
        body = fixture("anthropic_structured.json")
        body |= {"stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber"}}
        return httpx2.Response(200, json=body)

    with pytest.raises(LLMRefusalError, match="cyber"):
        await claude(refusal, []).complete(LLMRequest(messages=USER))

    def truncated(_: dict[str, Any]) -> httpx2.Response:
        return httpx2.Response(
            200, json=fixture("anthropic_structured.json") | {"stop_reason": "max_tokens"}
        )

    with pytest.raises(LLMOutputError, match="truncated"):
        await claude(truncated, []).complete(LLMRequest(messages=USER))


@pytest.mark.parametrize(
    ("status", "message", "error"),
    [
        (400, "Your credit balance is too low to access the Anthropic API.", LLMQuotaError),
        (400, "messages: field required", LLMRequestError),
        (401, "invalid x-api-key", LLMAuthError),
        (404, "model not found", LLMUnavailableError),
        (429, "rate_limit_error", LLMRateLimitError),
        (529, "overloaded_error", LLMTransientError),
    ],
)
async def test_claude_error_mapping(status: int, message: str, error: type[Exception]) -> None:
    payload = {"type": "error", "error": {"type": "api_error", "message": message}}
    provider = claude(lambda _: httpx2.Response(status, json=payload), [])
    with pytest.raises(error) as err:
        await provider.complete(LLMRequest(messages=USER))
    assert "test-key" not in str(err.value)


def test_claude_requires_key() -> None:
    with pytest.raises(LLMUnavailableError):
        AnthropicProvider(None, "claude-haiku-5-5", PRICE)


# --- shared core --------------------------------------------------------------------------


async def test_budget_blocks_before_any_call() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply("x"), sent)
    with pytest.raises(LLMBudgetError):
        # worst case = 16,000 output tokens x $5/M = $0.08 > $0.01
        await provider.complete(LLMRequest(messages=USER, budget_usd=0.01))
    assert sent == []


@pytest.mark.parametrize(
    "messages",
    [
        [{"role": "system", "content": "only system"}],
        [{"role": "admin", "content": "x"}],
        [{"role": "user", "content": "x", "extra": 1}],
        [{"role": "user", "content": "x"}, {"role": "tool", "content": "orphan"}],
    ],
)
async def test_bad_messages_rejected(messages: list[dict[str, Any]]) -> None:
    sent: list[dict[str, Any]] = []
    with pytest.raises(LLMRequestError):
        await mistral(lambda _: text_reply("x"), sent).complete(LLMRequest(messages=messages))
    assert sent == []


async def test_invalid_schema_and_tool_rejected() -> None:
    provider = mistral(lambda _: text_reply("x"), [])
    with pytest.raises(LLMRequestError):
        await provider.complete(LLMRequest(messages=USER, response_schema={"type": "nope"}))
    with pytest.raises(LLMRequestError):
        await provider.complete(
            LLMRequest(
                messages=USER, tools=[{"name": "bad name!", "description": "d", "parameters": {}}]
            )
        )


def test_repo_catalog_is_valid_and_routes_resolve() -> None:
    catalog = load_catalog(REPO_ROOT / "config" / "models.yaml")
    for task, chain in catalog.tasks.items():
        assert chain, task
        for ref in chain:
            provider, model = ref.split("/", 1)
            assert catalog.price(provider, model).output > 0
    with pytest.raises(LLMUnavailableError):
        catalog.price("anthropic", "claude-unknown")


def test_price_cost_includes_cache_tokens() -> None:
    price = ModelPrice(input=2.0, output=10.0, cache_read=0.2)
    usage = {"input_tokens": 1000, "output_tokens": 100, "cache_read_input_tokens": 10_000}
    assert price.cost(usage) == pytest.approx((1000 * 2 + 100 * 10 + 10_000 * 0.2) / 1e6)


async def _no_sleep(_: float) -> None:
    return None


# --- Billed failures (code review F-007) --------------------------------------------------

ONE_CALL = (35 * 1.0 + 16 * 5.0) / 1e6  # the Mistral fixture's usage at PRICE


async def test_mistral_truncated_answer_carries_its_cost() -> None:
    def truncated(_: dict[str, Any]) -> httpx.Response:
        body = fixture("mistral_structured.json")
        body["choices"][0]["finish_reason"] = "length"
        return httpx.Response(200, json=body)

    with pytest.raises(LLMOutputError) as err:
        await mistral(truncated, []).complete(LLMRequest(messages=USER))
    assert err.value.cost_usd == pytest.approx(ONE_CALL)
    assert err.value.cost_estimated is False


async def test_mistral_failed_repairs_carry_every_attempt() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply("still not json"), sent)
    with pytest.raises(LLMOutputError) as err:
        await provider.complete(LLMRequest(messages=USER, response_schema=SCHEMA))
    assert len(sent) == 3
    assert err.value.usage["input_tokens"] == 3 * 35
    assert err.value.cost_usd == pytest.approx(3 * ONE_CALL)


async def test_mistral_repair_that_no_longer_fits_the_budget_is_not_sent() -> None:
    sent: list[dict[str, Any]] = []
    provider = mistral(lambda _: text_reply("not json"), sent)
    provider.max_tokens = 1_000
    # The first attempt's worst case fits; once it is spent, a repair's worst case does not.
    first_worst = PRICE.worst_case(100, 1_000)
    with pytest.raises(LLMBudgetError) as err:
        await provider.complete(
            LLMRequest(messages=USER, response_schema=SCHEMA, budget_usd=first_worst)
        )
    assert len(sent) == 1
    assert err.value.cost_usd == pytest.approx(ONE_CALL)


async def test_claude_refused_and_truncated_answers_carry_their_cost() -> None:
    expected = (42 * 1.0 + 14 * 5.0) / 1e6  # the Anthropic fixture's usage at PRICE

    def refusal(_: dict[str, Any]) -> httpx2.Response:
        body = fixture("anthropic_structured.json")
        body |= {"stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber"}}
        return httpx2.Response(200, json=body)

    with pytest.raises(LLMRefusalError) as refused:
        await claude(refusal, []).complete(LLMRequest(messages=USER))
    assert refused.value.cost_usd == pytest.approx(expected)

    def truncated(_: dict[str, Any]) -> httpx2.Response:
        return httpx2.Response(
            200, json=fixture("anthropic_structured.json") | {"stop_reason": "max_tokens"}
        )

    with pytest.raises(LLMOutputError) as cut:
        await claude(truncated, []).complete(LLMRequest(messages=USER))
    assert cut.value.cost_usd == pytest.approx(expected)


async def test_unbilled_errors_carry_no_cost() -> None:
    with pytest.raises(LLMAuthError) as err:
        await mistral(lambda _: httpx.Response(401, json={}), []).complete(
            LLMRequest(messages=USER)
        )
    assert err.value.cost_usd == 0.0
