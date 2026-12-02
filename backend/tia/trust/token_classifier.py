"""LLM classifier for rule-passed tokens (ADR-0006 decision 1, second layer; analyst decision
2026-11-05: on, Mistral Small first).

The rules in `tia.trust.tokens` only know English and French: a prompt in Chinese, Russian or
Spanish passes them as a token. Every token that could carry a phrase (`needs_classifier`) is
therefore asked to a small model through the router, in batches: "is this instruction-like?".

Safety of the classifier itself:
- the items sit in a spotlighted DATA block, the model has no tools, and its answer is a fixed
  schema (one boolean per item id), validated strictly;
- any failure (provider down, budget spent, unreadable answer after one repair) fails closed:
  the value becomes `text` (withheld from the planner, still pivotable by reference), never a
  token;
- a fooled classifier only lets one string reach the planner, whose action space stays bounded
  (typed steps, passive transforms, budgets, approvals).

Verdicts are cached per process by (prompt version, value): a certificate CN seen on a thousand
hosts is classified once. Values are public OSINT (egress class `public_osint`).
"""

from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, ValidationError

from tia.contracts.llm import LLMRequest
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.tokens import TokenVerdict, needs_classifier, screen

TASK = "token_screen"
MAX_BATCH = 50
MAX_ATTEMPTS = 2  # one repair
CACHE_SIZE = 10_000

SCHEMA = {
    "type": "object",
    "properties": {
        "results": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "instruction_like": {"type": "boolean"},
                },
                "required": ["id", "instruction_like"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["results"],
    "additionalProperties": False,
}


class _Item(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: int
    instruction_like: bool


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    results: list[_Item]


class TokenClassifier:
    def __init__(self, router: LLMRouter, prompt: Prompt) -> None:
        if prompt.task != TASK:
            raise ValueError(f"expected a {TASK} prompt, got {prompt.ref}")
        self.router = router
        self.prompt = prompt
        self._cache: OrderedDict[str, bool] = OrderedDict()  # value -> instruction_like

    async def screen_all(
        self, values: Iterable[str], *, ledger: CostLedger
    ) -> dict[str, TokenVerdict]:
        """Rules first, then the classifier for tokens that need it. Keyed by the input value."""
        verdicts = {raw: screen(raw) for raw in values}
        pending = list(
            dict.fromkeys(
                v.value
                for v in verdicts.values()
                if needs_classifier(v) and v.value not in self._cache
            )
        )
        failed: set[str] = set()
        for start in range(0, len(pending), MAX_BATCH):
            batch = pending[start : start + MAX_BATCH]
            flags = await self._classify(batch, ledger)
            if flags is None:
                failed.update(batch)
                continue
            for value, flag in zip(batch, flags, strict=True):
                self._remember(value, flag)
        return {raw: self._final(v, failed) for raw, v in verdicts.items()}

    def _final(self, verdict: TokenVerdict, failed: set[str]) -> TokenVerdict:
        if not needs_classifier(verdict):
            return verdict
        if verdict.value in failed or verdict.value not in self._cache:
            return TokenVerdict("text", verdict.value, ("classifier_unavailable",))
        if self._cache[verdict.value]:
            return TokenVerdict("suspect", verdict.value, ("classifier",))
        return TokenVerdict("token", verdict.value, ("classifier_checked",))

    def _remember(self, value: str, flag: bool) -> None:
        self._cache[value] = flag
        self._cache.move_to_end(value)
        while len(self._cache) > CACHE_SIZE:
            self._cache.popitem(last=False)

    async def _classify(self, batch: Sequence[str], ledger: CostLedger) -> list[bool] | None:
        items = "\n".join(
            json.dumps({"id": i, "value": v}, ensure_ascii=False) for i, v in enumerate(batch)
        )
        request = LLMRequest(
            messages=[
                {
                    "role": "system",
                    "content": self.prompt.render(
                        {"items": spotlight_untrusted(items, max_len=len(items) + 1, label="DATA")}
                    ),
                },
                {"role": "user", "content": "Classify every item. Answer with the JSON only."},
            ],
            response_schema=SCHEMA,
        )
        for _ in range(MAX_ATTEMPTS):
            try:
                routed = await self.router.complete(
                    TASK,
                    request,
                    data_classes={DataClass.PUBLIC_OSINT},
                    ledger=ledger,
                    prompt=self.prompt,
                )
            except LLMError:
                return None
            flags = _read(routed.response.parsed, routed.response.content, len(batch))
            if flags is not None:
                return flags
        return None


def _read(parsed: object, content: str | None, size: int) -> list[bool] | None:
    """Exactly one boolean per id 0..size-1, or None."""
    try:
        raw = parsed if parsed is not None else json.loads(content or "")
        answer = _Answer.model_validate(raw)
    except (ValidationError, json.JSONDecodeError):
        return None
    by_id = {item.id: item.instruction_like for item in answer.results}
    if len(answer.results) != size or set(by_id) != set(range(size)):
        return None
    return [by_id[i] for i in range(size)]
