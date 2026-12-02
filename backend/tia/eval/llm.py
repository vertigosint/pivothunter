"""Planner recording and replay for the eval.

A live eval run (paid, manual) wraps each real provider in `Recorder`. The recording keeps the
answers only: ref, task, parsed plan, cost and token counts, plus the SHA-256 of the prompt. It
never keeps the prompt text, which carries the case digest. CI replays the answers with
`Replayer`, with no network and no cost. A changed prompt (another digest, prompt version or
harness) is reported as drift: the replay then measures how the harness handles the *same
decisions*, not how a model would decide on the new prompt.

The agent loop calls the LLM for several tasks (T2.18: `pivot_planning`, `token_screen`, plus the
planner query repair), so the replayer keeps **one queue per task** and serves each in order
within its task: a global queue would hand a planner answer to a `token_screen` call. A ref
absent from the next recorded call of that task is 'unavailable', so the router moves down its
chain exactly as it did when the recording was made. Recordings made before a task existed have
an empty queue for it: the call then fails closed (the token classifier withholds the token),
which is the designed behaviour.

Plans name entities by digest reference (`E3`), and the digest orders entities by creation time,
which varies by a second here and there between runs. The recording therefore also keeps each
reference's `type|value`, and the replay maps a recorded reference to whatever reference the
same entity has in the current digest.

The LangGraph engine (T2.17.g) adds tool turns, hunt signatures and more tasks. A tool turn is
kept as the tool calls the model asked for, which replay hands back so the loop runs the same
read-only tools. References move in tool arguments and in native queries (`@E3`) too. Each engine
has its own recordings (`recording_path`): the CI gate replays the v1 ones.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tia.contracts.llm import LLMProvider, LLMRequest, LLMResponse, ProviderCapabilities
from tia.llm.errors import LLMOutputError, LLMUnavailableError

# tia.trust.spotlight: "--- BEGIN <LABEL> (<16 hex>) ---"
_NONCE_RE = re.compile(r"(BEGIN|END) ([A-Z_]+) \([0-9a-f]{16}\)")
# tia.engine.digest: "E3 | jarm | <value> | tags | stats | options: ..."
_DIGEST_LINE_RE = re.compile(r"^(E\d+) \| ([a-z0-9_]+) \| ([^|\n]+?) \|", re.MULTILINE)
# tia.engine.query_native: an entity reference inside a native query.
_QUERY_REF_RE = re.compile(r"@(E\d+)\b")


class RecordedCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref: str
    task: str
    prompt_sha256: str
    parsed: dict[str, Any] | None = None
    content: str | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    cost_usd: float = 0.0
    usage: dict[str, int] = Field(default_factory=dict)
    refs: dict[str, str] = Field(default_factory=dict)  # digest ref -> "type|value"


class Recording(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    world_sha256: str
    engine: str = "v1"
    supervisor: bool = False
    calls: list[RecordedCall] = Field(default_factory=list)
    # Paid calls that raised `LLMOutputError`, priced at their worst case (see `Recorder`).
    uncharged_calls: int = 0
    uncharged_usd: float = 0.0

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self.model_dump(mode="json"), indent=1, sort_keys=True)
        path.write_text(text + "\n", encoding="utf-8", newline="\n")

    @classmethod
    def load(cls, path: Path) -> Recording:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


def recording_path(root: Path, case_id: str, engine: str, supervisor: bool) -> Path:
    """`recordings/<id>.json` for v1, which the CI gate replays; a folder per other setup."""
    if engine == "v1":
        return root / "recordings" / f"{case_id}.json"
    folder = f"{engine}-supervisor" if supervisor else engine
    return root / "recordings" / folder / f"{case_id}.json"


def prompt_sha256(req: LLMRequest) -> str:
    """Hash of the messages, with the spotlighting nonce (random per call by design: an
    attacker must not be able to guess the DATA delimiter) replaced by a fixed marker."""
    text = json.dumps(req.messages, sort_keys=True, ensure_ascii=False)
    text = _NONCE_RE.sub(r"\1 \2 (nonce)", text)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest_refs(req: LLMRequest) -> dict[str, str]:
    """Digest reference -> `type|value`, read from the prompt the planner was given."""
    refs: dict[str, str] = {}
    for message in req.messages:
        content = message.get("content")
        if isinstance(content, str):
            for ref, etype, value in _DIGEST_LINE_RE.findall(content):
                refs.setdefault(ref, f"{etype}|{value.strip()}")
    return refs


def _mover(recorded: dict[str, str], current: dict[str, str]) -> Callable[[Any], Any]:
    by_entity = {key: ref for ref, key in current.items()}

    def move(ref: Any) -> Any:
        key = recorded.get(ref) if isinstance(ref, str) else None
        return by_entity.get(key, ref) if key else ref

    return move


def remap(
    parsed: dict[str, Any], recorded: dict[str, str], current: dict[str, str]
) -> dict[str, Any]:
    """A recorded plan with its entity references moved to the current digest's numbering. A
    reference whose entity is not in the current digest is kept as is (the engine rejects it)."""
    move = _mover(recorded, current)

    def move_query(item: dict[str, Any]) -> None:
        if isinstance(item.get("query"), str):
            item["query"] = _QUERY_REF_RE.sub(lambda m: f"@{move(m[1])}", item["query"])

    plan: dict[str, Any] = json.loads(json.dumps(parsed))
    for step in plan.get("steps") or []:
        if isinstance(step, dict):
            step["entity"] = move(step.get("entity"))
            move_query(step)
            for clause in step.get("clauses") or []:
                if isinstance(clause, dict) and clause.get("entity"):
                    clause["entity"] = move(clause["entity"])
    for signature in plan.get("signatures") or []:
        if isinstance(signature, dict):
            move_query(signature)
    return plan


def remap_tool_calls(
    calls: list[dict[str, Any]], recorded: dict[str, str], current: dict[str, str]
) -> list[dict[str, Any]]:
    """Recorded tool calls with `entity_id` moved like a plan's references."""
    move = _mover(recorded, current)
    moved: list[dict[str, Any]] = json.loads(json.dumps(calls))
    for call in moved:
        arguments = call.get("arguments")
        if isinstance(arguments, dict) and "entity_id" in arguments:
            arguments["entity_id"] = move(arguments["entity_id"])
    return moved


class Recorder:
    """Wraps a real provider and appends each successful answer to `recording`.

    A provider that raises `LLMOutputError` (truncated or unusable output) was still paid. Since
    code review F-007 the error carries that cost and the router charges it to the run's ledger;
    only an error that carries none (an adapter that could not read the usage) is still priced
    here by `unbilled`, at its worst case, into `recording.uncharged_usd`."""

    def __init__(
        self,
        inner: LLMProvider,
        ref: str,
        recording: Recording,
        unbilled: Callable[[LLMRequest], float] | None = None,
    ) -> None:
        self._inner, self._ref, self._recording = inner, ref, recording
        self._unbilled = unbilled
        self.name = inner.name
        self.capabilities = inner.capabilities

    async def complete(self, req: LLMRequest) -> LLMResponse:
        try:
            response = await self._inner.complete(req)
        except LLMOutputError as exc:
            if exc.cost_usd <= 0:  # charged by the router otherwise
                self._recording.uncharged_calls += 1
                if self._unbilled is not None:
                    self._recording.uncharged_usd += self._unbilled(req)
            raise
        self._recording.calls.append(
            RecordedCall(
                ref=self._ref,
                task=req.task_type,
                prompt_sha256=prompt_sha256(req),
                parsed=response.parsed,
                content=None if response.parsed is not None else response.content,
                tool_calls=response.tool_calls,
                cost_usd=response.cost_usd,
                usage=response.usage,
                refs=digest_refs(req),
            )
        )
        return response


class Replayer:
    """Serves a recording task by task, in order within each task (T2.18.e: the agent loop calls
    several tasks — pivot_planning, token_screen, planner repair — and each recorded answer
    belongs to exactly one). A ref absent from the next recorded call of that task is
    'unavailable', so the router moves down its chain exactly as it did when the recording was
    made."""

    def __init__(self, recording: Recording) -> None:
        self._queues: dict[str, list[tuple[int, RecordedCall]]] = {}
        for index, call in enumerate(recording.calls):
            self._queues.setdefault(call.task, []).append((index, call))
        self._positions: dict[str, int] = {}
        self.drift: list[int] = []  # global call indices whose prompt differs from the recording
        self.exhausted = False

    @property
    def position(self) -> int:
        """Total answers served so far, across all tasks."""
        return sum(self._positions.values())

    def factory(self) -> Callable[..., LLMProvider]:
        def build(ref: str, **_: Any) -> LLMProvider:
            return _ReplayProvider(self, ref)

        return build

    def answer(self, ref: str, req: LLMRequest) -> LLMResponse:
        provider = ref.split("/", 1)[0]
        task = req.task_type
        queue = self._queues.get(task, [])
        pos = self._positions.get(task, 0)
        if pos >= len(queue):
            self.exhausted = True
            raise LLMUnavailableError(provider, f"the recording has no more {task} answers")
        index, call = queue[pos]
        if call.ref != ref:
            raise LLMUnavailableError(provider, "not the model the recording used")
        if call.prompt_sha256 != prompt_sha256(req):
            self.drift.append(index)
        self._positions[task] = pos + 1
        parsed, tool_calls = call.parsed, call.tool_calls
        if call.refs:
            current = digest_refs(req)
            parsed = remap(parsed, call.refs, current) if parsed is not None else None
            tool_calls = remap_tool_calls(tool_calls, call.refs, current)
        return LLMResponse(
            content=call.content if parsed is None else json.dumps(parsed),
            tool_calls=tool_calls,
            parsed=parsed,
            cost_usd=call.cost_usd,
            usage=call.usage,
        )


class _ReplayProvider:
    capabilities = ProviderCapabilities(tool_calling=True, json_schema_output=True)

    def __init__(self, replayer: Replayer, ref: str) -> None:
        self._replayer, self._ref = replayer, ref
        self.name = ref.split("/", 1)[0]

    async def complete(self, req: LLMRequest) -> LLMResponse:
        return self._replayer.answer(self._ref, req)
