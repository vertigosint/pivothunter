"""Read-only agent tools and the bounded tool loop (ADR-0005 decision 6, T2.17.b).

The v2 harness gives each specialist a small set of **read-only** tools. Every tool:

- takes arguments validated by a strict Pydantic model before anything touches the DB, the
  skill store or the catalog (unknown fields refused);
- returns **typed fields only**, through the same gate as the digest (`public_value`,
  ADR-0006): free-text types and uncleared or suspect tokens stay `<text withheld>`, and
  attributes are an allowlist, so `attributes["untrusted"]` never leaves the server;
- sees exactly what the wave's digest shows (`ToolContext.refs`): entities are addressed by
  reference (`E12`), and hidden noise or entities past the digest cap stay out of reach;
- reads only the repo's packs and the approved lessons (`tia.skills.lessons`): material imported
  into `skills-local/` is never sent to an LLM;
- is executed server side by `run_agent_tool`; unknown tools and bad arguments come back as
  error text the model can act on, never as exceptions.

`run_tool_loop` drives the loop over `LLMRouter`: every LLM call goes through
`router.complete(task, …, data_classes=…, ledger=…)`, with a worst-case budget check before
each call (at least one allowed model of the chain must fit: the router skips the others), at
most `max_tool_calls` (default 8) tool calls per turn, every tool result spotlighted as DATA
before it re-enters the prompt, and `analyst_methodology` declared as soon
as a tool read the `analyst-notes` pack (egress: Mistral only). A hard stop (budget or tool
limit) returns `stopped` and the caller falls back to "no plan this wave".
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, or_, select

from tia.contracts.llm import LLMRequest
from tia.db.models import Entity, Observation, RelationshipRow
from tia.engine.digest import public_stats, public_value
from tia.engine.transforms.catalog import load_transform_specs
from tia.llm.core import DEFAULT_MAX_TOKENS, Message, Tool, estimate_tokens
from tia.llm.egress import DataClass
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter, RoutedResponse
from tia.skills.lessons import (
    LESSONS_PACK,
    ServedLesson,
    lessons_index_line,
    run_lesson_tool,
)
from tia.skills.store import FileSkillStore, SkillError
from tia.skills.tools import SKILL_TOOLS, run_skill_tool
from tia.trust.spotlight import spotlight_untrusted

DEFAULT_MAX_TOOL_CALLS = 8
MAX_TOOL_RESULT_CHARS = 20_000
MAX_NEIGHBOURS = 50
FINAL_ANSWER_NOTE = "Tool limit reached: no more tool calls will run. Give your final answer now."
ANALYST_NOTES_PACK = "analyst-notes"
ENTITY_REF_PATTERN = r"^(E[0-9]{1,6}|[0-9a-fA-F-]{36})$"


# --- tool argument models ----------------------------------------------------------------------


class EntityDetailsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(pattern=ENTITY_REF_PATTERN, description="Digest reference, e.g. E12.")


class GraphNeighboursArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(pattern=ENTITY_REF_PATTERN, description="Digest reference, e.g. E12.")
    relationship_type: str | None = Field(default=None, max_length=60)
    limit: int = Field(default=10, ge=1, le=MAX_NEIGHBOURS)


class TransformCatalogArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_type: str | None = Field(
        default=None,
        pattern=r"^[a-z][a-z0-9_]{0,40}$",
        description="Only transforms taking this type.",
    )


def _tool_dict(name: str, description: str, schema: dict[str, Any]) -> dict[str, Any]:
    return {"name": name, "description": description, "parameters": schema}


AGENT_TOOLS: tuple[dict[str, Any], ...] = (
    *(
        _tool_dict(t.name, t.description, t.input_schema)
        for t in SKILL_TOOLS  # consult_skill / search_skill (T1.15)
    ),
    _tool_dict(
        "entity_details",
        "Typed details of one case entity (reference from the digest): type, value, tags, "
        "stats, observation count. Never free text from scanned servers.",
        EntityDetailsArgs.model_json_schema(),
    ),
    _tool_dict(
        "graph_neighbours",
        "Neighbours of one case entity in the graph: relationship type and the other endpoint's "
        "type/value. Typed fields only.",
        GraphNeighboursArgs.model_json_schema(),
    ),
    _tool_dict(
        "transform_catalog",
        "Pivot transforms that can run, optionally on one entity type: id, description, source, "
        "cost, planner policy. Active (live-DNS) transforms are never listed.",
        TransformCatalogArgs.model_json_schema(),
    ),
)


# --- server-side execution (read-only) ----------------------------------------------------------


@dataclass
class ToolContext:
    """Everything a tool may read. Nothing here can write."""

    session_factory: Any
    case_id: uuid.UUID
    skills: FileSkillStore | None
    catalog_dir: Path
    sources: Mapping[str, Any]
    # The wave's digest references ("E3" -> id). When set, the tools see only these entities.
    refs: Mapping[str, uuid.UUID] | None = None
    # Called after a successful consult_skill, so the run can emit `skill_consulted`.
    on_skill: Callable[[str, str | None], Awaitable[None]] | None = None
    # What the analyst approved when the turn started. Empty: there is no `lessons` pack.
    lessons: tuple[ServedLesson, ...] = ()


def _resolve(ctx: ToolContext, raw: str) -> uuid.UUID | None:
    """The entity a tool argument names, or None when the agent may not see it."""
    if ctx.refs is not None and raw in ctx.refs:
        return ctx.refs[raw]
    try:
        entity_id = uuid.UUID(raw)
    except ValueError:
        return None
    return entity_id if ctx.refs is None or entity_id in ctx.refs.values() else None


def _label(ctx: ToolContext, entity_id: uuid.UUID) -> str:
    for ref, known in (ctx.refs or {}).items():
        if known == entity_id:
            return ref
    return str(entity_id)


def _public_attributes(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """An allowlist, not a blocklist: a new attribute stays private until it is listed here."""
    return {"seed": True} if attributes.get("seed") is True else {}


def _tags(attributes: Mapping[str, Any]) -> list[str]:
    tags = [
        f"noise:{tag.get('category')}"
        for tag in attributes.get("noise") or []
        if isinstance(tag, dict)
    ]
    return [*tags, "suspicious-text"] if attributes.get("injection_flags") else tags


def _llm_readable(ctx: ToolContext, pack: str) -> bool:
    """Only the repo's `skills/` may reach an LLM: `skills-local/` may be employer material."""
    if ctx.skills is None:
        return False
    try:
        root = ctx.skills.pack_root(pack).parent.resolve()
    except SkillError:
        return False
    if not ctx.skills.servable(pack):  # F-022: not locked by the analyst, or changed since
        return False
    return root == (ctx.catalog_dir.parent.parent / "skills").resolve()


def agent_skill_index(ctx: ToolContext) -> str:
    """The packs a specialist may read, one line each (the only skill text in its prompt)."""
    if ctx.skills is None:
        return "(no expertise packs loaded)"
    lines = [
        f"- {p['name']}: {p['description']}"
        for p in ctx.skills.index()
        if _llm_readable(ctx, p["name"])
    ]
    if ctx.lessons:
        lines.append(lessons_index_line(ctx.lessons))
    return "\n".join(lines) or "(no expertise packs loaded)"


async def _entity_details(ctx: ToolContext, args: EntityDetailsArgs) -> str:
    entity_id = _resolve(ctx, args.entity_id)
    if entity_id is None:
        return "Error: entity not found in this case."
    async with ctx.session_factory() as session:
        row = await session.get(Entity, entity_id)
        if row is None or row.case_id != ctx.case_id:
            return "Error: entity not found in this case."
        sources = await session.scalar(
            select(func.count()).select_from(Observation).where(Observation.entity_id == row.id)
        )
    attributes = row.attributes or {}
    payload = {
        "id": _label(ctx, row.id),
        "type": row.type,
        "value": public_value(row),
        "attributes": _public_attributes(attributes),
        "tags": _tags(attributes),
        "stats": public_stats(attributes),
        "observation_count": int(sources or 0),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
    return json.dumps(payload, ensure_ascii=False)


async def _graph_neighbours(ctx: ToolContext, args: GraphNeighboursArgs) -> str:
    entity_id = _resolve(ctx, args.entity_id)
    if entity_id is None:
        return "Error: entity not found in this case."
    async with ctx.session_factory() as session:
        entity = await session.get(Entity, entity_id)
        if entity is None or entity.case_id != ctx.case_id:
            return "Error: entity not found in this case."
        stmt = (
            select(RelationshipRow)
            .where(RelationshipRow.case_id == ctx.case_id)
            .where(
                or_(
                    RelationshipRow.src_entity_id == entity_id,
                    RelationshipRow.dst_entity_id == entity_id,
                )
            )
            .limit(args.limit)
        )
        if args.relationship_type:
            stmt = stmt.where(RelationshipRow.type == args.relationship_type)
        rows = list(await session.scalars(stmt))
        other_ids = {
            (r.dst_entity_id if r.src_entity_id == entity_id else r.src_entity_id) for r in rows
        }
        others: dict[Any, Entity] = {}
        if other_ids:
            others = {
                e.id: e
                for e in await session.scalars(select(Entity).where(Entity.id.in_(other_ids)))
            }
    out = []
    not_shown = 0
    for r in rows:
        other_id = r.dst_entity_id if r.src_entity_id == entity_id else r.src_entity_id
        other = others.get(other_id)
        if other is None:
            continue
        if ctx.refs is not None and other_id not in ctx.refs.values():
            not_shown += 1  # hidden noise or past the digest cap: same view as the digest
            continue
        out.append(
            {
                "relationship": r.type,
                "direction": "out" if r.src_entity_id == entity_id else "in",
                "other_id": _label(ctx, other.id),
                "other_type": other.type,
                "other_value": public_value(other),
            }
        )
    payload: dict[str, Any] = {"entity": public_value(entity), "neighbours": out}
    if not_shown:
        payload["not_shown"] = not_shown
    return json.dumps(payload, ensure_ascii=False)


def _transform_catalog(ctx: ToolContext, args: TransformCatalogArgs) -> str:
    specs = load_transform_specs(ctx.catalog_dir)
    out = []
    for spec in specs.values():
        if spec.opsec == "active":
            continue  # never offered to the agent (analyst decision 2026-10-31)
        if args.entity_type and spec.input.value != args.entity_type:
            continue
        client = ctx.sources.get(spec.source)
        out.append(
            {
                "id": spec.id,
                "input": spec.input.value,
                "description": spec.description,
                "source": spec.source,
                "available": bool(getattr(client, "enabled", False)),
                "api_credits": spec.cost.api_credits,
                "quota_requests": spec.cost.quota_requests,
                "planner_policy": spec.planner_policy,
                "pivot_strength_prior": spec.pivot_strength_prior,
                "fanout_threshold": spec.fanout_threshold,
            }
        )
    return json.dumps({"transforms": out}, ensure_ascii=False)


async def run_agent_tool(
    ctx: ToolContext, name: str, arguments: dict[str, Any]
) -> tuple[str, bool]:
    """Execute one tool call. Returns (result text, read_analyst_notes). Read-only by
    construction: the executors only query the session, the store and the catalog."""
    try:
        if name == "entity_details":
            return await _entity_details(ctx, EntityDetailsArgs.model_validate(arguments)), False
        if name == "graph_neighbours":
            return await _graph_neighbours(
                ctx, GraphNeighboursArgs.model_validate(arguments)
            ), False
        if name == "transform_catalog":
            return _transform_catalog(ctx, TransformCatalogArgs.model_validate(arguments)), False
        if name in ("consult_skill", "search_skill"):
            if ctx.skills is None:
                return "Error: no expertise packs loaded.", False
            pack = str(arguments.get("pack", ""))
            if pack == LESSONS_PACK and ctx.lessons:
                result = run_lesson_tool(ctx.lessons, name, arguments)
                if name == "consult_skill" and ctx.on_skill and not result.startswith("Error:"):
                    await ctx.on_skill(pack, arguments.get("reference"))
                return result, False
            if not _llm_readable(ctx, pack):  # same answer as a pack that does not exist
                return "Error: unknown pack.", False
            result = await run_skill_tool(ctx.skills, name, arguments)
            if name == "consult_skill" and ctx.on_skill and not result.startswith("Error:"):
                await ctx.on_skill(pack, arguments.get("reference"))
            # The analyst's methodology or a pack derived from it (code review F-010): the
            # calls that carry this result are `analyst_methodology` from now on.
            return result, ctx.skills.is_methodology(pack)
    except ValidationError as exc:
        fields = ", ".join(str(e["loc"][0]) for e in exc.errors() if e.get("loc"))
        return f"Error: invalid arguments ({fields or 'unknown'}); check the tool schema.", False
    except ValueError as exc:
        return f"Error: {exc}", False
    return f"Error: unknown tool {name!r}.", False


# --- the bounded loop ---------------------------------------------------------------------------


@dataclass
class ToolLoopResult:
    response: Any | None  # LLMResponse of the final call, None on a hard stop
    served_by: str | None
    tool_calls_made: int
    stopped: str | None  # None | "max_tool_calls" | "budget"
    messages: list[dict[str, Any]] = field(default_factory=list)
    notes_read: bool = False


def _normalise_tool_call(raw: Any) -> dict[str, Any] | None:
    """Provider-normalised `{id, name, arguments}`; also tolerate the raw API shape."""
    if not isinstance(raw, dict):
        return None
    if "function" in raw and isinstance(raw["function"], dict):
        fn = raw["function"]
        args = fn.get("arguments") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}
        return {
            "id": str(raw.get("id") or "call-0"),
            "name": str(fn.get("name") or ""),
            "arguments": args if isinstance(args, dict) else {},
        }
    if "name" in raw:
        return {
            "id": str(raw.get("id") or "call-0"),
            "name": str(raw.get("name") or ""),
            "arguments": raw.get("arguments") if isinstance(raw.get("arguments"), dict) else {},
        }
    return None


def worst_case_usd(
    router: LLMRouter, task: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
) -> float:
    """Worst-case price of one more LLM call: max over the task's chain of
    price.worst_case(estimated input tokens, per-task output ceiling)."""
    msg_models = [Message.model_validate(m) for m in messages]
    tool_models = [Tool.model_validate(t) for t in tools]
    input_tokens = estimate_tokens(msg_models, tool_models)
    max_tokens = router.catalog.max_tokens.get(task, 4096)
    worst = 0.0
    for ref in router.chain(task):
        provider, _, model = ref.partition("/")
        worst = max(
            worst, router.catalog.price(provider, model).worst_case(input_tokens, max_tokens)
        )
    return worst


async def fits_budget(
    router: LLMRouter,
    task: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    data_classes: set[DataClass],
    remaining_usd: float,
) -> bool:
    """Whether one more call can be paid for: at least one model the egress policy allows
    has a worst case within the budget. The router skips the others, so a pricier first choice
    must not stop a turn that its cheaper fallback can serve.

    The chain is the one the router will run (the analyst's preferred model first) and the
    output ceiling the one the provider will use: a task with no `max_tokens` in models.yaml
    gets the providers' default, not a smaller guess (code review F-061)."""
    tokens = estimate_tokens(
        [Message.model_validate(m) for m in messages], [Tool.model_validate(t) for t in tools]
    )
    max_tokens = router.catalog.max_tokens.get(task, DEFAULT_MAX_TOKENS)
    for ref in await router.ordered_chain(task):
        provider, _, model = ref.partition("/")
        if router.policy.violations(provider, data_classes):
            continue
        if router.catalog.price(provider, model).worst_case(tokens, max_tokens) <= remaining_usd:
            return True
    return False


async def run_tool_loop(
    *,
    router: LLMRouter,
    task: str,
    prompt: Prompt,
    system: str,
    user: str,
    ctx: ToolContext,
    ledger: CostLedger,
    tools: list[dict[str, Any]] | None = None,
    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS,
    response_schema: dict[str, Any] | None = None,
    base_data_classes: Any = frozenset({DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA}),
    final_answer: bool = False,
) -> ToolLoopResult:
    """One bounded tool-calling turn: LLM → tools (server side, read-only) → LLM …

    Every call goes through `LLMRouter.complete` with the data classes the messages carry
    (`analyst_methodology` added as soon as a tool read the analyst-notes pack). Before each
    call the worst-case price of the task's chain is checked against the ledger; a hard stop
    (budget or `max_tool_calls`) returns `stopped` so the caller falls back to "no plan this
    wave". Tool results are spotlighted as DATA before re-entering the prompt.

    `final_answer`: at the tool limit, ask once more for the answer instead of stopping (live
    2026-11-06: a model spent its calls reading and lost the wave). The tools stay declared,
    since the history holds tool calls, but nothing runs any more: a model that still asks for
    one meets the hard stop.
    """
    tool_defs = list(tools) if tools is not None else [dict(t) for t in AGENT_TOOLS]
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    data_classes = set(base_data_classes)
    notes_read = False
    calls_made = 0
    last_call = False
    while True:
        if calls_made >= max_tool_calls:
            if last_call or not final_answer:
                return ToolLoopResult(
                    None, None, calls_made, "max_tool_calls", messages, notes_read
                )
            last_call = True
            messages.append({"role": "user", "content": FINAL_ANSWER_NOTE})
        if ledger.remaining_usd <= 0:
            return ToolLoopResult(None, None, calls_made, "budget", messages, notes_read)
        classes = data_classes | ({DataClass.ANALYST_METHODOLOGY} if notes_read else set())
        if not await fits_budget(router, task, messages, tool_defs, classes, ledger.remaining_usd):
            return ToolLoopResult(None, None, calls_made, "budget", messages, notes_read)
        routed: RoutedResponse = await router.complete(
            task,
            LLMRequest(
                messages=messages,
                tools=tool_defs,
                response_schema=response_schema,
                budget_usd=ledger.remaining_usd,
            ),
            data_classes=classes,
            ledger=ledger,
            prompt=prompt,
        )
        response = routed.response
        calls = [c for c in (_normalise_tool_call(tc) for tc in response.tool_calls) if c]
        if not calls:
            return ToolLoopResult(
                response, routed.served_by, calls_made, None, messages, notes_read
            )
        messages.append(
            {
                "role": "assistant",
                "content": response.content or "",
                "tool_calls": [
                    {"id": c["id"], "name": c["name"], "arguments": c["arguments"]} for c in calls
                ],
            }
        )
        for call in calls:
            # One answer can ask for many tools: each still needs a reply on the wire, but
            # nothing past the limit runs.
            if calls_made >= max_tool_calls:
                result, from_notes = "Error: tool call limit reached for this turn.", False
            else:
                calls_made += 1
                result, from_notes = await run_agent_tool(ctx, call["name"], call["arguments"])
            if from_notes:
                notes_read = True
                data_classes.add(DataClass.ANALYST_METHODOLOGY)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "name": call["name"],
                    "content": spotlight_untrusted(
                        result[:MAX_TOOL_RESULT_CHARS], max_len=MAX_TOOL_RESULT_CHARS, label="DATA"
                    ),
                }
            )
