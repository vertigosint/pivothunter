"""``consult_skill`` / ``search_skill`` tool definitions for the LLM layer (spec §8.5, §9.2 rule 4).

Provider-agnostic: the adapters (T1.03/T1.04) turn ``ToolSpec`` into Claude / Mistral tool
schemas. Arguments are validated with Pydantic before anything touches the store.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.skills.store import FileSkillStore, SkillError


class ConsultSkillArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pack: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    reference: str | None = Field(
        default=None,
        pattern=r"^[a-z0-9][a-z0-9_.-]{0,127}(#[a-z0-9][a-z0-9-]{0,127})?$",
        description="Reference name, or 'reference#section' from a truncated listing.",
    )


class SearchSkillArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pack: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    query: str = Field(min_length=2, max_length=200, description="Keywords, not a regex.")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


SKILL_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="consult_skill",
        description=(
            "Load expertise from a pack. Without 'reference' you get the pack's core rules and "
            "its reference list; with 'reference' (or 'reference#section') you get that content."
        ),
        input_schema=ConsultSkillArgs.model_json_schema(),
    ),
    ToolSpec(
        name="search_skill",
        description="Keyword search inside a pack's references; returns 'reference#section' hits.",
        input_schema=SearchSkillArgs.model_json_schema(),
    ),
)


def skill_index_prompt(store: FileSkillStore) -> str:
    """The only skill text placed in a system prompt: pack names + one-line descriptions."""
    lines = [f"- {p['name']}: {p['description']}" for p in store.index()]
    return "Expertise packs (use consult_skill / search_skill):\n" + "\n".join(lines)


async def run_skill_tool(store: FileSkillStore, name: str, arguments: dict[str, Any]) -> str:
    """Execute a skill tool call; errors come back as text the model can act on."""
    try:
        if name == "consult_skill":
            consult = ConsultSkillArgs.model_validate(arguments)
            return await store.consult(consult.pack, consult.reference)
        if name == "search_skill":
            search = SearchSkillArgs.model_validate(arguments)
            hits = await store.search(search.pack, search.query)
            return "\n".join(hits) if hits else "No matches."
    except SkillError as exc:
        return f"Error: {exc}"
    except ValidationError as exc:
        fields = ", ".join(str(err["loc"][0]) for err in exc.errors() if err.get("loc"))
        return f"Error: invalid arguments ({fields or 'unknown'}); check the tool schema."
    raise ValueError(f"not a skill tool: {name}")
