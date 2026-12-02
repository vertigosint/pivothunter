"""Repository qualification: is this an offensive framework at all? (T2.28, ADR-0008 amendment)

A framework case is for offensive frameworks (C2s, agentic pentest platforms, red-team consoles,
phishing kits). Before T2.28 any public repository was analysed as one: a macOS terminal for AI
agents (`manaflow-ai/cmux`, analyst 2026-11-30, case "Test Fake GitHub") gave 74 traits and
hunting rules that would only find its legitimate users. The analyst: "il ne devrait même pas y
avoir de query".

Before any file is read, the quarantined `code_repo_qualification` call reads what the
repository says about itself: GitHub's `description`, `topics` and `language`, the head of the
root README and the top-level paths. It answers a `category` and typed `signals` from fixed
enums; there is no free-text field. The policy is code:

- `not_offensive` → the analysis stops before reading any file: no trait, no rule, no query.
  The analyst may run it anyway (`force`, audited), from the result card;
- `offensive_framework`, `offensive_tool`, `unclear` → the analysis runs as before;
- the call fails, is refused or answers out of contract → `unclear`, the analysis runs (fail
  open: the qualification only ever saves work, it never blocks it on an error);
- a `not_offensive` answer that also names an offensive signal is contradictory → `unclear`.

Everything shown to the model is the owner's text, so adversary-controlled. Before the prompt:
the description and the README are clipped and dropped when the injection rules flag them
(`withheld`), topics keep GitHub's own format only, paths are screened like the triage's. A
fooled model can do two things: call a real framework `not_offensive` (the analyst sees the
verdict and its signals and can force the run) or call a benign project offensive (the analysis
runs, as it did before T2.28). It never sees case data and has no tools.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from tia.contracts.llm import LLMRequest
from tia.gateway.sources.github.client import RepoFacts, TreeEntry
from tia.gateway.sources.github.repo import RepoRef
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.trust.injection import is_injection_suspect
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.tokens import is_suspect

TASK = "code_repo_qualification"
MAX_ATTEMPTS = 2  # one repair
MAX_README_BYTES = 256 * 1024  # a README larger than this is not read
README_HEAD_CHARS = 4000
MAX_TOP_PATHS = 60
MAX_SIGNALS = 6

Category = Literal["offensive_framework", "offensive_tool", "not_offensive", "unclear"]
CATEGORIES: tuple[str, ...] = ("offensive_framework", "offensive_tool", "not_offensive", "unclear")
OFFENSIVE_SIGNALS: tuple[str, ...] = (
    "c2_or_teamserver",
    "agentic_pentest",
    "red_team_platform",
    "phishing_kit",
    "implant_or_payload",
    "exploit_code",
    "scanner_or_recon",
)
OTHER_SIGNALS: tuple[str, ...] = (
    "developer_tool",
    "library_or_sdk",
    "end_user_app",
    "infrastructure_tool",
    "defensive_security",
    "documentation_or_list",
)
SIGNALS = OFFENSIVE_SIGNALS + OTHER_SIGNALS

# What a category means for the run (ANALYST TUNING: which categories stop the analysis).
STOPS: frozenset[str] = frozenset({"not_offensive"})


def schema() -> dict[str, object]:
    return {
        "type": "object",
        "properties": {
            "category": {"type": "string", "enum": list(CATEGORIES)},
            "signals": {
                "type": "array",
                "maxItems": MAX_SIGNALS,
                "items": {"type": "string", "enum": list(SIGNALS)},
            },
        },
        "required": ["category", "signals"],
        "additionalProperties": False,
    }


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: Category
    signals: list[str] = Field(max_length=MAX_SIGNALS)

    @field_validator("signals")
    @classmethod
    def _known(cls, value: list[str]) -> list[str]:
        if any(s not in SIGNALS for s in value):
            raise ValueError("unknown signal")
        return value


@dataclass
class Qualification:
    """The decision stored with the analysis (`flags["qualification"]`) and shown in the UI."""

    category: str = "unclear"
    signals: list[str] = field(default_factory=list)
    # llm: the model answered; failed: the call failed or broke the contract; off: not asked.
    decided_by: Literal["llm", "failed", "off"] = "off"
    forced: bool = False  # the analyst ran the analysis anyway
    withheld: list[str] = field(default_factory=list)  # parts the screener left out
    readme_read: bool = False
    prompt_ref: str | None = None

    @property
    def stops(self) -> bool:
        return self.category in STOPS and not self.forced

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "stops": self.stops}


def readme_entry(entries: Sequence[TreeEntry]) -> TreeEntry | None:
    """The root README to read (Markdown first), if one is small enough."""
    found = [
        e
        for e in entries
        if "/" not in e.path
        and e.path.lower().split(".", 1)[0] == "readme"
        and 0 < e.size <= MAX_README_BYTES
    ]
    found.sort(key=lambda e: (not e.path.lower().endswith(".md"), e.path))
    return found[0] if found else None


def _clean(text: str) -> bool:
    return not (is_injection_suspect(text) or is_suspect(text))


def top_paths(entries: Sequence[TreeEntry]) -> list[str]:
    """First path segments (directories end with `/`), screened like the triage's paths."""
    names: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        head, sep, _ = entry.path.partition("/")
        name = head + ("/" if sep else "")
        if name in seen:
            continue
        seen.add(name)
        if name.isascii() and all(0x20 <= ord(c) < 0x7F for c in name) and _clean(name):
            names.append(name)
    names.sort(key=lambda n: (not n.endswith("/"), n.lower()))
    return names[:MAX_TOP_PATHS]


def data_block(facts: RepoFacts, readme: str | None, paths: Sequence[str]) -> tuple[str, list[str]]:
    """The DATA block and the parts withheld by the screener."""
    withheld: list[str] = []
    description = facts.description.strip()
    if description and not _clean(description):
        description = "(withheld)"
        withheld.append("description")
    language = facts.language if facts.language and _clean(facts.language) else ""
    lines = [
        json.dumps(
            {
                "description": description,
                "topics": list(facts.topics),
                "language": language,
                "fork": facts.fork,
                "archived": facts.archived,
            }
        ),
        "README (start):",
    ]
    if readme is None:
        lines.append("(none)")
    else:
        head = readme[:README_HEAD_CHARS]
        if _clean(head):
            lines.append(head)
        else:
            lines.append("(withheld)")
            withheld.append("readme")
    lines.append("Top-level paths:")
    lines.append(json.dumps(list(paths)))
    text = "\n".join(lines)
    return spotlight_untrusted(text, max_len=len(text) + 1, label="DATA"), withheld


def read_answer(parsed: object, content: str | None) -> tuple[str, list[str]]:
    """(category, signals), or ValueError when the answer breaks the contract."""
    try:
        raw = parsed if parsed is not None else json.loads(content or "")
        answer = _Answer.model_validate(raw)
    except (ValidationError, json.JSONDecodeError) as exc:
        raise ValueError("answer does not match the schema") from exc
    signals = list(dict.fromkeys(answer.signals))
    category: str = answer.category
    if category == "not_offensive" and any(s in OFFENSIVE_SIGNALS for s in signals):
        category = "unclear"  # contradictory: never stop on it
    return category, signals


async def qualify_repository(
    repo: RepoRef,
    facts: RepoFacts,
    readme: str | None,
    entries: Sequence[TreeEntry],
    *,
    router: LLMRouter | None,
    prompt: Prompt | None,
    ledger: CostLedger,
    force: bool = False,
) -> Qualification:
    """Ask the model once (one repair). Never raises on a model failure: `unclear` then."""
    result = Qualification(forced=force, readme_read=readme is not None)
    if router is None or prompt is None:
        return result
    if prompt.task != TASK:
        raise ValueError(f"expected a {TASK} prompt, got {prompt.ref}")
    block, result.withheld = data_block(facts, readme, top_paths(entries))
    request = LLMRequest(
        messages=[
            {
                "role": "system",
                "content": prompt.render(
                    {
                        "repository": json.dumps(repo.full_name),
                        "signals": ", ".join(SIGNALS),
                        "data": block,
                    }
                ),
            },
            {"role": "user", "content": "Qualify the repository. Answer with the JSON only."},
        ],
        response_schema=schema(),
    )
    result.decided_by = "failed"
    for _ in range(MAX_ATTEMPTS):
        try:
            routed = await router.complete(
                TASK,
                request,
                data_classes={DataClass.PUBLIC_OSINT},
                ledger=ledger,
                prompt=prompt,
            )
        except LLMError:
            return result
        try:
            result.category, result.signals = read_answer(
                routed.response.parsed, routed.response.content
            )
        except ValueError:
            continue
        result.decided_by = "llm"
        result.prompt_ref = prompt.ref
        return result
    return result
