"""File selection: the quarantined `code_file_triage` call (T1.32.c, ADR-0008 decision 3).

The model sees **paths only**, never content: each candidate from the deterministic scorer is a
JSON line ``{"i": <index>, "path": "...", "kb": <size>}`` inside a spotlighted DATA block, and
the repository name is a validated value. It answers with indexes from that list and a kind
from a fixed enum; there is no free-text field.

Paths are adversary-controlled. Before the prompt is built:
- a path flagged by the injection rules (`tia.trust.injection`, `tia.trust.tokens`) is left out
  of the whole analysis and counted (`excluded["suspect_path"]`), never shown;
- a path with non-ASCII characters is left out too (`excluded["non_ascii_path"]`): the rules
  only know some languages, and framework paths are ASCII in practice.

Since T1.32.g (HR-41, hybrid triage) the prompt may also carry an EXAMPLES block: typed examples
of where earlier frameworks kept their fingerprints (`tia.codeanalysis.context`: approved eval
cases and admin-approved code lessons, never the repository itself, never a value). The scorer
still ranks and caps what the model sees, and stays the fallback.

The call is bounded either way: an index outside the list, a duplicate or more than `max_files`
picks makes the answer invalid (one repair, then the scorer's own top picks are used). A fooled
model can only make the analysis read less useful files of the same repository.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.codeanalysis.context import Example, examples_block
from tia.codeanalysis.scorer import (
    MAX_FILES,
    MAX_TOTAL_BYTES,
    Candidate,
    code_read,
    llm_candidates,
    rank,
)
from tia.contracts.llm import LLMRequest
from tia.gateway.sources.github.client import TreeEntry
from tia.gateway.sources.github.repo import RepoRef
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.trust.injection import is_injection_suspect
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.tokens import is_suspect

TASK = "code_file_triage"
MAX_ATTEMPTS = 2  # one repair
KINDS = ("http_server", "tls", "listener_config", "default_profile", "web_assets", "deploy")
Kind = Literal["http_server", "tls", "listener_config", "default_profile", "web_assets", "deploy"]
SelectedBy = Literal["llm", "scorer", "code"]


def schema(max_files: int) -> dict[str, object]:
    return {
        "type": "object",
        "properties": {
            "selected": {
                "type": "array",
                "maxItems": max_files,
                "items": {
                    "type": "object",
                    "properties": {
                        "index": {"type": "integer", "minimum": 0},
                        "kind": {"type": "string", "enum": list(KINDS)},
                    },
                    "required": ["index", "kind"],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["selected"],
        "additionalProperties": False,
    }


class _Pick(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index: int = Field(ge=0)
    kind: Kind


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    selected: list[_Pick]


@dataclass(frozen=True)
class SelectedFile:
    entry: TreeEntry
    read_by: Literal["llm", "favicon", "certificate"]
    kind: str  # a triage kind, or "favicon" / "certificate"
    selected_by: SelectedBy


@dataclass
class Selection:
    files: list[SelectedFile]
    candidates: int  # text candidates shown to the model
    excluded: dict[str, int] = field(default_factory=dict)
    fallback: bool = False  # the scorer's picks were used (model failed or answered badly)
    prompt_ref: str | None = None


def within_byte_budget(
    files: Sequence[SelectedFile], *, total: int = MAX_TOTAL_BYTES
) -> list[SelectedFile]:
    """Keep files in order while their sizes fit the total byte budget."""
    kept: list[SelectedFile] = []
    used = 0
    for selected in files:
        if used + selected.entry.size <= total:
            kept.append(selected)
            used += selected.entry.size
    return kept


def screen_paths(candidates: Sequence[Candidate]) -> tuple[list[Candidate], dict[str, int]]:
    """Drop the paths that must never reach a prompt; count them by reason."""
    kept: list[Candidate] = []
    excluded: dict[str, int] = {}
    for candidate in candidates:
        path = candidate.entry.path
        reason: str | None = None
        if not path.isascii() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
            reason = "non_ascii_path"
        elif is_injection_suspect(path) or is_suspect(path):
            reason = "suspect_path"
        if reason is None:
            kept.append(candidate)
        else:
            excluded[reason] = excluded.get(reason, 0) + 1
    return kept, excluded


def _data_block(repo: RepoRef, offered: Sequence[Candidate]) -> str:
    lines = [
        json.dumps({"i": i, "path": c.entry.path, "kb": max(1, round(c.entry.size / 1024))})
        for i, c in enumerate(offered)
    ]
    text = "\n".join(lines)
    return spotlight_untrusted(text, max_len=len(text) + 1, label="DATA")


def read_answer(parsed: object, content: str | None, offered: int, max_files: int) -> list[_Pick]:
    """The picks, or ValueError when the answer breaks the contract."""
    try:
        raw = parsed if parsed is not None else json.loads(content or "")
        answer = _Answer.model_validate(raw)
    except (ValidationError, json.JSONDecodeError) as exc:
        raise ValueError("answer does not match the schema") from exc
    indexes = [p.index for p in answer.selected]
    if len(indexes) > max_files:
        raise ValueError("too many files selected")
    if len(set(indexes)) != len(indexes):
        raise ValueError("a file was selected twice")
    if any(i >= offered for i in indexes):
        raise ValueError("an index outside the list")
    return answer.selected


async def select_files(
    repo: RepoRef,
    entries: Sequence[TreeEntry],
    *,
    router: LLMRouter | None,
    prompt: Prompt | None,
    ledger: CostLedger,
    max_files: int = MAX_FILES,
    examples: Sequence[Example] = (),
) -> Selection:
    """Pick the files to read: code-read files directly, text files through the triage LLM.

    Without a router (or prompt) the scorer's top picks are used, so the analysis still runs.
    """
    token = re.sub(r"[^a-z0-9]", "", repo.repo.lower())
    ranked = rank(entries, token if len(token) >= 4 else None)  # 4: rules.MIN_NAME_CHARS
    by_code = code_read(ranked)
    offered, excluded = screen_paths(llm_candidates(ranked))
    picked: list[SelectedFile] = []
    fallback = False
    if offered and max_files > 0:
        picks: list[_Pick] | None = None
        if router is not None and prompt is not None:
            picks = await _ask(repo, offered, router, prompt, ledger, max_files, examples)
        if picks is None:
            fallback = True
            picked = [SelectedFile(c.entry, "llm", "unranked", "scorer") for c in offered]
            picked = picked[:max_files]
        else:
            picked = [SelectedFile(offered[p.index].entry, "llm", p.kind, "llm") for p in picks]
            # Hybrid (HR-41): the model's picks come first, then the scorer fills the room left,
            # best score first (live trial 2026-11-15: 12 picks out of 40 left ARTEX's UI
            # config unread).
            chosen = {p.index for p in picks}
            room = max_files - len(picked)
            picked += [
                SelectedFile(c.entry, "llm", "unranked", "scorer")
                for i, c in enumerate(offered)
                if i not in chosen
            ][: max(0, room)]
    code_files = [SelectedFile(c.entry, c.read_by, c.read_by, "code") for c in by_code]
    files = within_byte_budget([*code_files, *picked])
    if dropped := len(code_files) + len(picked) - len(files):
        excluded["byte_budget"] = dropped
    return Selection(
        files=files,
        candidates=len(offered),
        excluded=excluded,
        fallback=fallback,
        prompt_ref=prompt.ref if prompt is not None and not fallback else None,
    )


async def _ask(
    repo: RepoRef,
    offered: Sequence[Candidate],
    router: LLMRouter,
    prompt: Prompt,
    ledger: CostLedger,
    max_files: int,
    examples: Sequence[Example] = (),
) -> list[_Pick] | None:
    if prompt.task != TASK:
        raise ValueError(f"expected a {TASK} prompt, got {prompt.ref}")
    request = LLMRequest(
        messages=[
            {
                "role": "system",
                "content": prompt.render(
                    {
                        "repository": json.dumps(repo.full_name),
                        "count": str(len(offered)),
                        "max_files": str(max_files),
                        "kinds": ", ".join(KINDS),
                        "paths": _data_block(repo, offered),
                        "examples": examples_block(examples),
                        "example_count": str(len(examples)),
                    }
                ),
            },
            {"role": "user", "content": "Select the files. Answer with the JSON only."},
        ],
        response_schema=schema(max_files),
    )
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
            return None
        try:
            return read_answer(
                routed.response.parsed, routed.response.content, len(offered), max_files
            )
        except ValueError:
            continue
    return None
