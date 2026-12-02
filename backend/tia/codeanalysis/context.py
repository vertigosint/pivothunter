"""Context of earlier cases for the file triage (T1.32.g, HR-41 change 2, analyst 2026-11-14/15).

The triage model sees the analysed repository's paths only, but it may also see **where earlier
frameworks kept their fingerprints**. An example is a JSON line:
`{framework, path, found, values?, excerpt?}`, where `found` lists trait kinds, `values` the kept
values (kind + value) and `excerpt` a few lines of the cited code (analyst 2026-11-15: an
example may show a value or code). It never carries anything of the analysed repository.

Two sources, both gated by a human:

- **Approved eval cases** (`eval/code/cases/*.yaml`, `review_status: approved`, HR-42): the paths
  and values the analyst cited for each expected trait (no excerpt: a case stores no code).
- **Approved code lessons**: a finished analysis proposes, by code and without any LLM, one draft
  `Lesson` (kind `code_path`) per text file that gave a distinctive trait, with its values and
  the first cited lines. Only an admin approves one (`lesson_routes.py`), after reading exactly
  what the triage will be shown; drafts never reach a prompt. `tia.skills.lessons` keeps these
  rows away from the planner and `run_memory`.

Values and excerpts are third-party text even once approved: each is clipped, screened again
(injection rules; values also through the token screener) and dropped when flagged, and the whole
block is spotlighted as EXAMPLES data. Files read by code (favicons, certificates) give no
example: the triage never chooses them. Examples about the repository being analysed are always
left out: an eval case must not see its own answer.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.config.settings import REPO_ROOT
from tia.db.models import Lesson
from tia.gateway.sources.github.repo import RepoRef, RepoRefError, parse_repo_url
from tia.skills.lessons import CODE_LESSON_KIND
from tia.trust.injection import is_injection_suspect
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.tokens import is_suspect

EVAL_CASES_DIR = REPO_ROOT / "eval" / "code" / "cases"
# (ANALYST TUNING) HUMAN-REVIEW(HR-41), caps approved by the analyst 2026-11-15
MAX_EXAMPLES = 24  # shown to the triage model
MAX_KINDS = 6  # per example
MAX_VALUES = 4  # per example
MAX_EXAMPLE_VALUE_CHARS = 120
MAX_EXCERPT_LINES = 6
MAX_EXCERPT_CHARS = 400
MAX_LESSONS_PER_ANALYSIS = 8
MAX_PENDING_CODE_LESSONS = 40  # drafts waiting for review: past this, analyses stop proposing
MAX_EXAMPLE_PATH_CHARS = 200
_FRAMEWORK_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Read by code, never chosen by the triage: an example about them says nothing useful.
CODE_READ_KINDS = frozenset({"favicon_mmh3", "favicon_sha256", "cert_sha1", "cert_sha256"})
# Values the triage gains nothing from (hashes).
NO_VALUE_KINDS = CODE_READ_KINDS | {"http_body_sha256"}

Source = Literal["eval_case", "lesson"]
Found = tuple[tuple[str, str], ...]  # (kind, value)


@dataclass(frozen=True)
class Example:
    framework: str  # owner/repo
    path: str
    kinds: tuple[str, ...]
    source: Source
    values: Found = ()
    excerpt: str | None = None

    def line(self) -> str:
        data: dict[str, Any] = {"framework": self.framework, "path": self.path, "found": self.kinds}
        if self.values:
            data["values"] = [{"kind": k, "value": v} for k, v in self.values]
        if self.excerpt:
            data["excerpt"] = self.excerpt
        return json.dumps(data, ensure_ascii=False)


class _At(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str


class _Expected(BaseModel):
    model_config = ConfigDict(extra="ignore")
    kind: str
    value: str | None = None
    analyst_value: str | None = None
    at: list[_At] = []


class _Repository(BaseModel):
    model_config = ConfigDict(extra="ignore")
    url: str


class _Case(BaseModel):
    model_config = ConfigDict(extra="ignore")
    review_status: str
    repository: _Repository
    expected_traits: list[_Expected] = []


def _framework(url: str) -> str | None:
    try:
        return parse_repo_url(url).full_name
    except RepoRefError:
        return None


def eval_examples(cases_dir: Path = EVAL_CASES_DIR) -> list[Example]:
    """Examples from the approved eval cases; a malformed or draft case gives none."""
    out: list[Example] = []
    for path in sorted(cases_dir.glob("*.yaml")) if cases_dir.is_dir() else []:
        try:
            case = _Case.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        except (ValidationError, yaml.YAMLError, OSError):
            continue
        framework = _framework(case.repository.url)
        if case.review_status != "approved" or framework is None:
            continue
        kinds: dict[str, list[str]] = {}
        values: dict[str, list[tuple[str, str]]] = {}
        for trait in case.expected_traits:
            for at in trait.at:
                found = kinds.setdefault(at.path, [])
                if trait.kind not in found:
                    found.append(trait.kind)
                if trait.value is not None:
                    values.setdefault(at.path, []).append((trait.kind, str(trait.value)))
        out += [
            Example(framework, p, tuple(k), "eval_case", tuple(values.get(p, ())))
            for p, k in kinds.items()
        ]
    return out


def _found(raw: object) -> Found:
    if not isinstance(raw, list):
        return ()
    pairs = [
        (str(item.get("kind")), str(item.get("value")))
        for item in raw
        if isinstance(item, dict) and "kind" in item and "value" in item
    ]
    return tuple(pairs)


async def lesson_examples(session: AsyncSession, limit: int = 200) -> list[Example]:
    rows = await session.scalars(
        select(Lesson)
        .where(Lesson.status == "approved", Lesson.kind == CODE_LESSON_KIND)
        .order_by(Lesson.created_at.desc(), Lesson.id)
        .limit(limit)
    )
    out: list[Example] = []
    for row in rows:
        attrs: dict[str, Any] = row.attributes or {}
        framework, path, kinds = attrs.get("framework"), attrs.get("path"), attrs.get("kinds")
        excerpt = attrs.get("excerpt")
        if isinstance(framework, str) and isinstance(path, str) and isinstance(kinds, list):
            out.append(
                Example(
                    framework,
                    path,
                    tuple(str(k) for k in kinds),
                    "lesson",
                    _found(attrs.get("found")),
                    excerpt if isinstance(excerpt, str) else None,
                )
            )
    return out


def _clean_path(path: str) -> bool:
    return (
        0 < len(path) <= MAX_EXAMPLE_PATH_CHARS
        and path.isascii()
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
        and not is_injection_suspect(path)
        and not is_suspect(path)
    )


def clean_value(value: str) -> str | None:
    """A value an example may show, or None (blank, control characters, flagged)."""
    value = value.strip()[:MAX_EXAMPLE_VALUE_CHARS]
    if not value or _CONTROL_RE.search(value) or "\n" in value:
        return None
    if is_injection_suspect(value) or is_suspect(value):
        return None
    return value


def clean_excerpt(text: str | None) -> str | None:
    """A few code lines an example may show, or None when empty or flagged."""
    if not text:
        return None
    lines = [_CONTROL_RE.sub("", line.rstrip())[:MAX_EXCERPT_CHARS] for line in text.split("\n")]
    excerpt = "\n".join(lines[:MAX_EXCERPT_LINES]).strip("\n")[:MAX_EXCERPT_CHARS]
    if not excerpt.strip() or is_injection_suspect(excerpt):
        return None
    return excerpt


def usable(
    examples: Iterable[Example], repo: RepoRef, allowed_kinds: Collection[str]
) -> list[Example]:
    """Screened, deduplicated, capped; never an example of `repo` itself. Eval cases first."""
    own = repo.full_name.lower()
    seen: set[tuple[str, str]] = set()
    out: list[Example] = []
    for ex in sorted(examples, key=lambda e: e.source != "eval_case"):
        key = (ex.framework.lower(), ex.path)
        kinds = tuple(k for k in ex.kinds if k in allowed_kinds and k not in CODE_READ_KINDS)
        if (
            key[0] == own
            or key in seen
            or not kinds
            or not _FRAMEWORK_RE.match(ex.framework)
            or not _clean_path(ex.path)
        ):
            continue
        values: list[tuple[str, str]] = []
        for kind, value in ex.values:
            shown = clean_value(value) if kind in kinds and kind not in NO_VALUE_KINDS else None
            if shown is not None and (kind, shown) not in values:
                values.append((kind, shown))
        seen.add(key)
        out.append(
            Example(
                ex.framework,
                ex.path,
                kinds[:MAX_KINDS],
                ex.source,
                tuple(values[:MAX_VALUES]),
                clean_excerpt(ex.excerpt),
            )
        )
        if len(out) == MAX_EXAMPLES:
            break
    return out


def examples_block(examples: Sequence[Example]) -> str:
    """The EXAMPLES block of the triage prompt (spotlighted like the paths: still data)."""
    if not examples:
        return "(no examples yet)"
    text = "\n".join(ex.line() for ex in examples)
    return spotlight_untrusted(text, max_len=len(text) + 1, label="EXAMPLES")


def _lesson_text(framework: str, kinds: Sequence[str], values: Found, excerpt: str | None) -> str:
    parts = [f"In {framework}, this file held the server's {', '.join(kinds)}."]
    if values:
        parts.append("Values: " + "; ".join(f"{k} = {v}" for k, v in values) + ".")
    if excerpt:
        parts.append(f"Lines shown to the triage:\n{excerpt}")
    parts.append(
        "Approve to show the path, these values and these lines to the file triage of other "
        "analyses."
    )
    return "\n".join(parts)


async def propose_code_lessons(
    session: AsyncSession,
    *,
    repo: RepoRef,
    commit_sha: str | None,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    found: dict[str, list[tuple[str, str]]],
    excerpts: dict[str, str] | None = None,
) -> int:
    """Draft one `code_path` lesson per file in `found` (path -> distinctive (kind, value)).

    Code only, no LLM. A file that only gave code-read traits (favicon, certificate) gives none.
    Skips a file already proposed for this framework (any status), stops at the pending cap.
    Returns the number of drafts written (the caller commits)."""
    pending = await session.scalar(
        select(func.count())
        .select_from(Lesson)
        .where(Lesson.status == "draft", Lesson.kind == CODE_LESSON_KIND)
    )
    room = min(MAX_LESSONS_PER_ANALYSIS, MAX_PENDING_CODE_LESSONS - int(pending or 0))
    if room <= 0:
        return 0
    known = {
        (
            str((row.attributes or {}).get("framework", "")).lower(),
            (row.attributes or {}).get("path"),
        )
        for row in await session.scalars(select(Lesson).where(Lesson.kind == CODE_LESSON_KIND))
    }
    framework = repo.full_name
    rows: list[Lesson] = []
    for path, pairs in found.items():
        if len(rows) >= room:
            break
        kinds = sorted({k for k, _ in pairs} - CODE_READ_KINDS)[:MAX_KINDS]
        if (framework.lower(), path) in known or not _clean_path(path) or not kinds:
            continue
        values: list[tuple[str, str]] = []
        for kind, value in pairs:
            shown = clean_value(value) if kind not in NO_VALUE_KINDS else None
            if shown is not None and (kind, shown) not in values:
                values.append((kind, shown))
        values = values[:MAX_VALUES]
        excerpt = clean_excerpt((excerpts or {}).get(path))
        rows.append(
            Lesson(
                status="draft",
                kind=CODE_LESSON_KIND,
                title=f"{framework}: {path}"[:120],
                text=_lesson_text(framework, kinds, tuple(values), excerpt),
                run_id=run_id,
                attributes={
                    "framework": framework,
                    "path": path,
                    "kinds": kinds,
                    "found": [{"kind": k, "value": v} for k, v in values],
                    "excerpt": excerpt,
                    "commit": commit_sha,
                    "case_id": str(case_id),
                    "source": "code_analysis",
                },
            )
        )
    if not rows:
        return 0
    session.add_all(rows)
    await session.flush()
    for row in rows:
        await record_audit(
            session,
            category="lesson",
            action="propose",
            case_id=case_id,
            payload={"run_id": str(run_id), "lesson_id": str(row.id), "kind": row.kind},
        )
    return len(rows)
