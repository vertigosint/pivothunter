"""Approved lessons, served like a pack (T2.17.f, ADR-0005 decision 7).

The `lessons` pack exists only for the agent tools: `consult_skill` and `search_skill` reach it
under that name, with the same arguments, and the result is spotlighted as DATA like any pack.
Only rows the analyst approved are read, so a draft cannot reach a prompt. They live in Postgres
rather than on disk because a worker cannot write the repo, and a lesson is not for git.
`tia.engine.memory` writes the drafts.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from tia.db.models import Lesson
from tia.skills.tools import ConsultSkillArgs, SearchSkillArgs
from tia.trust.injection import is_injection_suspect

LESSONS_PACK = "lessons"
# The agents' lessons (`tia.engine.memory`). Code-analysis lessons (`code_path`, T1.32.g) share
# the table and the admin review, but hold a third-party path: they only ever reach the
# quarantined file triage (`tia.codeanalysis.context`), never the planner or `run_memory`.
AGENT_LESSON_KINDS = ("noise", "reflex")
CODE_LESSON_KIND = "code_path"
MAX_SERVED = 200
MAX_HITS = 5
_TERM = re.compile(r"[a-z0-9_]{2,}")


@dataclass(frozen=True)
class ServedLesson:
    ref: str
    kind: str
    title: str
    text: str

    def line(self) -> str:
        return f"{self.ref}: [{self.kind}] {self.title}"


async def approved_lessons(session_factory: Any) -> tuple[ServedLesson, ...]:
    """Newest first. Checked again here: a pack's flags are computed when it is loaded too."""
    async with session_factory() as session:
        rows = await session.scalars(
            select(Lesson)
            .where(Lesson.status == "approved", Lesson.kind.in_(AGENT_LESSON_KINDS))
            .order_by(Lesson.created_at.desc(), Lesson.id)
            .limit(MAX_SERVED)
        )
        return tuple(
            ServedLesson(f"lesson-{str(row.id)[:8]}", row.kind, row.title, row.text)
            for row in rows
            if not is_injection_suspect(f"{row.title}\n{row.text}")
        )


def lessons_index_line(lessons: Sequence[ServedLesson]) -> str:
    return (
        f"- {LESSONS_PACK}: {len(lessons)} lesson(s) from past investigations, approved by the "
        "analyst (which pivots were noise, which reflexes paid off). Search before you plan."
    )


def run_lesson_tool(lessons: Sequence[ServedLesson], name: str, arguments: dict[str, Any]) -> str:
    """Same tools, same arguments as a pack. Bad arguments raise `ValidationError`, which the
    caller turns into the usual error text."""
    if name == "search_skill":
        terms = set(_TERM.findall(SearchSkillArgs.model_validate(arguments).query.lower()))
        scored = []
        for lesson in lessons:
            words = _TERM.findall(f"{lesson.title} {lesson.text}".lower())
            score = sum(word in terms for word in words)
            if score:
                scored.append((score, lesson.ref, lesson))
        scored.sort(key=lambda hit: (-hit[0], hit[1]))
        return "\n".join(hit[2].line() for hit in scored[:MAX_HITS]) or "No matches."
    reference = ConsultSkillArgs.model_validate(arguments).reference
    if reference is None:
        return "\n".join(lesson.line() for lesson in lessons)
    for lesson in lessons:
        if lesson.ref == reference:
            return f"{lesson.title}\n\n{lesson.text}"
    return "Error: unknown reference."
