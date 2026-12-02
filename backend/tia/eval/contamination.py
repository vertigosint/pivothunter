"""Which eval cases a run could answer from memory (code review F-021).

A case is *memorised* when a pack the run can read (any pack under `skills/`) holds one of its
answers: an expected or stretch value, or a distinctive trait of its frozen world (a hex value of
32+ characters: a JARM, a hash). Such a case measures knowledge retrieval, not generalisation,
so `eval/infra/gate.yaml` must list it under `memorised` and reports show it apart.

Code only, offline: reads the case files and the pack files, never a network or an LLM.
"""

from __future__ import annotations

import re
from pathlib import Path

from tia.eval.case import load_case

_HEX_TRAIT = re.compile(r"\b[0-9a-f]{32,}\b")
_PACK_SUFFIXES = (".md", ".yaml", ".yml", ".json")


def _pack_texts(skills_dir: Path) -> dict[str, str]:
    return {
        path.relative_to(skills_dir).as_posix(): path.read_text(
            encoding="utf-8", errors="replace"
        ).casefold()
        for path in sorted(skills_dir.rglob("*"))
        if path.is_file() and path.suffix in _PACK_SUFFIXES and path.name != "skills.lock.json"
    }


def case_answers(case_file: Path) -> set[str]:
    """The values that would give a case away: expected and stretch values, and the world's
    long hex traits."""
    case = load_case(case_file)
    answers = {e.value.casefold() for e in case.expected + case.stretch}
    answers |= set(_HEX_TRAIT.findall(case_file.read_text(encoding="utf-8").casefold()))
    return answers


def memorised_cases(cases_dir: Path, skills_dir: Path) -> dict[str, list[str]]:
    """case id -> the pack files (relative to `skills/`) that hold one of its answers."""
    texts = _pack_texts(skills_dir)
    found: dict[str, list[str]] = {}
    for case_file in sorted(cases_dir.glob("*.yaml")):
        answers = case_answers(case_file)
        files = sorted(name for name, text in texts.items() if any(a in text for a in answers))
        if files:
            found[load_case(case_file).id] = files
    return found
