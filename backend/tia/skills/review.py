"""Find reviewable content still in ``review_status: draft`` (docs/HUMAN_REVIEW.md conventions).

Expertise packs are the exception: their review record is the analyst's approval lock
(``skills/skills.lock.json``), because generated packs (e.g. ``pivot-atlas``) are rewritten on
every sync. A file inside a pack whose current hash is approved is therefore not listed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from tia.skills.store import FileSkillStore, split_front_matter

REVIEWABLE_DIRS = ("skills", "prompts", "templates", "catalog", "config", "proposals")
REVIEWABLE_SUFFIXES = (".md", ".yaml", ".yml", ".j2")


@dataclass(frozen=True)
class ReviewItem:
    path: str
    review_status: str
    hr: str | None


def _approved_packs(skills_root: Path) -> set[str]:
    if not skills_root.is_dir():
        return set()
    store = FileSkillStore([skills_root])
    return {p["name"] for p in store.index() if p["approval"] == "approved"}


def find_review_items(repo_root: Path, *, status: str = "draft") -> list[ReviewItem]:
    approved_packs = _approved_packs(repo_root / "skills")
    items: list[ReviewItem] = []
    for top in REVIEWABLE_DIRS:
        base = repo_root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.suffix not in REVIEWABLE_SUFFIXES or not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(repo_root)
            if top == "skills" and len(rel.parts) > 2 and rel.parts[1] in approved_packs:
                continue
            try:
                meta, _ = split_front_matter(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                continue
            if str(meta.get("review_status", "")).strip() == status:
                hr = meta.get("hr")
                items.append(
                    ReviewItem(
                        path=rel.as_posix(),
                        review_status=status,
                        hr=str(hr) if hr else None,
                    )
                )
    return items
