"""Versioned prompt loader (spec §5.2): `prompts/<task>/vN.md`, trusted files only."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from string import Template

_TASK_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_VERSION_RE = re.compile(r"^v([1-9][0-9]{0,3})\.md$")
MAX_PROMPT_BYTES = 64 * 1024


class PromptError(ValueError):
    pass


@dataclass(frozen=True)
class Prompt:
    task: str
    version: int
    text: str
    sha256: str

    @property
    def ref(self) -> str:
        return f"{self.task}@v{self.version}"

    def render(self, values: Mapping[str, str] | None = None) -> str:
        """Fill `$name` placeholders. Values must already be digested/spotlighted (tia.trust)."""
        try:
            return Template(self.text).substitute(values or {})
        except (KeyError, ValueError) as exc:
            raise PromptError(f"{self.ref}: missing or invalid placeholder {exc}") from None


class PromptLoader:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def versions(self, task: str) -> list[int]:
        directory = self._task_dir(task)
        if not directory.is_dir():
            return []
        found = [_VERSION_RE.match(p.name) for p in directory.iterdir()]
        return sorted(int(m.group(1)) for m in found if m)

    def load(self, task: str, version: int | None = None) -> Prompt:
        versions = self.versions(task)
        if not versions:
            raise PromptError(f"no prompt for task {task!r} under {self.root}")
        chosen = versions[-1] if version is None else version
        if chosen not in versions:
            raise PromptError(f"{task}@v{chosen} does not exist (have {versions})")
        path = self._task_dir(task) / f"v{chosen}.md"
        if path.is_symlink() or not path.resolve().is_relative_to(self.root):
            raise PromptError(f"{task}@v{chosen}: refusing a link outside the prompts directory")
        data = path.read_bytes()
        if len(data) > MAX_PROMPT_BYTES:
            raise PromptError(f"{task}@v{chosen} exceeds {MAX_PROMPT_BYTES} bytes")
        text = data.decode("utf-8").replace("\r\n", "\n")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return Prompt(task=task, version=chosen, text=text, sha256=digest)

    def _task_dir(self, task: str) -> Path:
        if not _TASK_RE.match(task):
            raise PromptError(f"invalid task name {task!r}")
        return self.root / task
