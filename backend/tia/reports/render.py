"""Report rendering (spec §8.6, HR-15): sandboxed Jinja2 templates → Markdown.

Templates live in `templates/reports/<id>.md.j2` and are analyst-editable, so they are treated as
semi-trusted: they run in Jinja2's `ImmutableSandboxedEnvironment` (no attribute access to
internals, no mutation of the context), with `StrictUndefined` so a typo fails loudly instead of
printing nothing. The context is plain data (dicts, lists, strings, numbers): no ORM object and
no callable reaches a template. Every third-party or LLM string must go through the `md`,
`defang` or `prose` filter (`tia.reports.safety`); the shipped templates do.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jinja2 import BaseLoader, StrictUndefined, TemplateNotFound
from jinja2.environment import Environment
from jinja2.sandbox import ImmutableSandboxedEnvironment

from tia.reports.safety import defang, md, prose

TEMPLATE_SUFFIX = ".md.j2"
MAX_TEMPLATE_BYTES = 64 * 1024
MAX_OUTPUT_CHARS = 2_000_000
_ID = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


class ReportError(ValueError):
    """Unknown or invalid template, or a template that failed to render."""


class _TemplateDir(BaseLoader):
    """Loads `<id>.md.j2` from one directory only: no subpaths, no links, size-capped."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def get_source(
        self, environment: Environment, template: str
    ) -> tuple[str, str | None, Callable[[], bool] | None]:
        name = template.removesuffix(TEMPLATE_SUFFIX)
        if not _ID.match(name):
            raise TemplateNotFound(template)
        path = self.root / f"{name}{TEMPLATE_SUFFIX}"
        if not path.is_file() or path.is_symlink() or path.resolve().parent != self.root:
            raise TemplateNotFound(template)
        data = path.read_bytes()
        if len(data) > MAX_TEMPLATE_BYTES:
            raise ReportError(f"template {name} exceeds {MAX_TEMPLATE_BYTES} bytes")
        mtime = path.stat().st_mtime
        source = data.decode("utf-8").replace("\r\n", "\n")
        return source, None, lambda: path.exists() and path.stat().st_mtime == mtime

    def list_templates(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            p.name
            for p in self.root.iterdir()
            if p.name.endswith(TEMPLATE_SUFFIX)
            and not p.is_symlink()
            and _ID.match(p.name.removesuffix(TEMPLATE_SUFFIX))
        )


class ReportRenderer:
    def __init__(self, template_dir: Path) -> None:
        self._loader = _TemplateDir(template_dir)
        env = ImmutableSandboxedEnvironment(
            loader=self._loader,
            autoescape=False,  # Markdown, not HTML: escaping is done by the filters below
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
            keep_trailing_newline=True,
        )
        env.filters.update({"md": md, "defang": defang, "prose": prose})
        self._env = env

    def templates(self) -> list[str]:
        return [n.removesuffix(TEMPLATE_SUFFIX) for n in self._loader.list_templates()]

    def render(self, template_id: str, context: dict[str, Any]) -> str:
        if not _ID.match(template_id):
            raise ReportError("invalid template id")
        try:
            template = self._env.get_template(f"{template_id}{TEMPLATE_SUFFIX}")
            # Markdown, not HTML, in an ImmutableSandboxedEnvironment: the md/defang/prose filters
            # escape every untrusted value, and the UI never renders the result as HTML.
            # nosemgrep  (semgrep direct-use-of-jinja2: see the line above)
            output = template.render(context)
        except TemplateNotFound:
            raise ReportError(f"no template {template_id!r}") from None
        except ReportError:
            raise
        except Exception as exc:  # noqa: BLE001 - sandbox violations, undefined values, syntax
            message = f"template {template_id} failed: {type(exc).__name__}: {exc}"
            raise ReportError(message[:300]) from None
        if len(output) > MAX_OUTPUT_CHARS:
            raise ReportError(f"report exceeds {MAX_OUTPUT_CHARS} characters")
        return output
