"""`tia skills import` / `tia skills activate` (T2.11.a, spec §8.5, §9.7).

The analyst imports their own material (internal query libraries, hunting playbooks, documentation
exports) as pack references. Packs are trusted instructions and the store serves a pack whether
or not it is approved, so an import never lands in a loaded pack directly:

1. `stage_import` checks each file (text only, size, encoding, no symlink), drops any front
   matter the source carries (a file cannot declare itself reviewed), scans every section with
   the injection detector plus hidden-content checks (invisible/bidi Unicode, HTML comments and
   tags, remote images), and writes it under ``<local root>/.staging/<pack>/references/``. The
   store never loads ``.staging`` (no SKILL.md at its root, and a dot-name is not a pack name).
2. The analyst reviews the report and the diff against the live reference, may edit the staged
   file, then runs `activate` (analyst-only, like `tia skills approve`). Flagged content is
   refused unless the analyst accepts the flags explicitly; the pack then shows as `changed` or
   `unapproved` until `tia skills approve <pack>`.

Imported material lives in the git-ignored ``skills-local/`` root (analyst decision 2026-11-04:
it may be employer material and must never be committed). `--repo` activates into an existing
repo pack instead, for the analyst's own public notes.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from tia.skills.store import (
    MAX_FILE_BYTES,
    PACK_NAME_RE,
    REFERENCE_NAME_RE,
    chunk_markdown,
    estimate_tokens,
    split_front_matter,
)
from tia.trust.injection import is_injection_suspect

STAGING_DIR = ".staging"
ALLOWED_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".yaml", ".yml"})
MAX_FILES_PER_IMPORT = 50
# Invisible or direction-changing characters: text a reviewer cannot see but a model reads.
_HIDDEN_CHARS = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_HTML_RISK = re.compile(r"(?i)<!--|<\s*(script|iframe|object|embed|style|img|svg|form)\b")
_REMOTE_IMAGE = re.compile(r"(?i)!\[[^\]]*\]\(\s*<?(https?:)?//")


class ImportError_(ValueError):  # noqa: N801 - `ImportError` is a builtin
    """The import or activation is refused; the message is safe to print."""


@dataclass(frozen=True)
class Finding:
    kind: str  # injection | hidden-unicode | html | remote-image
    location: str  # reference#section or reference:L<line>

    def __str__(self) -> str:
        return f"{self.kind} at {self.location}"


@dataclass
class StagedReference:
    pack: str
    name: str
    path: Path
    source_name: str
    sha256: str
    sections: int
    tokens: int
    findings: list[Finding] = field(default_factory=list)
    replaces: str | None = None  # where the live reference with this name is
    diff: str = ""
    dropped_front_matter: bool = False


def _reference_name(stem: str) -> str:
    name = re.sub(r"[^a-z0-9_.-]+", "-", stem.lower()).strip("-._")[:128]
    if not REFERENCE_NAME_RE.match(name):
        raise ImportError_(f"cannot derive a reference name from {stem!r}")
    return name


def _check_pack(pack: str) -> None:
    if not PACK_NAME_RE.match(pack):
        raise ImportError_(f"invalid pack name {pack!r} (lowercase letters, digits and -)")


def _read_text(path: Path) -> str:
    if path.is_symlink():
        raise ImportError_(f"{path.name}: symlinks are refused")
    if not path.is_file():
        raise ImportError_(f"{path.name}: not a file")
    if path.suffix.lower() not in ALLOWED_SUFFIXES:
        raise ImportError_(
            f"{path.name}: only {', '.join(sorted(ALLOWED_SUFFIXES))} files are imported "
            "(convert PDF/HTML to text first)"
        )
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ImportError_(f"{path.name}: larger than {MAX_FILE_BYTES} bytes")
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise ImportError_(f"{path.name}: binary content")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ImportError_(f"{path.name}: not UTF-8 text") from None
    return text.replace("\r\n", "\n").replace("\r", "\n")


def scan(name: str, body: str, *, max_tokens: int) -> list[Finding]:
    """Everything a reviewer should look at before the text becomes trusted instructions."""
    findings = [
        Finding("injection", f"{name}#{chunk.chunk_id}")
        for chunk in chunk_markdown(body, max_tokens=max_tokens)
        if is_injection_suspect(chunk.text)
    ]
    for number, line in enumerate(body.splitlines(), start=1):
        hidden = _HIDDEN_CHARS.findall(line)
        if hidden:
            codes = ",".join(sorted({f"U+{ord(c):04X}" for c in hidden}))
            findings.append(Finding("hidden-unicode", f"{name}:L{number} ({codes})"))
        if _HTML_RISK.search(line):
            findings.append(Finding("html", f"{name}:L{number}"))
        if _REMOTE_IMAGE.search(line):
            findings.append(Finding("remote-image", f"{name}:L{number}"))
    return findings


def _body_of(path: Path, text: str) -> tuple[str, str, bool]:
    """(title, Markdown body, front matter dropped). YAML becomes a fenced block."""
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        fence = "~~~~" if "```" in text else "```"
        return path.stem, f"# {path.stem}\n\n{fence}yaml\n{text.rstrip()}\n{fence}\n", False
    meta, body = split_front_matter(text)
    dropped = bool(meta) or body is not text
    title = str(meta.get("title") or "") if meta else ""
    if not title:
        heading = next(
            (ln.lstrip("#").strip() for ln in body.splitlines() if ln.startswith("#")), ""
        )
        title = heading or path.stem
    return unicodedata.normalize("NFC", title)[:200], body.lstrip("\n"), dropped


def _front_matter(
    *, title: str, source_name: str, sha256: str, findings: list[Finding], today: date
) -> str:
    meta = {
        "title": title,
        "review_status": "draft",
        "hr": "HR-10",
        "imported_from": source_name,
        "imported_on": today.isoformat(),
        "source_sha256": sha256,
        "import_flags": [str(f) for f in findings],
    }
    return "---\n" + yaml.safe_dump(meta, sort_keys=False, allow_unicode=True) + "---\n\n"


def _read_reference(path: Path) -> tuple[dict[str, Any], str]:
    """Front matter + body, without the blank line `_front_matter` puts after the header (so a
    stage → activate round trip neither grows the file nor shifts the scan's line numbers)."""
    meta, body = split_front_matter(path.read_text(encoding="utf-8"))
    return meta, body.removeprefix("\n")


def _live_reference(roots: list[Path], pack: str, name: str) -> Path | None:
    for root in roots:
        for suffix in (".md", ".yaml", ".yml"):
            candidate = root / pack / "references" / f"{name}{suffix}"
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
    return None


def _inside(path: Path, root: Path) -> Path:
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ImportError_("path escapes the skills root")
    return resolved


def stage_import(
    files: list[Path],
    *,
    pack: str,
    local_root: Path,
    live_roots: list[Path],
    max_tokens: int,
    today: date | None = None,
) -> list[StagedReference]:
    """Check, scan and stage `files` as references of `pack`. Nothing is loaded or activated."""
    _check_pack(pack)
    if not files:
        raise ImportError_("no file to import")
    if len(files) > MAX_FILES_PER_IMPORT:
        raise ImportError_(f"at most {MAX_FILES_PER_IMPORT} files per import")
    day = today or date.today()
    prepared: list[tuple[str, Path, str, str, str, bool]] = []
    names: set[str] = set()
    for path in files:  # check everything before writing anything
        text = _read_text(path)
        name = _reference_name(path.stem)
        if name in names:
            raise ImportError_(f"two files map to the reference name {name!r}")
        names.add(name)
        title, body, dropped = _body_of(path, text)
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        prepared.append((name, path, title, body, sha, dropped))

    staging = local_root / STAGING_DIR / pack / "references"
    staging.mkdir(parents=True, exist_ok=True)
    staged: list[StagedReference] = []
    for name, path, title, body, sha, dropped in prepared:
        findings = scan(name, body, max_tokens=max_tokens)
        target = _inside(staging / f"{name}.md", local_root)
        target.write_text(
            _front_matter(
                title=title, source_name=path.name, sha256=sha, findings=findings, today=day
            )
            + body,
            encoding="utf-8",
            newline="\n",
        )
        item = StagedReference(
            pack=pack,
            name=name,
            path=target,
            source_name=path.name,
            sha256=sha,
            sections=len(chunk_markdown(body, max_tokens=max_tokens)),
            tokens=estimate_tokens(body),
            findings=findings,
            dropped_front_matter=dropped,
        )
        live = _live_reference(live_roots, pack, name)
        if live is not None:
            _, old_body = _read_reference(live)
            item.replaces = live.as_posix()
            item.diff = "".join(
                difflib.unified_diff(
                    old_body.splitlines(keepends=True),
                    body.splitlines(keepends=True),
                    fromfile=f"live/{pack}/{name}",
                    tofile=f"staged/{pack}/{name}",
                )
            )
        staged.append(item)
    return staged


def list_staged(local_root: Path) -> list[tuple[str, str]]:
    """(pack, reference) pairs waiting in the staging area."""
    base = local_root / STAGING_DIR
    if not base.is_dir():
        return []
    return [
        (p.parent.parent.name, p.stem)
        for p in sorted(base.glob("*/references/*.md"))
        if p.is_file() and not p.is_symlink()
    ]


def activate(
    pack: str,
    *,
    local_root: Path,
    repo_root: Path,
    max_tokens: int,
    accept_flags: bool = False,
    into_repo: bool = False,
    description: str | None = None,
    today: date | None = None,
) -> list[Path]:
    """ANALYST ONLY: move the staged references of `pack` into a loaded pack.

    The staged files are re-scanned (the analyst may have edited them); any finding refuses the
    whole activation unless `accept_flags`. The pack's approval then reads `changed` or
    `unapproved` until `tia skills approve`."""
    _check_pack(pack)
    staging = local_root / STAGING_DIR / pack / "references"
    files = sorted(p for p in staging.glob("*.md") if p.is_file() and not p.is_symlink())
    if not files:
        raise ImportError_(f"nothing staged for {pack!r}; run `tia skills import` first")
    repo_pack = repo_root / pack
    if into_repo:
        if not (repo_pack / "SKILL.md").is_file():
            raise ImportError_(f"--repo needs an existing repo pack; skills/{pack} has none")
        target_pack = repo_pack
    else:
        if (repo_pack / "SKILL.md").is_file():
            # The repo root wins on name clashes, so a local copy would be silently ignored.
            raise ImportError_(
                f"{pack!r} is a repo pack: use --repo for your own public notes, or import "
                "into another pack name"
            )
        target_pack = local_root / pack

    day = today or date.today()
    pending: list[tuple[Path, str]] = []
    findings: list[Finding] = []
    for path in files:
        meta, body = _read_reference(path)
        found = scan(path.stem, body, max_tokens=max_tokens)
        findings += found
        meta.update(
            {
                "review_status": "reviewed",
                "reviewed_on": day.isoformat(),
                "import_flags": [str(f) for f in found],
            }
        )
        header = "---\n" + yaml.safe_dump(meta, sort_keys=False, allow_unicode=True) + "---\n\n"
        pending.append((path, header + body))
    if findings and not accept_flags:
        listed = "; ".join(str(f) for f in findings[:20])
        raise ImportError_(
            f"{len(findings)} finding(s) in the staged files ({listed}). Edit them out of the "
            "staged files, or pass --accept-flags after reading them"
        )

    if not (target_pack / "SKILL.md").is_file():
        if not description or not 10 <= len(description.strip()) <= 300:
            raise ImportError_("a new pack needs --description (10 to 300 characters)")
        target_pack.mkdir(parents=True, exist_ok=True)
        skill_meta = {
            "name": pack,
            "description": " ".join(description.split()),
            "review_status": "draft",
            "hr": "HR-10",
            "sources": ["imported with tia skills import"],
            "verified_on": day.isoformat(),
        }
        (target_pack / "SKILL.md").write_text(
            "---\n"
            + yaml.safe_dump(skill_meta, sort_keys=False, allow_unicode=True)
            + f"---\n\n# {pack}\n\nImported material; see the references below.\n",
            encoding="utf-8",
            newline="\n",
        )
    references = target_pack / "references"
    references.mkdir(exist_ok=True)
    activated: list[Path] = []
    for path, content in pending:
        target = _inside(references / path.name, target_pack)
        target.write_text(content, encoding="utf-8", newline="\n")
        path.unlink()
        activated.append(target)
    for empty in (staging, staging.parent):
        if empty.is_dir() and not any(empty.iterdir()):
            empty.rmdir()
    return activated
