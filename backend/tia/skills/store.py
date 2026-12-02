"""Expertise-pack store (spec §8.5, §9.7): implements the frozen ``SkillStore`` contract.

Packs are *trusted instructions*, so they are handled like code:
- loaded only from the configured skills directories, never written at runtime;
- names are validated, symlinks are refused and every path must stay inside its pack;
- every file is hashed at load time and served from that snapshot; ``verify()`` reports
  on-disk changes so the UI can ask the analyst to review them before ``reload()``;
- content is still screened by the injection detector (flags only, never blocks);
- with ``require_approval`` (production: the worker and the API, code review F-022, analyst
  2026-11-22), a pack is served only when its hash matches the analyst's lock
  (``skills.lock.json``, ``tia skills approve``): an unlocked or changed pack raises
  ``SkillNotApprovedError`` and the callers skip it with a ``skill_consulted`` event that says
  why. ``TIA_SKILLS_ALLOW_UNREVIEWED=true`` lifts it. Offline tools (``tia skills ...``) and the
  eval (it measures the packs in the repository at its commit) build the store without it;
- each pack has a data class (code review F-010, analyst decision 2026-11-17): the analyst's
  methodology packs, and every pack whose ``sources`` cite them, are ``analyst_methodology``
  (Mistral only, ``config/egress_policy.yaml``) unless the analyst marks the pack
  ``data_class: public_osint`` in its front matter after review. Every prompt builder that
  injects a pack declares that class (``FileSkillStore.is_methodology``).

Layout (same as Claude Code / Agent Skills): ``<root>/<pack>/SKILL.md`` with YAML front
matter, plus ``<root>/<pack>/references/*.md|yaml|yml``.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog
import yaml

from tia.trust.injection import is_injection_suspect

log = structlog.get_logger(__name__)

PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
REFERENCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
CHUNK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
REFERENCE_SUFFIXES = (".md", ".yaml", ".yml")
MAX_FILE_BYTES = 1024 * 1024
MAX_REFERENCES_PER_PACK = 200
MAX_SEARCH_TERMS = 10
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
_TERM_RE = re.compile(r"[a-z0-9][a-z0-9_.:/-]{1,63}")
# The analyst's own methodology (HR-11 notes, T2.19.d hunt lessons) and the source path that
# marks a pack derived from the notes.
METHODOLOGY_PACKS = frozenset({"analyst-notes", "c2-families"})
_NOTES_SOURCE = "skills/analyst-notes"
PUBLIC_OSINT = "public_osint"
ANALYST_METHODOLOGY = "analyst_methodology"
PACK_DATA_CLASSES = frozenset({PUBLIC_OSINT, ANALYST_METHODOLOGY})


class SkillError(Exception):
    """Base class for skill-store errors (messages are safe to show to the model)."""


class SkillNotFoundError(SkillError):
    pass


class SkillIntegrityError(SkillError):
    pass


class SkillNotApprovedError(SkillError):
    """The pack is not locked by the analyst, or changed since (code review F-022)."""

    def __init__(self, pack: str, state: str) -> None:
        self.pack = pack
        self.state = state  # "unapproved" | "changed"
        why = "changed since the analyst approved it" if state == "changed" else "not approved"
        super().__init__(f"pack {pack} is {why}; it is not used until `tia skills approve`")

    @property
    def message(self) -> str:
        """Plain-language reason for a run event."""
        why = (
            "changed since the analyst approved it"
            if self.state == "changed"
            else ("not approved by the analyst yet")
        )
        return f"Expertise pack {self.pack} not used: {why}"


def estimate_tokens(text: str) -> int:
    """Conservative provider-agnostic estimate (~4 chars/token); no tokenizer dependency."""
    return math.ceil(len(text) / 4)


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:100] or "section"


def split_front_matter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines(keepends=True)
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            meta = yaml.safe_load("".join(lines[1:i])) or {}
            return (meta if isinstance(meta, dict) else {}), "".join(lines[i + 1 :])
    return {}, text


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    title: str
    text: str

    @property
    def tokens(self) -> int:
        return estimate_tokens(self.text)


def chunk_markdown(body: str, *, max_tokens: int) -> list[Chunk]:
    """Split on headings (ignoring code fences); oversized sections split on paragraphs."""
    sections: list[tuple[str, list[str]]] = [("intro", [])]
    in_fence = False
    for line in body.splitlines(keepends=True):
        if _FENCE_RE.match(line):
            in_fence = not in_fence
        heading = None if in_fence else _HEADING_RE.match(line)
        if heading:
            sections.append((heading.group(2).strip("*_ `"), [line]))
        else:
            sections[-1][1].append(line)

    chunks: list[Chunk] = []
    seen: dict[str, int] = {}
    for title, lines in sections:
        text = "".join(lines).strip()
        if not text:
            continue
        base = _slugify(title)
        seen[base] = seen.get(base, 0) + 1
        chunk_id = base if seen[base] == 1 else f"{base}-{seen[base]}"
        parts = _split_oversized(text, max_tokens)
        for n, part in enumerate(parts, start=1):
            cid = chunk_id if len(parts) == 1 else f"{chunk_id}-p{n}"
            chunks.append(Chunk(chunk_id=cid, title=title, text=part))
    return chunks


def _split_oversized(text: str, max_tokens: int) -> list[str]:
    if estimate_tokens(text) <= max_tokens:
        return [text]
    limit = max_tokens * 4
    parts: list[str] = []
    current = ""
    for para in re.split(r"\n\s*\n", text):
        while len(para) > limit:  # a single giant paragraph: hard split
            if current:
                parts.append(current)
                current = ""
            parts.append(para[:limit])
            para = para[limit:]
        candidate = f"{current}\n\n{para}" if current else para
        if len(candidate) > limit and current:
            parts.append(current)
            current = para
        else:
            current = candidate
    if current:
        parts.append(current)
    return parts


@dataclass
class Reference:
    name: str
    path: Path
    sha256: str
    title: str
    chunks: list[Chunk]
    # `applies_when` front matter (T2.19.d): entity type -> exact values (casefolded) that make
    # this reference relevant to a case. Empty = never offered automatically.
    applies_when: dict[str, frozenset[str]] = field(default_factory=dict)


def _applies_when(raw: Any, where: str) -> dict[str, frozenset[str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise SkillError(f"{where}: applies_when must map entity types to value lists")
    out: dict[str, frozenset[str]] = {}
    for etype, values in raw.items():
        if not isinstance(etype, str) or not isinstance(values, list) or not values:
            raise SkillError(f"{where}: applies_when.{etype} must be a non-empty list")
        if not all(isinstance(v, str) and 0 < len(v) <= 256 for v in values):
            raise SkillError(f"{where}: applies_when.{etype} values must be short strings")
        out[etype] = frozenset(v.strip().casefold() for v in values)
    return out


def pack_data_class(name: str, meta: Mapping[str, Any]) -> str:
    """The pack's data class: explicit front matter first, else inherited from its sources."""
    explicit = meta.get("data_class")
    if explicit is not None:
        if explicit not in PACK_DATA_CLASSES:
            raise SkillError(f"pack {name}: data_class must be one of {sorted(PACK_DATA_CLASSES)}")
        return str(explicit)
    if name in METHODOLOGY_PACKS:
        return ANALYST_METHODOLOGY
    sources = meta.get("sources") or []
    if not isinstance(sources, list):
        sources = [sources]
    if any(str(src).strip().startswith(_NOTES_SOURCE) for src in sources):
        return ANALYST_METHODOLOGY
    return PUBLIC_OSINT


@dataclass
class Pack:
    name: str
    root: Path
    description: str
    review_status: str
    body_chunks: list[Chunk]
    references: dict[str, Reference]
    file_hashes: dict[str, str]
    injection_flags: list[str] = field(default_factory=list)
    data_class: str = ANALYST_METHODOLOGY  # the safe default; `load_pack` always sets it

    @property
    def integrity_hash(self) -> str:
        digest = hashlib.sha256()
        for rel in sorted(self.file_hashes):
            digest.update(f"{rel}\0{self.file_hashes[rel]}\n".encode())
        return f"sha256:{digest.hexdigest()}"


@dataclass(frozen=True)
class SkillConsultation:
    """What a consult/search returned; the engine turns it into a ``skill_consulted`` event."""

    pack: str
    action: str  # "consult" | "search"
    reference: str | None
    chunk_ids: tuple[str, ...]
    tokens: int
    truncated: bool
    pack_hash: str

    def as_event_data(self) -> dict[str, Any]:
        return {
            "pack": self.pack,
            "action": self.action,
            "reference": self.reference,
            "chunks": list(self.chunk_ids),
            "tokens": self.tokens,
            "truncated": self.truncated,
            "pack_hash": self.pack_hash,
        }


def skill_refused(exc: SkillNotApprovedError, reference: str | None) -> dict[str, Any]:
    """`skill_consulted` event data for a pack the lock kept out of a prompt (F-022)."""
    return {
        "pack": exc.pack,
        "reference": reference,
        "refused": exc.state,
        "message": exc.message,
    }


def _read_safely(path: Path, pack_root: Path) -> bytes:
    if path.is_symlink():
        raise SkillError(f"symlinks are not allowed in packs: {path.name}")
    resolved = path.resolve()
    if not resolved.is_relative_to(pack_root):
        raise SkillError(f"path escapes its pack: {path.name}")
    size = resolved.stat().st_size
    if size > MAX_FILE_BYTES:
        raise SkillError(f"{path.name} exceeds {MAX_FILE_BYTES} bytes")
    return resolved.read_bytes()


def load_pack(pack_dir: Path, *, max_tokens: int) -> Pack:
    name = pack_dir.name
    if not PACK_NAME_RE.match(name):
        raise SkillError(f"invalid pack name {name!r}")
    if pack_dir.is_symlink():
        raise SkillError(f"pack {name} is a symlink")
    root = pack_dir.resolve()
    skill_raw = _read_safely(pack_dir / "SKILL.md", root)
    file_hashes = {"SKILL.md": hashlib.sha256(skill_raw).hexdigest()}
    meta, body = split_front_matter(skill_raw.decode("utf-8"))
    if meta.get("name") not in (None, name):
        raise SkillError(f"pack {name}: front matter name {meta.get('name')!r} != directory")

    references: dict[str, Reference] = {}
    ref_dir = pack_dir / "references"
    if ref_dir.exists():
        if ref_dir.is_symlink():
            raise SkillError(f"pack {name}: references/ is a symlink")
        files = sorted(p for p in ref_dir.iterdir() if p.suffix in REFERENCE_SUFFIXES)
        if len(files) > MAX_REFERENCES_PER_PACK:
            raise SkillError(f"pack {name}: more than {MAX_REFERENCES_PER_PACK} references")
        for path in files:
            ref_name = path.stem
            if not REFERENCE_NAME_RE.match(ref_name) or not path.is_file():
                log.warning("skills.reference_skipped", pack=name, file=path.name)
                continue
            raw = _read_safely(path, root)
            sha = hashlib.sha256(raw).hexdigest()
            file_hashes[f"references/{path.name}"] = sha
            ref_meta, ref_body = split_front_matter(raw.decode("utf-8"))
            chunks = chunk_markdown(ref_body, max_tokens=max_tokens)
            title = str(ref_meta.get("title") or (chunks[0].title if chunks else ref_name))
            references[ref_name] = Reference(
                ref_name,
                path,
                sha,
                title,
                chunks,
                _applies_when(ref_meta.get("applies_when"), f"{name}/{path.name}"),
            )

    pack = Pack(
        name=name,
        root=root,
        description=str(meta.get("description") or "").strip(),
        review_status=str(meta.get("review_status") or "unknown"),
        body_chunks=chunk_markdown(body, max_tokens=max_tokens),
        references=references,
        file_hashes=file_hashes,
        data_class=pack_data_class(name, meta),
    )
    for chunk in pack.body_chunks:
        if is_injection_suspect(chunk.text):
            pack.injection_flags.append(f"SKILL.md#{chunk.chunk_id}")
    for ref in references.values():
        for chunk in ref.chunks:
            if is_injection_suspect(chunk.text):
                pack.injection_flags.append(f"{ref.name}#{chunk.chunk_id}")
    if pack.injection_flags:
        log.warning("skills.injection_flagged", pack=name, locations=pack.injection_flags)
    return pack


LOCK_FILE_NAME = "skills.lock.json"


def read_lock(root: Path) -> dict[str, str]:
    """Analyst-approved pack hashes (``tia skills approve``); missing file = nothing approved."""
    path = root / LOCK_FILE_NAME
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SkillError(f"{LOCK_FILE_NAME} must be a JSON object")
    return {str(k): str(v) for k, v in data.items()}


def write_lock(root: Path, approvals: dict[str, str]) -> None:
    path = root / LOCK_FILE_NAME
    content = json.dumps(dict(sorted(approvals.items())), indent=2) + "\n"
    path.write_text(content, encoding="utf-8", newline="\n")


class FileSkillStore:
    """``SkillStore`` over local directories. Not thread-safe; one instance per worker."""

    def __init__(
        self,
        roots: Iterable[Path | str],
        *,
        max_tokens_per_load: int = 2000,
        max_search_results: int = 5,
        on_consult: Callable[[SkillConsultation], None] | None = None,
        require_approval: bool = False,
    ) -> None:
        self._roots = [Path(r) for r in roots]
        self.require_approval = require_approval
        self._max_tokens = max_tokens_per_load
        self._max_results = max_search_results
        self._on_consult = on_consult
        self._packs: dict[str, Pack] = {}
        self.load_errors: dict[str, str] = {}
        self.reload()

    # --- loading & integrity ------------------------------------------------------------

    def reload(self) -> None:
        packs: dict[str, Pack] = {}
        errors: dict[str, str] = {}
        for root in self._roots:
            if not root.is_dir():
                continue
            for pack_dir in sorted(p for p in root.iterdir() if p.is_dir()):
                if not (pack_dir / "SKILL.md").exists():
                    continue
                if pack_dir.name in packs:
                    # Earlier roots (the repo) win: a user dir cannot shadow a shipped pack.
                    errors[f"{root}/{pack_dir.name}"] = "duplicate pack name; ignored"
                    continue
                try:
                    packs[pack_dir.name] = load_pack(pack_dir, max_tokens=self._max_tokens)
                except (SkillError, OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                    errors[f"{root}/{pack_dir.name}"] = str(exc)
                    log.warning("skills.pack_rejected", pack=pack_dir.name, error=str(exc))
        self._packs = packs
        self.load_errors = errors

    def integrity_hash(self, pack: str) -> str:
        return self._pack(pack).integrity_hash

    def is_methodology(self, pack: str) -> bool:
        """True when text from this pack makes a call `analyst_methodology` (F-010). An unknown
        pack counts as methodology: the safe answer when nothing says otherwise."""
        try:
            return self._pack(pack).data_class == ANALYST_METHODOLOGY
        except SkillError:
            return True

    def verify(self, pack: str) -> list[str]:
        """Files whose on-disk content differs from the loaded snapshot (added/removed too)."""
        loaded = self._pack(pack)
        try:
            current = load_pack(loaded.root, max_tokens=self._max_tokens).file_hashes
        except (SkillError, OSError, UnicodeDecodeError, yaml.YAMLError):
            return ["<pack no longer loadable>"]
        names = set(current) | set(loaded.file_hashes)
        return sorted(n for n in names if current.get(n) != loaded.file_hashes.get(n))

    def approve(self, pack: str) -> str:
        """ANALYST ONLY (``tia skills approve``): record the loaded hash in the pack root's lock."""
        p = self._pack(pack)
        approvals = read_lock(p.root.parent)
        approvals[p.name] = p.integrity_hash
        write_lock(p.root.parent, approvals)
        return p.integrity_hash

    def approval_state(self, pack: str) -> str:
        """``approved`` (hash matches the analyst lock), ``changed`` or ``unapproved``."""
        p = self._pack(pack)
        approved = read_lock(p.root.parent).get(p.name)
        if approved is None:
            return "unapproved"
        return "approved" if approved == p.integrity_hash else "changed"

    def servable(self, pack: str) -> bool:
        """True when the pack exists and may reach a prompt (F-022)."""
        try:
            self._served(pack)
        except SkillError:
            return False
        return True

    # --- read API (frozen contract) -------------------------------------------------------

    def index(self) -> list[dict[str, str]]:
        """Name + one-line description per pack, for task system prompts (spec §8.5)."""
        return [
            {
                "name": p.name,
                "description": p.description,
                "review_status": p.review_status,
                "approval": self.approval_state(p.name),
            }
            for p in sorted(self._packs.values(), key=lambda p: p.name)
        ]

    async def consult(self, pack: str, reference: str | None = None) -> str:
        p = self._served(pack)
        if reference is None:
            chunks, label = p.body_chunks, "SKILL.md"
            footer = self._reference_listing(p)
        else:
            ref_name, _, chunk_id = reference.partition("#")
            ref = self._reference(p, ref_name)
            label = ref_name
            if chunk_id:
                if not CHUNK_ID_RE.match(chunk_id):
                    raise SkillNotFoundError("invalid section id")
                chunks = [c for c in ref.chunks if c.chunk_id == chunk_id]
                if not chunks:
                    raise SkillNotFoundError(f"no section {chunk_id!r} in {ref_name}")
            else:
                chunks = ref.chunks
            footer = ""
        text, used, truncated = self._fit(chunks, label)
        if footer:
            text = f"{text}\n\n{footer}"
        self._emit(p, "consult", reference, used, estimate_tokens(text), truncated)
        return text

    async def search(self, pack: str, query: str) -> list[str]:
        p = self._served(pack)
        terms = list(dict.fromkeys(_TERM_RE.findall(query.lower())))[:MAX_SEARCH_TERMS]
        if not terms:
            return []
        scored: list[tuple[int, str, str]] = []
        for ref in p.references.values():
            for chunk in ref.chunks:
                body = chunk.text.lower()
                title = chunk.title.lower()
                score = sum(body.count(t) + 3 * title.count(t) for t in terms)
                if score:
                    scored.append((score, f"{ref.name}#{chunk.chunk_id}", chunk.title))
        scored.sort(key=lambda s: (-s[0], s[1]))
        hits = scored[: self._max_results]
        results = [f"{addr}: {title}" for _, addr, title in hits]
        self._emit(
            p, "search", None, [a for _, a, _ in hits], estimate_tokens("\n".join(results)), False
        )
        return results

    # --- whole-reference access (offline tools such as `tia skills distill`) ----------------

    def triggered_references(
        self, packs: Iterable[str], present: Mapping[str, set[str]]
    ) -> list[tuple[str, str]]:
        """(pack, reference) pairs whose `applies_when` matches a value the case holds.
        `present` maps entity type -> casefolded values. Unknown packs are skipped."""
        hits = []
        for name in packs:
            pack = self._packs.get(name)
            if pack is None or not self.servable(name):
                continue
            for ref in pack.references.values():
                if any(present.get(t, set()) & values for t, values in ref.applies_when.items()):
                    hits.append((name, ref.name))
        return hits

    def trigger_types(self, packs: Iterable[str]) -> set[str]:
        """Entity types any reference of these packs can be triggered by."""
        return {
            t
            for name in packs
            if (pack := self._packs.get(name)) is not None and self.servable(name)
            for ref in pack.references.values()
            for t in ref.applies_when
        }

    def pack_root(self, pack: str) -> Path:
        return self._pack(pack).root

    def core_text(self, pack: str) -> str:
        """The whole SKILL.md body (core rules) from the loaded snapshot."""
        return "\n\n".join(c.text for c in self._served(pack).body_chunks)

    def references(self, pack: str) -> list[str]:
        return sorted(self._served(pack).references)

    def sections(self, pack: str, reference: str) -> list[Chunk]:
        """Every section of a reference from the loaded snapshot, not cut to the token budget
        (`consult` is for prompts; this is for tools that need the whole text and its ids)."""
        return list(self._reference(self._served(pack), reference).chunks)

    # --- helpers --------------------------------------------------------------------------

    def _pack(self, pack: str) -> Pack:
        if not PACK_NAME_RE.match(pack) or pack not in self._packs:
            raise SkillNotFoundError(f"unknown pack {pack!r}; available: {sorted(self._packs)}")
        return self._packs[pack]

    def _served(self, pack: str) -> Pack:
        """The pack, when its content may be served (F-022): locked and unchanged, or the
        store was built without `require_approval`."""
        p = self._pack(pack)
        if self.require_approval:
            state = self.approval_state(p.name)
            if state != "approved":
                log.warning("skills.pack_not_served", pack=p.name, state=state)
                raise SkillNotApprovedError(p.name, state)
        return p

    @staticmethod
    def _reference(pack: Pack, name: str) -> Reference:
        if not REFERENCE_NAME_RE.match(name) or name not in pack.references:
            raise SkillNotFoundError(
                f"unknown reference {name!r} in {pack.name}; available: {sorted(pack.references)}"
            )
        return pack.references[name]

    def _fit(self, chunks: list[Chunk], label: str) -> tuple[str, list[str], bool]:
        budget = self._max_tokens
        parts: list[str] = []
        used: list[str] = []
        for chunk in chunks:
            if used and estimate_tokens("\n\n".join([*parts, chunk.text])) > budget:
                break
            parts.append(chunk.text)
            used.append(chunk.chunk_id)
        remaining = [c.chunk_id for c in chunks if c.chunk_id not in used]
        text = "\n\n".join(parts)
        if remaining:
            shown = ", ".join(f"{label}#{cid}" for cid in remaining[:20])
            more = f" (+{len(remaining) - 20} more)" if len(remaining) > 20 else ""
            text += f"\n\n[Truncated to the token budget. Remaining sections: {shown}{more}]"
        return text, used, bool(remaining)

    @staticmethod
    def _reference_listing(pack: Pack) -> str:
        if not pack.references:
            return ""
        lines = [
            f"- {r.name}: {r.title} ({len(r.chunks)} sections)" for r in pack.references.values()
        ]
        return "References (consult with the reference name, or name#section):\n" + "\n".join(lines)

    def _emit(
        self,
        pack: Pack,
        action: str,
        reference: str | None,
        chunk_ids: list[str],
        tokens: int,
        truncated: bool,
    ) -> None:
        consultation = SkillConsultation(
            pack=pack.name,
            action=action,
            reference=reference,
            chunk_ids=tuple(chunk_ids),
            tokens=tokens,
            truncated=truncated,
            pack_hash=pack.integrity_hash,
        )
        log.info("skills.consulted", **consultation.as_event_data())
        if self._on_consult is not None:
            self._on_consult(consultation)
