"""Import Pivot Atlas (https://gopivot.ing) as the local ``pivot-atlas`` expertise pack.

Upstream: https://github.com/korniko98/pivot-atlas (MkDocs Material, default branch ``main``),
maintained by Amitai Cohen. The analyst confirmed on 2026-10-30 that TIA may reuse its text;
attribution and upstream links are kept in every generated file.

Never fetched at runtime (spec §9.7): ``tia skills sync pivot-atlas`` (or the weekly CI job)
pins a commit, rebuilds ``skills/pivot-atlas/`` deterministically, and the pack's hash then no
longer matches ``skills.lock.json`` until the analyst reviews the diff and re-approves it.

The tarball is read in memory only; members are filtered by name and type, never extracted,
so archive path traversal or symlink tricks cannot touch the filesystem.
"""

from __future__ import annotations

import io
import re
import shutil
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import httpx

UPSTREAM_REPO = "korniko98/pivot-atlas"
SITE_URL = "https://gopivot.ing"
COMMIT_API = f"https://api.github.com/repos/{UPSTREAM_REPO}/commits/HEAD"
TARBALL_URL = f"https://codeload.github.com/{UPSTREAM_REPO}/tar.gz/{{sha}}"
PACK_NAME = "pivot-atlas"
MAX_TARBALL_BYTES = 10 * 1024 * 1024
MAX_PAGE_BYTES = 512 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# Upstream docs path (relative to the repo root) -> reference name in the pack.
PAGES: dict[str, str] = {
    "docs/index.md": "about",
    "docs/artifacts/index.md": "artifacts",
    "docs/artifacts/domain.md": "domain",
    "docs/artifacts/ip-address.md": "ip-address",
    "docs/artifacts/tls-certificate.md": "tls-certificate",
    "docs/artifacts/sample.md": "sample",
    "docs/artifacts/user-agent.md": "user-agent",
    "docs/artifacts/github-user.md": "github-user",
    "docs/fingerprints/index.md": "fingerprints",
    "docs/impact/index.md": "impact",
    "docs/map/index.md": "map",
    "docs/tips/index.md": "tips",
    "docs/tools/index.md": "tools",
}
GLOSSARY_PATH = "includes/abbreviations.md"


class PivotAtlasError(RuntimeError):
    pass


@dataclass(frozen=True)
class UpstreamSnapshot:
    commit: str
    commit_date: str
    files: dict[str, str]  # repo-relative path -> text


# --- fetch --------------------------------------------------------------------------------


def resolve_head(client: httpx.Client) -> tuple[str, str]:
    response = client.get(COMMIT_API, headers={"Accept": "application/vnd.github+json"})
    response.raise_for_status()
    data = response.json()
    sha = str(data.get("sha", ""))
    if not _SHA_RE.match(sha):
        raise PivotAtlasError("GitHub returned an invalid commit SHA")
    date = str(data.get("commit", {}).get("committer", {}).get("date", ""))[:20]
    return sha, date


def read_tarball(raw: bytes) -> dict[str, str]:
    """Wanted Markdown files from a GitHub tarball, read in memory (never extracted)."""
    wanted = set(PAGES) | {GLOSSARY_PATH}
    files: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive.getmembers():
            parts = PurePosixPath(member.name).parts
            if len(parts) < 2 or member.name.startswith("/") or ".." in parts:
                continue
            rel = "/".join(parts[1:])  # drop GitHub's "<repo>-<sha>/" prefix
            if rel not in wanted or not member.isfile() or member.size > MAX_PAGE_BYTES:
                continue
            extracted = archive.extractfile(member)
            if extracted is not None:
                files[rel] = extracted.read().decode("utf-8")
    missing = sorted(set(PAGES) - set(files))
    if missing:
        raise PivotAtlasError(f"upstream layout changed; missing: {', '.join(missing)}")
    return files


def fetch_snapshot(client: httpx.Client, ref: str | None = None) -> UpstreamSnapshot:
    if ref is not None and not _SHA_RE.match(ref):
        raise PivotAtlasError("ref must be a full 40-character commit SHA")
    sha, date = (ref, "") if ref else resolve_head(client)
    chunks: list[bytes] = []
    size = 0
    with client.stream("GET", TARBALL_URL.format(sha=sha)) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > MAX_TARBALL_BYTES:
                raise PivotAtlasError("upstream tarball exceeds size cap")
            chunks.append(chunk)
    return UpstreamSnapshot(commit=sha, commit_date=date, files=read_tarball(b"".join(chunks)))


# --- convert ------------------------------------------------------------------------------

_ICON_RE = re.compile(r":(?:material|octicons|fontawesome|simple)-[a-z0-9-]+:")
_ATTR_LIST_RE = re.compile(r"\{\s*[.#][^}\n]*\}")
_HTML_TAG_RE = re.compile(r"</?(?:div|span|br|p)\b[^>]*>", re.IGNORECASE)
_ADMONITION_RE = re.compile(r'^(\s*)(?:!!!|\?\?\?\+?)\s*([a-z]+)?\s*(?:"([^"]*)")?\s*$')
_TAB_RE = re.compile(r'^(\s*)===\s*"([^"]*)"\s*$')
_HEADING_RE = re.compile(r"^(#{1,6})\s*(.*?)\s*$")
_SITE_LINK_RE = re.compile(r"\]\((/[^)\s]*)\)")
_FRONT_MATTER_RE = re.compile(r"\A---\n.*?\n---\n", re.DOTALL)


def convert_page(text: str) -> str:
    """MkDocs Material page -> plain Markdown an LLM reads cheaply (text itself unchanged)."""
    text = _FRONT_MATTER_RE.sub("", text.replace("\r\n", "\n"))
    out: list[str] = []
    for line in text.split("\n"):
        line = _HTML_TAG_RE.sub("", _ATTR_LIST_RE.sub("", _ICON_RE.sub("", line)))
        line = line.expandtabs(4).rstrip()
        if m := _ADMONITION_RE.match(line):
            label = m.group(3) or (m.group(2) or "Note").capitalize()
            line = f"{m.group(1)}**{label}:**"
        elif m := _TAB_RE.match(line):
            line = f"{m.group(1)}- {m.group(2)}:"
        elif m := _HEADING_RE.match(line):
            if m.group(2):
                line = f"{m.group(1)} {m.group(2).lstrip(': ')}"
        line = _SITE_LINK_RE.sub(lambda mm: f"]({SITE_URL}{mm.group(1)})", line)
        if line.strip() == "-":  # empty grid-card bullet once icons are stripped
            continue
        out.append(line)
    converted = re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
    return converted + "\n"


def convert_glossary(text: str) -> str:
    entries = re.findall(r"^\*\[([^\]]+)\]:\s*(.+)$", text, re.MULTILINE)
    lines = ["# Glossary", ""] + [
        f"- **{term}**: {definition.strip()}" for term, definition in entries
    ]
    return "\n".join(lines) + "\n"


def _title(text: str, fallback: str) -> str:
    match = re.search(r"^title:\s*(.+)$", text, re.MULTILINE)
    return match.group(1).strip().strip("\"'") if match else fallback


def _front_matter(title: str, upstream_path: str, snapshot: UpstreamSnapshot) -> str:
    source = f"https://github.com/{UPSTREAM_REPO}/blob/{snapshot.commit}/{upstream_path}"
    return (
        "---\n"
        f'title: "{title}"\n'
        "author: Amitai Cohen (Pivot Atlas)\n"
        "trust: third-party  # imported; reviewed by the analyst via `tia skills approve`\n"
        "hr: HR-10\n"
        f'sources: ["{SITE_URL}", "{source}"]\n'
        f"upstream_commit: {snapshot.commit}\n"
        "---\n\n"
    )


def build_pack(snapshot: UpstreamSnapshot) -> dict[str, str]:
    """Relative path in the pack -> file content. Deterministic for a given commit."""
    files: dict[str, str] = {}
    listing: list[str] = []
    for upstream_path, ref in PAGES.items():
        raw = snapshot.files[upstream_path]
        title = _title(raw, ref.replace("-", " ").title())
        body = convert_page(raw)
        files[f"references/{ref}.md"] = _front_matter(title, upstream_path, snapshot) + body
        listing.append(f"| `{ref}` | {title} |")
    if GLOSSARY_PATH in snapshot.files:
        files["references/glossary.md"] = _front_matter(
            "Glossary", GLOSSARY_PATH, snapshot
        ) + convert_glossary(snapshot.files[GLOSSARY_PATH])
        listing.append("| `glossary` | Abbreviations (ASN, JARM, JA4+, HHHash, pDNS, …) |")

    files["SKILL.md"] = (
        "---\n"
        f"name: {PACK_NAME}\n"
        "description: Pivot Atlas (gopivot.ing) handbook - which pivots exist from each artifact "
        "type (domain, IP, TLS certificate, sample, user agent, GitHub user), fingerprints, tools "
        "and query examples.\n"
        "review_status: draft  # generated by `tia skills sync pivot-atlas`; analyst approves\n"
        "hr: HR-10\n"
        f'sources: ["{SITE_URL}", "https://github.com/{UPSTREAM_REPO}"]\n'
        f"upstream_commit: {snapshot.commit}\n"
        f"upstream_commit_date: {snapshot.commit_date or 'unknown'}\n"
        "---\n\n"
        "# Pivot Atlas\n\n"
        "Educational pivoting handbook for CTI analysts by Amitai Cohen "
        f"([{SITE_URL}]({SITE_URL})), imported verbatim (MkDocs markup removed) with the "
        "analyst's permission. Do not edit by hand: re-run `tia skills sync pivot-atlas`.\n\n"
        "## When to use\n\n"
        "- Listing the pivots available from an artifact before planning a wave.\n"
        "- Finding the query shape a tool expects for a pivot (Shodan, Censys, crt.sh, URLScan, "
        "Validin examples).\n"
        "- Recalling fingerprinting methods (JARM, JA4+, HHHash, favicon) and their caveats.\n\n"
        "Pivot Atlas lists what is *possible*; pivot strength and false-positive judgement come "
        "from `analyst-notes`, `infra-pivoting` and the scoring rules.\n\n"
        "## References\n\n"
        "| Reference | Content |\n|---|---|\n" + "\n".join(listing) + "\n"
    )
    return files


# --- write --------------------------------------------------------------------------------


def write_pack(root: Path, files: dict[str, str], name: str = PACK_NAME) -> list[str]:
    """Replace ``root/<name>`` atomically-ish; return the relative paths that changed."""
    pack_dir = root / name
    existing: dict[str, str] = {}
    if pack_dir.is_dir():
        for path in pack_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                existing[path.relative_to(pack_dir).as_posix()] = path.read_text(encoding="utf-8")
    changed = sorted(p for p in set(files) | set(existing) if files.get(p) != existing.get(p))
    if not changed:
        return []
    staging = root / f".{name}.tmp"
    if staging.exists():
        shutil.rmtree(staging)
    for rel, content in files.items():
        target = staging / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    staging.rename(pack_dir)
    return changed


def sync(
    root: Path, *, ref: str | None = None, client: httpx.Client | None = None
) -> tuple[str, list[str]]:
    own = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=False)
    try:
        snapshot = fetch_snapshot(http, ref)
    finally:
        if own:
            http.close()
    return snapshot.commit, write_pack(root, build_pack(snapshot))
