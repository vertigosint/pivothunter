"""Icons a page declares (T1.32.i, ADR-0008 decision 4).

A favicon is not always called `favicon.*`: a page names its icon with
``<link rel="icon" href="./logo.png">``, and that file's hash is what a scanner indexes. Live
review 2026-11-16: Strix's results viewer declares `./logo.png`, and the mmh3 of
`strix/interface/viewer/static/logo.png` is exactly the -566184040 of the GitGuardian
article's Strix query (https://blog.gitguardian.com/ai-pentesting-tools-beyond-artex/), which
the scorer's file names missed.

Pure and code-only: the HTML was already read (by tree SHA) for the extraction; this module
only parses its `<link>` tags with a bounded regex, resolves the `href` against the
repository's own tree (never fetches a URL), and returns tree entries for code to read as
favicons. The `href` is third-party text: anything that is not a plain relative or rooted path
(a scheme, `//host`, `data:`, a placeholder, `..` above the root, non-ASCII) is ignored.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Sequence

from tia.codeanalysis.extraction import decode_text
from tia.codeanalysis.scorer import DOC_DIRS, MAX_FAVICON_BYTES
from tia.codeanalysis.triage import SelectedFile
from tia.gateway.sources.github.client import TreeEntry

# (ANALYST TUNING) at most this many declared icons are read, after the scorer's favicons.
MAX_DECLARED_ICONS = 2
PAGE_EXTENSIONS = frozenset({".html", ".htm"})
ICON_EXTENSIONS = frozenset({".ico", ".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp"})
# `rel` values a browser takes as the page's icon (HTML Living Standard, link type "icon";
# "shortcut icon" is the legacy spelling). `apple-touch-icon` and `mask-icon` are other files.
_ICON_RELS = frozenset({"icon", "shortcut icon"})
_LINK_RE = re.compile(r"<link\b([^<>]{0,1000})>", re.IGNORECASE)
_ATTR_RE = re.compile(
    r"""\b(rel|href)\s*=\s*(?:"([^"]{0,300})"|'([^']{0,300})'|([^\s"'<>]{1,300}))""",
    re.IGNORECASE,
)
_SAFE_HREF_RE = re.compile(r"^[A-Za-z0-9._~/-]{1,200}$")
MAX_LINKS_PER_PAGE = 50


def _extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def icon_hrefs(text: str) -> list[str]:
    """The `href` of each icon `<link>` in a page, in order (raw, not yet resolved)."""
    out: list[str] = []
    for match in list(_LINK_RE.finditer(text))[:MAX_LINKS_PER_PAGE]:
        attrs: dict[str, str] = {}
        for attr in _ATTR_RE.finditer(match.group(1)):
            value = next(v for v in attr.groups()[1:] if v is not None)
            attrs.setdefault(attr.group(1).lower(), value)
        rel = " ".join(attrs.get("rel", "").lower().split())
        if rel in _ICON_RELS and attrs.get("href"):
            out.append(attrs["href"])
    return out


def resolve(page: str, href: str) -> list[str]:
    """Repository paths `href` may name, most likely first; [] when it is not a plain path.

    A relative `href` is resolved against the page's directory. A rooted one (`/logo.png`) is
    served from the web root, which in a repository is the page's directory (built output), its
    `public/` (Vite, Create React App) or the repository root."""
    href = href.split("#", 1)[0].split("?", 1)[0].strip()
    if not _SAFE_HREF_RE.match(href) or href.startswith("//"):
        return []
    base = posixpath.dirname(page)
    if href.startswith("/"):
        tail = href.lstrip("/")
        options = [posixpath.join(base, tail), posixpath.join(base, "public", tail), tail]
    else:
        options = [posixpath.join(base, href)]
    out: list[str] = []
    for option in options:
        normal = posixpath.normpath(option)
        if normal.startswith("..") or normal.startswith("/") or normal in out:
            continue
        out.append(normal)
    return out


def _in_docs(path: str) -> bool:
    return any(p.lower() in DOC_DIRS for p in path.split("/")[:-1])


def declared_icons(
    contents: Sequence[tuple[SelectedFile, bytes]],
    entries: Sequence[TreeEntry],
    already: Collection[str],
) -> list[SelectedFile]:
    """Icon files declared by the pages read, present in the tree and not read yet, capped."""
    by_path = {e.path: e for e in entries}
    picked: list[SelectedFile] = []
    seen = set(already)
    for selected, data in contents:
        if selected.read_by != "llm" or _extension(selected.entry.path) not in PAGE_EXTENSIONS:
            continue
        if _in_docs(selected.entry.path):
            continue  # a documentation website's page declares its own icon (T2.25.j)
        lines = decode_text(data)
        if lines is None:
            continue
        for href in icon_hrefs("\n".join(lines)):
            for path in resolve(selected.entry.path, href):
                entry = by_path.get(path)
                if entry is None:
                    continue
                usable = (
                    _extension(path) in ICON_EXTENSIONS
                    and 0 < entry.size <= MAX_FAVICON_BYTES
                    and not _in_docs(path)
                )
                if path not in seen and usable:
                    seen.add(path)
                    picked.append(SelectedFile(entry, "favicon", "favicon", "code"))
                break  # the first path that exists is the one the page loads
            if len(picked) >= MAX_DECLARED_ICONS:
                return picked
    return picked
