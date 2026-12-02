"""Deterministic path scorer (T1.32.c, ADR-0008 decision 3).

It ranks a repository's files from their **path, name, extension and size only**, before any
LLM sees anything, so the analysis stays bounded even when the triage model fails or is fooled:
the LLM picks among these candidates, and the scorer's top picks are the fallback.

Two kinds of files are read by code, never by an LLM (ADR-0008 decision 4) and are chosen here
directly: favicons (Shodan's `http.favicon.hash`) and certificate files (fingerprints, subject,
issuer).

Every table below is a judgement call: (ANALYST TUNING), HUMAN-REVIEW(HR-41).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from tia.gateway.sources.github.client import TreeEntry

# --- (ANALYST TUNING) caps, ADR-0008 decision 2 -----------------------------------------------
MAX_CANDIDATES = 300  # paths shown to the triage LLM
MAX_FILES = 40  # text files read (the `N` of ADR-0008; HR-41: 40, analyst 2026-11-13)
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024  # HR-41: 4 MB
MAX_CODE_READ_FILES = 5  # favicons + certificates, read by code
MAX_FAVICON_BYTES = 1024 * 1024
MAX_CERT_BYTES = 64 * 1024
MAX_PATH_CHARS = 200  # longer paths are not analysed (clipping would change what is shown)

# --- (ANALYST TUNING) what is never a candidate --------------------------------------------
# Directory names: vendored or generated code says nothing about the framework's own defaults.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".github",
        ".gitlab",
        ".vscode",
        ".idea",
        "node_modules",
        "bower_components",
        "vendor",
        "third_party",
        "thirdparty",
        "external",
        "dist",
        "build",
        "out",
        "target",
        "bin",
        "obj",
        "__pycache__",
        ".venv",
        "venv",
        "site-packages",
        "packages",
        # T1.32.i (analyst review 2026-11-16): tests, their data and database migrations hold
        # no shipped default (PentAGI's `testdata/` page gave a title of DuckDuckGo's).
        "test",
        "tests",
        "testdata",
        "__tests__",
        "__mocks__",
        "__fixtures__",
        "fixtures",
        "mocks",
        "migrations",
    }
)
# Extensions with no readable text, or text that is noise (lock files, minified bundles, maps).
SKIP_EXTENSIONS = frozenset(
    {
        ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".obj", ".lib", ".class", ".jar", ".pyc",
        ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar",
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".psd",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
        ".map", ".lock", ".sum", ".min.js", ".min.css", ".bin", ".dat", ".db", ".sqlite",
        ".key", ".p12", ".pfx", ".jks", ".keystore",
        ".ico",  # an icon not named as a favicon is an image (Strix `docs/images/favicon-48.ico`)
    }
)  # fmt: skip
SKIP_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "cargo.lock",
        "go.sum",
        "license",
        "license.md",
        "license.txt",
        "copying",
        "changelog.md",
        "changelog",
        "contributing.md",
        "code_of_conduct.md",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    }
)

# --- (ANALYST TUNING) what makes a path promising --------------------------------------------
# Base score per extension (None of these = 1).
EXTENSION_SCORES: dict[str, int] = {
    # web assets and templates: titles, bodies, error pages
    ".html": 6, ".htm": 6, ".tmpl": 6, ".tpl": 6, ".j2": 6, ".jinja": 6, ".ejs": 5, ".hbs": 5,
    ".gohtml": 6, ".erb": 5, ".twig": 5,
    # T2.25.j: server-rendered views (ASP.NET Razor, JSP, Web Forms): Covenant's title is in
    # `Pages/_Host.cshtml`, ranked 118th as an unknown extension
    ".cshtml": 6, ".vbhtml": 6, ".aspx": 5, ".jsp": 5,
    # configuration and profiles: ports, headers, certificate defaults
    ".yaml": 5, ".yml": 5, ".json": 4, ".toml": 5, ".ini": 5, ".conf": 6, ".cfg": 5,
    ".profile": 7, ".env": 3, ".properties": 4, ".xml": 3,
    # source code
    ".go": 3, ".py": 3, ".cs": 3, ".rs": 3, ".c": 2, ".cpp": 2, ".h": 2, ".java": 3, ".kt": 3,
    ".js": 3, ".ts": 3, ".rb": 3, ".php": 3, ".nim": 3, ".ps1": 2, ".sh": 2, ".lua": 3,
    ".boo": 3, ".swift": 2, ".m": 2, ".pl": 2,
    # documentation can state defaults (ports, profiles) but is weaker evidence
    ".md": 2, ".rst": 2, ".txt": 1,
}  # fmt: skip
# Exact file names worth a look whatever their extension.
NAME_SCORES: dict[str, int] = {
    "dockerfile": 6,
    "docker-compose.yml": 6,
    "docker-compose.yaml": 6,
    "compose.yml": 6,
    "compose.yaml": 6,
    "nginx.conf": 8,
    "httpd.conf": 7,
    "caddyfile": 7,
    "readme.md": 3,
    "makefile": 1,
}
# Words in a path (directory or file name), each adds its score once.
KEYWORD_SCORES: dict[str, int] = {
    "http": 4, "https": 4, "server": 4, "listener": 6, "listeners": 6, "handler": 3,
    "handlers": 3, "router": 3, "routes": 3, "route": 3, "web": 3, "webserver": 5, "api": 1,
    "profile": 5, "profiles": 5, "malleable": 7, "c2": 4, "teamserver": 6, "redirector": 5,
    "config": 4, "configs": 4, "settings": 3, "default": 4, "defaults": 4,
    "tls": 6, "ssl": 6, "cert": 6, "certs": 6, "certificate": 6, "certificates": 6, "x509": 6,
    "crypto": 2, "header": 5, "headers": 5, "response": 4, "responses": 4, "template": 4,
    "templates": 4, "page": 3, "pages": 3, "index": 3, "404": 5, "error": 3, "errors": 3,
    "static": 2, "public": 1, "www": 3, "html": 3, "nginx": 5, "apache": 4, "caddy": 4,
    "transport": 3, "transports": 3, "port": 3, "ports": 3, "banner": 5, "favicon": 4,
    # T1.32.g, live trial 2026-11-14: the product name and title live in UI config
    # (ARTEX `web/src/config/app-config.ts`), defaults in CLI env files (Mythic `config/env.go`).
    "env": 3, "layout": 3, "metadata": 3, "manifest": 2, "site": 2, "branding": 4, "brand": 4,
    "cli": 1, "install": 1,
}  # fmt: skip
# A file named after the repository (Covenant `Covenant/Covenant.cs`, its certificate defaults).
FRAMEWORK_NAME_SCORE = 4
# ... when it is code, configuration or a page (not an image or a documentation page).
_NAMED_CODE = frozenset(e for e, v in EXTENSION_SCORES.items() if v >= 3)
# Words that lower a path's score (tests and examples rarely hold the shipped default).
PENALTY_WORDS: dict[str, int] = {
    "test": 3, "tests": 3, "testing": 3, "spec": 2, "mock": 3, "mocks": 3, "fixture": 3,
    "fixtures": 3, "example": 1, "examples": 1, "sample": 1, "docs": 1, "doc": 1, "i18n": 2,
    "locale": 2, "locales": 2,
    # T1.32.i: an agent framework's LLM prompt templates (PentAGI `templates/prompts/*.tmpl`)
    # are not pages its server returns.
    "prompt": 5, "prompts": 5,
}  # fmt: skip
# Test files by name (Go `_test.go`, pytest, Jest/Vitest `.test.` and `.spec.`), T1.32.i.
_TEST_FILE_RE = re.compile(r"(_test\.go$|^test_.*\.py$|_test\.py$|\.(test|spec)\.[a-z]+$)")

# Documentation trees: their favicon is the documentation website's, not the framework's
# (Sliver `docs/sliver-docs/public/favicon.ico`, T2.25.i measure 2; T2.25.j).
DOC_DIRS = frozenset({"docs", "doc", "documentation"})
FAVICON_NAMES = frozenset({"favicon.ico", "favicon.png", "favicon.svg"})
# Next.js app icons: a file `icon.*` or `apple-icon.*` in an `app/` directory becomes the
# page's <link rel="icon"> (https://nextjs.org/docs/app/api-reference/file-conventions/metadata/app-icons).
# Ranked above favicon.ico: ARTEX's `app/icon.png` is the hash Shodan indexed (-1898746557,
# 2,055 hosts on 2026-11-14) where its favicon.ico gave 83.
_APP_ICON_RE = re.compile(r"^(apple-)?icon\d*\.(ico|png|svg|jpg|jpeg)$")
CERT_EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der"})

_WORD_RE = re.compile(r"[a-z0-9]+")

ReadBy = Literal["llm", "favicon", "certificate"]


@dataclass(frozen=True)
class Candidate:
    entry: TreeEntry
    score: int
    read_by: ReadBy


def _extension(name: str) -> str:
    lower = name.lower()
    for double in (".min.js", ".min.css"):
        if lower.endswith(double):
            return double
    dot = lower.rfind(".")
    return lower[dot:] if dot > 0 else ""


def _is_app_icon(parts: Sequence[str]) -> bool:
    return (
        len(parts) >= 2
        and parts[-2].lower() == "app"
        and bool(_APP_ICON_RE.match(parts[-1].lower()))
    )


def classify(entry: TreeEntry, framework: str | None = None) -> Candidate | None:
    """A candidate with its score, or None when the file is never analysed. `framework`: the
    repository's name, lowercased alphanumerics (`rules.framework_token`)."""
    path = entry.path
    if len(path) > MAX_PATH_CHARS or entry.size <= 0:
        return None
    parts = path.split("/")
    if any(p.lower() in SKIP_DIRS for p in parts[:-1]):
        return None
    name = parts[-1].lower()
    ext = _extension(name)
    if name in FAVICON_NAMES or _is_app_icon(parts):
        if entry.size > MAX_FAVICON_BYTES or any(p.lower() in DOC_DIRS for p in parts[:-1]):
            return None
        return Candidate(entry, 100 if name in FAVICON_NAMES else 101, "favicon")
    if ext in CERT_EXTENSIONS:
        return Candidate(entry, 90, "certificate") if entry.size <= MAX_CERT_BYTES else None
    if name in SKIP_NAMES or ext in SKIP_EXTENSIONS or entry.size > MAX_FILE_BYTES:
        return None
    if _TEST_FILE_RE.search(name):
        return None
    score = NAME_SCORES.get(name, EXTENSION_SCORES.get(ext, 1))
    words = set(_WORD_RE.findall(path.lower()))
    score += sum(KEYWORD_SCORES.get(w, 0) for w in words)
    score -= sum(PENALTY_WORDS.get(w, 0) for w in words)
    stem = name[: -len(ext)] if ext else name
    if framework and ext in _NAMED_CODE and re.sub(r"[^a-z0-9]", "", stem) == framework:
        score += FRAMEWORK_NAME_SCORE
    # Prefer shallow paths a little: defaults usually live near the top of a project.
    score -= max(0, len(parts) - 4)
    return Candidate(entry, score, "llm")


def rank(entries: Iterable[TreeEntry], framework: str | None = None) -> list[Candidate]:
    """Every candidate, best first (ties by path, so the order is reproducible)."""
    found = [c for c in (classify(e, framework) for e in entries) if c is not None]
    return sorted(found, key=lambda c: (-c.score, c.entry.path))


def code_read(candidates: Sequence[Candidate]) -> list[Candidate]:
    """The favicon and certificate files read by code, best first, capped."""
    return [c for c in candidates if c.read_by != "llm"][:MAX_CODE_READ_FILES]


def llm_candidates(candidates: Sequence[Candidate]) -> list[Candidate]:
    """The text files offered to the triage LLM, best first, capped."""
    return [c for c in candidates if c.read_by == "llm"][:MAX_CANDIDATES]
