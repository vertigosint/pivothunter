"""Trait extraction (T1.32.d, ADR-0008 decisions 3 and 4).

A **quarantined** LLM (`code_trait_extraction`) reads one window of one selected file at a time:
the lines are numbered by code and wrapped in a spotlighted DATA block, and the model has no
tools and no case data. It answers typed traits only (`kind` from an enum, `value`, the cited
lines, `setting`), never an explanation.

Code then keeps a trait only when **all** of these hold, and counts every drop by reason:

1. the cited lines exist in that window and span at most `MAX_SPAN` lines;
2. the value appears **verbatim** in the cited lines (a port as a whole number; an
   `http_header` needs both its name and its value there);
3. the value has the shape its kind allows (length, characters, port range, URI path), and is
   not a known decoy (T1.32.g, live trial 2026-11-14): a header value equal to the header's
   name, a certificate field that is a file name, a back-end service port
   (`config/code_analysis.yaml`); in source code, a text value must sit inside a string literal
   of the cited lines (a variable name is not a value);
4. the value passes the injection rules and the token screener (`suspect` = dropped, reported by
   kind only, never by text).

Since T1.32.i (analyst review 2026-11-16, PentAGI and Strix): a `Server` value must be named as
a server header in its lines (Strix's client docstring is not a banner); an OAuth loopback
callback port and a dev server's port are not listening defaults; and a certificate subject
that names a CA the code generates is relabelled as the **issuer** of the served certificate
(`ca_issuer`), since the server presents the certificate that CA signs.

Favicons and certificate files are never sent to a model: `tia.codeanalysis.facts` computes
their traits. An `http_body` (a whole static response body written as one literal, T1.32.g)
is never kept as text: once checked, code turns it into `http_body_sha256` with the same
citation (Censys indexes the SHA-256 of the first 64 KB of a body).

Since T2.25.h (review of the public Athar rules, 2026-12-01): an `http_header` whose value code
cannot keep (a variable, a placeholder, the name repeated) still gives its **name** as an
`http_header_name` presence trait when no common server sends that header and the name is
written in the cited lines; and code reads from the literal whether a text value starts or ends
the string the server sends (`Trait.position`, `literal_position`).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.codeanalysis.facts import certificate_facts, favicon_hash
from tia.codeanalysis.scorer import DOC_DIRS
from tia.codeanalysis.triage import SelectedFile
from tia.contracts.llm import LLMRequest
from tia.gateway.sources.github.repo import RepoRef
from tia.llm.egress import DataClass
from tia.llm.errors import LLMError
from tia.llm.prompts import Prompt
from tia.llm.router import CostLedger, LLMRouter
from tia.trust.injection import is_injection_suspect
from tia.trust.spotlight import spotlight_untrusted
from tia.trust.tokens import screen

TASK = "code_trait_extraction"
MAX_ATTEMPTS = 2  # one repair
# (ANALYST TUNING) ADR-0008 decision 2.
WINDOW_LINES = 2000
MAX_LINE_CHARS = 2000  # longer lines are clipped in the prompt (the check reads the original)
MAX_WINDOW_CHARS = 120_000
MAX_CALLS = 60  # extraction calls per analysis, all files together (40 files since HR-41)
MAX_TRAITS_PER_WINDOW = 30
MAX_SPAN = 20
MAX_VALUE_CHARS = 200
MAX_BODY_CHARS = 4000  # `http_body` only: a whole page written as one literal
MIN_BODY_STRING_CHARS = 8

# Kinds the model may report (ADR-0008 decision 5); code-computed kinds are separate.
LLM_KINDS = (
    "http_server_header",
    "http_header",
    "html_title",
    "http_body_string",
    "http_body",
    "default_port",
    "uri_path",
    "tls_subject_cn",
    "tls_subject_o",
    "tls_subject_ou",
    "tls_issuer_cn",
    "tls_issuer_o",
)
CODE_KINDS = (
    "favicon_mmh3",
    "favicon_sha256",
    "cert_sha1",
    "cert_sha256",
    "http_body_sha256",
    "http_header_name",
)
# T2.25.h: a header the server sends whose **name** is the product's own while its value is
# filled in at run time (`X-Phoenix-Server-Version: <version>`): code keeps the name, from the
# model's `http_header` report, as a presence trait. Public Athar rules use the same pattern
# (`http.headers.<name>|exists`, review docs/research/athar-public-rules-2026-12-01.md).
# A name any server may send never makes one: the IANA HTTP Field Name Registry's common
# response fields (https://www.iana.org/assignments/http-fields/http-fields.xhtml, read
# 2026-12-01) and de-facto infrastructure headers (proxies, CDNs, rate limits, tracing).
# (ANALYST TUNING) names, then prefixes.
COMMON_RESPONSE_HEADERS = frozenset(
    {"accept-ranges", "age", "allow", "alt-svc", "cache-control", "clear-site-data",
     "connection", "content-disposition", "content-encoding", "content-language",
     "content-length", "content-location", "content-range", "content-security-policy",
     "content-security-policy-report-only", "content-type", "date", "etag", "expires",
     "keep-alive", "last-modified", "link", "location", "nel", "permissions-policy", "pragma",
     "proxy-authenticate", "referrer-policy", "refresh", "report-to", "reporting-endpoints",
     "retry-after", "server", "server-timing", "set-cookie", "strict-transport-security",
     "timing-allow-origin", "trailer", "transfer-encoding", "upgrade", "vary", "via",
     "warning", "www-authenticate", "x-content-type-options", "x-dns-prefetch-control",
     "x-download-options", "x-frame-options", "x-permitted-cross-domain-policies",
     "x-powered-by", "x-robots-tag", "x-ua-compatible", "x-xss-protection", "x-request-id",
     "x-correlation-id", "x-trace-id", "x-response-time", "x-runtime", "x-cache",
     "x-cache-hits", "x-served-by", "x-real-ip", "x-version", "x-api-version"}
)  # fmt: skip
COMMON_RESPONSE_HEADER_PREFIXES = (
    "access-control-",
    "cross-origin-",
    "sec-",
    "x-forwarded-",
    "x-ratelimit",
    "ratelimit",
    "x-amz-",
    "x-goog-",
    "x-azure-",
    "x-ms-",
    "cf-",
    "x-envoy-",
    "x-b3-",
    "traceparent",
    "tracestate",
)
LlmKind = Literal[
    "http_server_header",
    "http_header",
    "html_title",
    "http_body_string",
    "http_body",
    "default_port",
    "uri_path",
    "tls_subject_cn",
    "tls_subject_o",
    "tls_subject_ou",
    "tls_issuer_cn",
    "tls_issuer_o",
]
Setting = Literal["hardcoded", "configurable_default"]

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# Request-only header fields (RFC 9110 §10.1 and §11.6, RFC 6265 `Cookie`, Fetch metadata):
# a scanner indexes what servers answer, so these never describe the server. A C2 profile
# defines both sides; the model sometimes reports the implant's side (live check 2026-11-13).
REQUEST_HEADERS = frozenset(
    {
        "user-agent",
        "cookie",
        "host",
        "referer",
        "accept",
        "accept-encoding",
        "accept-language",
        "accept-charset",
        "authorization",
        "proxy-authorization",
        "expect",
        "from",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "if-range",
        "max-forwards",
        "origin",
        "range",
        "te",
        "upgrade-insecure-requests",
        "x-requested-with",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "dnt",
        # App attribution headers a client sends to an LLM gateway (OpenRouter
        # https://openrouter.ai/docs/app-attribution, read 2026-11-16: "HTTP-Referer",
        # "X-OpenRouter-Title", older "X-Title"). Strix sets them on its model calls.
        "http-referer",
        "x-title",
        "x-openrouter-title",
        "x-openrouter-categories",
    }
)
# A `Server` value is kept only when its lines name a server header or setting (`"Server"`,
# `server_version`, `ServerHeader`, `server_tokens`); live review 2026-11-16: Strix's
# `"""HTTP client for the managed Strix platform API"""` was taken for `Server: Strix`.
# T2.25.j (measure 2 of T2.25.i): `server` as its own name, never part of another header's
# (`X-Server`, Gophish `controllers/phish.go`) nor a host name setting (`ServerName`,
# `server_name`: Gophish's `const ServerName = "gophish"` is sent as `X-Server`).
_SERVER_NAMED_RE = re.compile(r"(?<![a-z0-9-])server(?![_-]?name)", re.IGNORECASE)
# Documentation shows example responses and its own website's assets: never a header source
# (interactsh's README `Server: oast.pro`, T2.25.i).
DOC_EXTENSIONS = frozenset({".md", ".markdown", ".rst", ".adoc"})
HEADER_KINDS = frozenset({"http_server_header", "http_header", "http_header_name"})
# A page text in source code is dropped when the file speaks another protocol and never HTTP:
# a message an SSH handler replies is not a body (reverse_ssh `req.Reply(false, []byte("Unable
# to open remote forward"))`, T2.25.i). A file that names no protocol (a UI config module,
# ARTEX `web/src/config/app-config.ts`) keeps its texts.
_HTTP_CONTEXT_RE = re.compile(
    r"http|html|respon|render|templat|header|cookie|servlet|razor|jinja|<[a-z!/][a-z0-9]*[\s>]",
    re.IGNORECASE,
)
_OTHER_PROTOCOL_RE = re.compile(
    r"(?<![a-z])(ssh|smtp|ldap|ftp|smb|dns|imap|pop3|telnet|rdp)", re.IGNORECASE
)
PAGE_TEXT_KINDS = frozenset({"html_title", "http_body_string", "http_body"})
# Documentation shows example responses (interactsh's README: `Server: oast.pro` and a body) and
# is its own website: never a header or page source. A certificate it describes stays (reverse_ssh
# `docs/server/configuration.md` lists the generated certificate's O, the public rule's).
DOC_REFUSED_KINDS = HEADER_KINDS | PAGE_TEXT_KINDS
# A port on the same lines as an OAuth redirect or callback is the loopback port a native client
# opens for the authorization answer (RFC 8252 §7.3), not a server's (Strix `CALLBACK_PORT`).
_CALLBACK_RE = re.compile(r"callback|redirect", re.IGNORECASE)
# Front-end dev server configurations: their port serves the developer, not the shipped UI
# (PentAGI `frontend/vite.config.ts` 8000, behind its 8443 server).
_DEV_SERVER_FILE_RE = re.compile(
    r"^(vite|vitest|webpack(\.[a-z]+)?|vue|svelte|nuxt|rollup|esbuild)\.config\.[a-z]+$"
)
# OpenAPI / Swagger description files (https://spec.openapis.org/oas/v3.1.0#info-object).
_API_SPEC_FILE_RE = re.compile(r"^(swagger|openapi)([._-][\w.-]*)?\.(ya?ml|json)$")
# A certificate subject that names an authority: what the code generates to sign the served
# certificate, so a scanner sees it as the issuer (PentAGI `CN=PentAGI CA`).
# `CA` as an upper-case word only: a host name under `.ca` is not an authority.
_CA_NAME_RE = re.compile(r"(?<![A-Za-z])CA(?![A-Za-z])|(?i:certificate authority)")
TLS_KINDS = frozenset(
    {"tls_subject_cn", "tls_subject_o", "tls_subject_ou", "tls_issuer_cn", "tls_issuer_o"}
)
# A certificate *file* named in a config line is not a certificate field (live trial
# 2026-11-14: Mythic's `ssl_certificate mythic-cert.crt` was taken for a CN).
# A template or config placeholder: the served value is filled in at run time (live trial
# 2026-11-15 on Mythic: Hugo `{{ .Title }}` titles, nginx `nginx/$nginx_version`).
_PLACEHOLDER_RE = re.compile(r"\{\{|\{%|\$\{|<%|#\{|\$[A-Za-z_][A-Za-z0-9_]*")
# A dotted code expression (`APP_CONFIG.meta.title`, `site_config.name`): two dots or an
# underscore, so a host name such as `example.com` in a title is not caught.
_CODE_EXPRESSION_RE = re.compile(
    r"^(?=[^ ]*(?:\..*\.|_))[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?:\(\))?$"
)
_FILE_NAME_RE = re.compile(r"\.(crt|pem|key|cer|der|p12|pfx|csr|jks|crl)$", re.IGNORECASE)
# Source files where a value must sit in a string literal of the cited lines. Markup and config
# files (HTML, YAML, JSON, Dockerfile, JSX/TSX text…) state values bare and are not listed.
LITERAL_EXTENSIONS = frozenset(
    {".py", ".go", ".cs", ".java", ".kt", ".js", ".mjs", ".cjs", ".ts", ".rb", ".php", ".rs",
     ".c", ".cc", ".cpp", ".h", ".hpp", ".nim", ".lua", ".boo", ".swift", ".m", ".pl", ".scala"}
)  # fmt: skip
_LITERAL_KINDS = frozenset(
    {"http_server_header", "http_header", "html_title", "http_body_string", "http_body",
     "uri_path"} | TLS_KINDS
)  # fmt: skip
# Placeholders and escapes: a body holding one is assembled or escaped, so its bytes on the wire
# are not the literal's (its hash would be wrong).
_TEMPLATE_RE = re.compile(r"\\|%[sdrvfx]|\{\{|\$\{|\{[A-Za-z0-9_.\[\]]*\}|<%|#\{")
_QUOTED_RES = (
    re.compile(r'"""(.*?)"""', re.DOTALL),
    re.compile(r"'''(.*?)'''", re.DOTALL),
    re.compile(r"`([^`]*)`"),
    re.compile(r'"([^"\n]*)"'),
    re.compile(r"'([^'\n]*)'"),
)
_URI_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def schema() -> dict[str, object]:
    return {
        "type": "object",
        "properties": {
            "traits": {
                "type": "array",
                "maxItems": MAX_TRAITS_PER_WINDOW,
                "items": {
                    "type": "object",
                    "properties": {
                        "kind": {"type": "string", "enum": list(LLM_KINDS)},
                        "name": {"type": "string", "maxLength": 64},
                        "value": {"type": "string", "maxLength": MAX_BODY_CHARS},
                        "line_start": {"type": "integer", "minimum": 1},
                        "line_end": {"type": "integer", "minimum": 1},
                        "setting": {
                            "type": "string",
                            "enum": ["hardcoded", "configurable_default"],
                        },
                    },
                    "required": ["kind", "value", "line_start", "line_end", "setting"],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["traits"],
        "additionalProperties": False,
    }


class _Raw(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: LlmKind
    name: str | None = Field(default=None, max_length=64)
    value: str = Field(max_length=MAX_BODY_CHARS)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    setting: Setting


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    traits: list[_Raw] = Field(max_length=MAX_TRAITS_PER_WINDOW)


@dataclass(frozen=True)
class Trait:
    kind: str
    value: str
    path: str
    blob_sha: str
    source: Literal["llm", "code"]
    name: str | None = None  # header name, for `http_header`
    line_start: int | None = None
    line_end: int | None = None
    setting: str = "hardcoded"
    screen: str = "token"  # token | text (tia.trust.tokens), suspects never get here
    # T2.25.h: where the value sits in the string the server sends, read by code from its
    # literal (`literal_position`): `start` (`"BaseHTTP/" + version`), `end`, or `inside`
    # (unknown or anywhere). Analyses stored before T2.25.h read as `inside`.
    position: str = "inside"


@dataclass
class Extraction:
    traits: list[Trait] = field(default_factory=list)
    dropped: dict[str, int] = field(default_factory=dict)  # reason -> count
    relabelled: dict[str, int] = field(default_factory=dict)  # reason -> count (T1.32.i)
    derived: dict[str, int] = field(default_factory=dict)  # traits code derived (T1.32.i)
    files_read: int = 0
    calls: int = 0
    failed_windows: int = 0
    prompt_ref: str | None = None

    def drop(self, reason: str, count: int = 1) -> None:
        self.dropped[reason] = self.dropped.get(reason, 0) + count


def decode_text(data: bytes) -> list[str] | None:
    """The file's lines, or None for binary content (NUL byte or not UTF-8)."""
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("﻿"):
        text = text[1:]
    lines = text.split("\n")
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def windows(lines: Sequence[str]) -> list[tuple[int, list[str]]]:
    """(first line number, lines) windows within the line and character caps."""
    out: list[tuple[int, list[str]]] = []
    start, chars = 1, 0
    current: list[str] = []
    for number, line in enumerate(lines, start=1):
        shown = len(line[:MAX_LINE_CHARS]) + 12
        if current and (len(current) >= WINDOW_LINES or chars + shown > MAX_WINDOW_CHARS):
            out.append((start, current))
            start, current, chars = number, [], 0
        current.append(line)
        chars += shown
    if current:
        out.append((start, current))
    return out


def numbered(first: int, lines: Sequence[str]) -> str:
    return "\n".join(f"L{first + i}| {line[:MAX_LINE_CHARS]}" for i, line in enumerate(lines))


def _valid_port(value: str) -> bool:
    """ASCII digits, no leading zero, 1-65535."""
    if not (value.isascii() and value.isdigit()) or value != str(int(value)):
        return False
    return 1 <= int(value) <= 65535


def normalised(raw: _Raw) -> _Raw:
    """Tidy what the model may get wrong without changing a value: `name` only means something
    for `http_header`, and a `Server` header has its own kind. (Live check 2026-11-13 on
    cobbr/Covenant: 22 traits had a `name` on another kind and were lost.)"""
    if raw.kind == "http_header" and raw.name is not None and raw.name.lower() == "server":
        return raw.model_copy(update={"kind": "http_server_header", "name": None})
    if raw.kind != "http_header" and raw.name is not None:
        return raw.model_copy(update={"name": None})
    attribute = _DN_ATTRIBUTE.get(raw.kind)
    match = _ONE_RDN_RE.match(raw.value) if attribute is not None else None
    if match is not None and match.group(1).upper() == attribute:
        # T2.25.j: a one-attribute DN string (Covenant `"CN=Covenant"`) holds the field's
        # value after `CN=`; the value stays verbatim in the cited lines
        return raw.model_copy(update={"value": match.group(2)})
    return raw


# A DN string with one attribute (`CN=Covenant`, `O = Nightjar`): no comma, no other `=`.
_ONE_RDN_RE = re.compile(r"^\s*([A-Za-z]{1,2})\s*=\s*([^,=+]+?)\s*$")
_DN_ATTRIBUTE = {
    "tls_subject_cn": "CN",
    "tls_issuer_cn": "CN",
    "tls_subject_o": "O",
    "tls_issuer_o": "O",
    "tls_subject_ou": "OU",
}


def _shape_problem(raw: _Raw) -> str | None:
    value = raw.value
    if raw.kind == "http_body":
        if not value.strip():
            return "blank_or_padded"
        if _CONTROL_RE.search(value.replace("\n", "").replace("\t", "")):
            return "control_characters"
        if _TEMPLATE_RE.search(value):
            return "body_not_literal"
        return None
    if len(value) > MAX_VALUE_CHARS:
        return "too_long"
    if not value.strip() or value != value.strip():
        return "blank_or_padded"
    if _CONTROL_RE.search(value):
        return "control_characters"
    if raw.kind == "http_header":
        if raw.name is None or not _HEADER_NAME_RE.match(raw.name):
            return "header_name"
        if raw.name.lower() in REQUEST_HEADERS:
            return "request_header"  # sent by the implant or a browser, never by the server
        if value.lower() == raw.name.lower():
            return "header_name_as_value"
    if raw.kind == "http_server_header" and value.lower() == "server":
        return "header_name_as_value"  # `headers["Server"] = …` (Octopus, live trial)
    if raw.kind in TLS_KINDS and _FILE_NAME_RE.search(value):
        return "file_name"
    if raw.kind != "default_port" and _PLACEHOLDER_RE.search(value):
        return "template_placeholder"  # Hugo `{{ .Title }}`, nginx `$nginx_version` (Mythic)
    if raw.kind in ("html_title", "http_body_string") and _CODE_EXPRESSION_RE.match(value):
        return "code_expression"  # `{APP_CONFIG.meta.title}` in JSX (ARTEX, live trial 2026-11-15)
    if raw.kind == "default_port" and not _valid_port(value):
        return "port"
    # A back-end service's port (`backend_ports`) is kept since T1.32.h (analyst 2026-11-15): it
    # only narrows a rule, is never taken for the framework's own port, and the UI labels it.
    if raw.kind == "uri_path" and not _URI_PATH_RE.match(value):
        return "uri_path"
    if raw.kind == "http_body_string" and len(value) < MIN_BODY_STRING_CHARS:
        return "too_short"
    return None


def _cited(raw: _Raw, first: int, lines: Sequence[str]) -> str | None:
    """The cited text, or None when the citation is outside the window or too long."""
    if raw.line_end < raw.line_start or raw.line_end - raw.line_start >= MAX_SPAN:
        return None
    last = first + len(lines) - 1
    if raw.line_start < first or raw.line_end > last:
        return None
    return "\n".join(lines[raw.line_start - first : raw.line_end - first + 1])


def _extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def protocol_message(text: str) -> bool:
    """The file speaks another protocol (SSH, SMTP, LDAP…) and never HTTP (T2.25.j)."""
    return bool(_OTHER_PROTOCOL_RE.search(text)) and not _HTTP_CONTEXT_RE.search(text)


def heading_text(value: str, cited: str) -> bool:
    """The value is a heading's text (`<h1>…</h1>`) on lines that hold no `<title>`."""
    if "<title" in cited.lower():
        return False
    heading = re.compile(r"<h[1-6][^>]*>\s*" + re.escape(value) + r"\s*</h[1-6]\s*>", re.IGNORECASE)
    return heading.search(cited) is not None


def documentation(path: str) -> bool:
    """A README, a documentation page, or any file under a `docs/` tree (T2.25.j)."""
    parts = path.lower().split("/")
    return (
        any(p in DOC_DIRS for p in parts[:-1])
        or _extension(path) in DOC_EXTENSIONS
        or parts[-1].startswith("readme")
    )


def in_literal(value: str, cited: str) -> bool:
    """True when `value` sits inside one string literal of `cited` (quotes, backticks, triple
    quotes). Rough on purpose: it only has to tell `"nginx"` from `server_response_header`."""
    return any(value in m.group(1) for rx in _QUOTED_RES for m in rx.finditer(cited))


def whole_literal(value: str, cited: str) -> bool:
    """`value` is a complete literal: the same quote opens and closes it."""
    return any(f"{q}{value}{q}" in cited for q in ('"', "'", "`"))


# T2.25.h: what joins a literal to a run-time value. Placeholders inside the literal
# (`f"BaseHTTP/{v}"`, `"BaseHTTP/%s" % v`, `` `BaseHTTP/${v}` ``, `"BaseHTTP/{}".format(v)`)
# and concatenation around it (`+` in most languages, `.` in PHP and Perl, `..` in Lua).
_FILLED_RE = re.compile(
    r"\$\{[^}]*\}|\{\{[^}]*\}\}|#\{[^}]*\}|\{[A-Za-z0-9_.\[\]]*\}"
    r"|%\([A-Za-z0-9_]+\)[sdrvfx]|%[sdrvfxq]"
)
_JOIN_AFTER_RE = re.compile(r"^\s*(\+|\.\.?(?![\w.])|<<)")
_JOIN_BEFORE_RE = re.compile(r"(\+|(?<![\w.])\.\.?|<<)\s*$")
TEXT_POSITION_KINDS = frozenset(
    {"html_title", "http_server_header", "http_header", "http_body_string"}
)


def literal_position(value: str, cited: str) -> str:
    """Where `value` sits in the string a server sends, from the literals of `cited`: `start`
    when the literal begins with it and a run-time part follows (a placeholder in the literal,
    or a concatenation right after it), `end` for the mirror case, else `inside`. Every literal
    holding the value must agree; anything unclear stays `inside` (a `contains` match)."""
    found: set[str] = set()
    for rx in _QUOTED_RES:
        for match in rx.finditer(cited):
            content = match.group(1)
            if value not in content:
                continue
            after, before = cited[match.end() :], cited[: match.start()]
            joined_before = _JOIN_BEFORE_RE.search(before) is not None
            joined_after = _JOIN_AFTER_RE.match(after) is not None
            if content.startswith(value) and not joined_before:
                rest = content[len(value) :]
                if (rest and _FILLED_RE.match(rest)) or (not rest and joined_after):
                    found.add("start")
                    continue
            if content.endswith(value) and not joined_after:
                head = content[: len(content) - len(value)]
                if (head and _ends_with_placeholder(head)) or (not head and joined_before):
                    found.add("end")
                    continue
            found.add("inside")
    return found.pop() if len(found) == 1 else "inside"


def _ends_with_placeholder(text: str) -> bool:
    return any(m.end() == len(text) for m in _FILLED_RE.finditer(text))


def _common_header(name: str) -> bool:
    low = name.lower()
    return low in COMMON_RESPONSE_HEADERS or low.startswith(COMMON_RESPONSE_HEADER_PREFIXES)


def header_presence(raw: _Raw, cited: str, code_file: bool) -> str | None:
    """The header name of an `http_header` report whose value code cannot keep, when the name
    alone marks the product (T2.25.h): a well-formed response header no common server sends,
    written verbatim in the cited lines (in a string literal in source code) and screened.
    None otherwise."""
    name = raw.name
    if raw.kind != "http_header" or name is None or not _HEADER_NAME_RE.match(name):
        return None
    if name.lower() in REQUEST_HEADERS or _common_header(name):
        return None
    if name not in cited or (code_file and not in_literal(name, cited)):
        return None
    if is_injection_suspect(name) or screen(name).kind == "suspect":
        return None
    return name


def _verbatim(raw: _Raw, cited: str) -> bool:
    if raw.kind == "default_port":
        return re.search(rf"(?<![0-9]){re.escape(raw.value)}(?![0-9])", cited) is not None
    if raw.kind == "http_header":
        return raw.name is not None and raw.name in cited and raw.value in cited
    return raw.value in cited


def check(
    raw: _Raw, first: int, lines: Sequence[str], file: SelectedFile, out: Extraction
) -> Trait | None:
    """Apply the four rules of the module docstring; count the drop reason."""
    raw = normalised(raw)
    if (
        raw.kind in DOC_REFUSED_KINDS
        and documentation(file.entry.path)
        and not _API_SPEC_FILE_RE.match(file.entry.path.rsplit("/", 1)[-1].lower())
    ):  # an OpenAPI file under `docs/` keeps its own, more precise rule below
        out.drop("example_in_docs")
        return None
    if raw.kind == "http_server_header" and raw.value.startswith("SSH-"):
        # an SSH identification string (RFC 4253 §4.2; reverse_ssh `ServerVersion:
        # "SSH-2.0-OpenSSH_8.0"`, T2.25.j re-measure), not an HTTP `Server` header
        out.drop("protocol_message")
        return None
    problem = _shape_problem(raw)
    if problem is not None:
        out.drop(f"shape:{problem}")
        if problem in _PRESENCE_PROBLEMS:
            return _presence(raw, first, lines, file, out)
        return None
    cited = _cited(raw, first, lines)
    if cited is None:
        out.drop("citation_outside_window")
        return None
    if not _verbatim(raw, cited):
        out.drop("not_verbatim")
        return _presence(raw, first, lines, file, out)
    # Screened before the literal checks, so an injection attempt is always reported as one.
    texts = [raw.value] + ([raw.name] if raw.name else [])
    verdicts = [screen(t) for t in texts]
    if any(is_injection_suspect(t) for t in texts) or any(v.kind == "suspect" for v in verdicts):
        out.drop(f"suspect:{raw.kind}")
        return None
    name = file.entry.path.rsplit("/", 1)[-1].lower()
    if raw.kind == "html_title" and (name == "manifest.json" or name.endswith(".webmanifest")):
        # A web app manifest's `name` is not the page's <title> (Mythic's "Mythic C2": 0 hosts
        # on Shodan, live trial 2026-11-15).
        out.drop("manifest_name")
        return None
    if raw.kind in ("html_title", "http_body_string") and _API_SPEC_FILE_RE.match(name):
        # An OpenAPI/Swagger `info.title` or `description` names the API, not a page (T1.32.i:
        # PentAGI's "PentAGI Swagger API" in `swagger.yaml`; the Swagger UI page has its own).
        out.drop("api_spec_title")
        return None
    code_file = _extension(file.entry.path) in LITERAL_EXTENSIONS
    if code_file and raw.kind in PAGE_TEXT_KINDS and protocol_message("\n".join(lines)):
        out.drop("protocol_message")
        return None
    if code_file and raw.kind in _LITERAL_KINDS and not in_literal(raw.value, cited):
        out.drop("not_in_literal")
        return _presence(raw, first, lines, file, out)
    if raw.kind == "http_body" and not whole_literal(raw.value, cited):
        out.drop("body_not_whole_literal")
        return None
    if raw.kind == "http_server_header" and not _SERVER_NAMED_RE.search(cited):
        out.drop("server_not_named")
        return None
    if raw.kind == "default_port" and _CALLBACK_RE.search(cited):
        out.drop("callback_port")
        return None
    if raw.kind == "default_port" and _DEV_SERVER_FILE_RE.match(name):
        out.drop("dev_server_port")
        return None
    if raw.kind == "http_body":
        # Never kept as text: the page's exact bytes, hashed by code (UTF-8, as served).
        return Trait(
            kind="http_body_sha256",
            value=hashlib.sha256(raw.value.encode("utf-8")).hexdigest(),
            path=file.entry.path,
            blob_sha=file.entry.sha,
            source="code",
            line_start=raw.line_start,
            line_end=raw.line_end,
            setting=raw.setting,
        )
    kind = raw.kind
    if kind == "html_title" and heading_text(raw.value, cited):
        # T2.25.j re-measure: interactsh's `<h1> Interactsh Server </h1>` was taken for the
        # <title> (0 Shodan hosts as a title, 2,006 in the body): a heading is body text
        if len(raw.value) < MIN_BODY_STRING_CHARS:
            out.drop("heading_not_title")
            return None
        kind = "http_body_string"
        out.relabelled["heading_title"] = out.relabelled.get("heading_title", 0) + 1
    return Trait(
        kind=kind,
        value=raw.value,
        name=raw.name,
        path=file.entry.path,
        blob_sha=file.entry.sha,
        source="llm",
        line_start=raw.line_start,
        line_end=raw.line_end,
        setting=raw.setting,
        screen=verdicts[0].kind,
        position=(
            literal_position(raw.value, cited)
            if code_file and kind in TEXT_POSITION_KINDS
            else "inside"
        ),
    )


# `http_header` problems that only concern the value: the name may still mark the product.
_PRESENCE_PROBLEMS = frozenset({"template_placeholder", "header_name_as_value"})


def _presence(
    raw: _Raw, first: int, lines: Sequence[str], file: SelectedFile, out: Extraction
) -> Trait | None:
    """An `http_header` whose value code cannot keep, as an `http_header_name` presence trait
    (T2.25.h, `header_presence`); None for any other report. A value that looks like an
    injection attempt sinks the whole report (it is counted as one)."""
    if raw.kind != "http_header" or raw.name is None:
        return None
    cited = _cited(raw, first, lines)
    if cited is None:
        return None
    if is_injection_suspect(raw.value) or screen(raw.value).kind == "suspect":
        out.drop(f"suspect:{raw.kind}")
        return None
    code_file = _extension(file.entry.path) in LITERAL_EXTENSIONS
    name = header_presence(raw, cited, code_file)
    if name is None:
        return None
    out.derived["header_name"] = out.derived.get("header_name", 0) + 1
    return Trait(
        kind="http_header_name",
        value=name,
        path=file.entry.path,
        blob_sha=file.entry.sha,
        source="llm",
        line_start=raw.line_start,
        line_end=raw.line_end,
        setting=raw.setting,
        screen=screen(name).kind,
    )


def read_answer(parsed: object, content: str | None) -> list[_Raw]:
    try:
        raw = parsed if parsed is not None else json.loads(content or "")
        return _Answer.model_validate(raw).traits
    except (ValidationError, json.JSONDecodeError) as exc:
        raise ValueError("answer does not match the schema") from exc


def _code_trait(file: SelectedFile, kind: str, value: str, verdict: str = "token") -> Trait:
    return Trait(
        kind=kind,
        value=value,
        path=file.entry.path,
        blob_sha=file.entry.sha,
        source="code",
        screen=verdict,
    )


_SUBJECT_KINDS = {"cn": "tls_subject_cn", "o": "tls_subject_o", "ou": "tls_subject_ou"}
_ISSUER_KINDS = {"cn": "tls_issuer_cn", "o": "tls_issuer_o"}


def code_traits(file: SelectedFile, data: bytes, out: Extraction) -> None:
    """Traits of a favicon or certificate file, computed by code."""
    if file.read_by == "favicon":
        out.traits.append(_code_trait(file, "favicon_mmh3", str(favicon_hash(data))))
        # urlscan indexes the SHA-256 of every resource a scanned page loads.
        out.traits.append(_code_trait(file, "favicon_sha256", hashlib.sha256(data).hexdigest()))
        return
    certs = certificate_facts(data)
    if not certs:
        out.drop("certificate_unreadable")
    for cert in certs:
        out.traits.append(_code_trait(file, "cert_sha1", cert.sha1))
        out.traits.append(_code_trait(file, "cert_sha256", cert.sha256))
        pairs = [(_SUBJECT_KINDS[k], v) for k, v in cert.subject.items()]
        pairs += [(_ISSUER_KINDS[k], v) for k, v in cert.issuer.items() if k in _ISSUER_KINDS]
        for kind, value in pairs:
            verdict = screen(value)
            if is_injection_suspect(value) or verdict.kind == "suspect":
                out.drop(f"suspect:{kind}")
                continue
            out.traits.append(_code_trait(file, kind, value, verdict.kind))


# A whole page passed as one literal: an argument (after `(` or `,`) or a `return` value, closed
# by `)`, `,` or `;` (or the line's end), so nothing is concatenated or formatted into it. An
# assignment is not taken: the variable may be assembled further before it is served.
_PASSED_LITERAL_RE = re.compile(
    r"""(?:[(,]|\breturn)\s*(["'])((?:(?!\1).){1,4000})\1\s*(?=[),;]|$)"""
)


def body_from_title(trait: Trait, first: int, lines: Sequence[str]) -> Trait | None:
    """The `http_body_sha256` of a page written as one literal around a kept title (T1.32.i).

    The model reports a page's title far more reliably than its whole body (Octopus with
    `code_trait_extraction@v4`: the title on 3 live runs of 3, the body on 1). When the title
    was kept from a source file and one of its cited lines passes a complete literal that holds
    `<title>{title}</title>` and no placeholder or escape (`_TEMPLATE_RE`, the `http_body`
    rule), code hashes that literal, as it does for a reported `http_body`."""
    if trait.kind != "html_title" or _extension(trait.path) not in LITERAL_EXTENSIONS:
        return None
    if trait.line_start is None or trait.line_end is None:
        return None
    start, end = trait.line_start - first, trait.line_end - first
    if not 0 <= start <= end < len(lines):
        return None
    passed = (m for line in lines[start : end + 1] for m in _PASSED_LITERAL_RE.finditer(line))
    for match in passed:
        literal = match.group(2)
        if f"<title>{trait.value}</title>" not in literal or _TEMPLATE_RE.search(literal):
            continue
        if _CONTROL_RE.search(literal) or is_injection_suspect(literal):
            continue
        return Trait(
            kind="http_body_sha256",
            value=hashlib.sha256(literal.encode("utf-8")).hexdigest(),
            path=trait.path,
            blob_sha=trait.blob_sha,
            source="code",
            line_start=trait.line_start,
            line_end=trait.line_end,
            setting=trait.setting,
        )
    return None


_ISSUER_OF = {"tls_subject_cn": "tls_issuer_cn", "tls_subject_o": "tls_issuer_o"}


def ca_issuers(traits: Sequence[Trait], out: Extraction) -> list[Trait]:
    """Relabel a generated CA's subject as the served certificate's issuer (T1.32.i).

    When the model reads `-subj "/O=PentAGI/CN=PentAGI CA"` it reports a subject, which is right
    for that certificate; but the code then signs the server's certificate with it, so what a
    scanner indexes is `issuer.cn = PentAGI CA` (240 Shodan hosts in the GitGuardian article,
    where `subject.cn` finds the CA only if a server presents it). A CN that names an authority
    (`_CA_NAME_RE`) and the subject O cited on the same lines become issuer fields. A served
    self-signed CA keeps matching: its issuer is itself. Certificates read by code keep their
    parsed roles."""
    spans = {
        (t.path, t.line_start, t.line_end)
        for t in traits
        if t.source == "llm" and t.kind == "tls_subject_cn" and _CA_NAME_RE.search(t.value)
    }
    if not spans:
        return list(traits)
    relabelled: list[Trait] = []
    for trait in traits:
        if (
            trait.source == "llm"
            and trait.kind in _ISSUER_OF
            and (trait.path, trait.line_start, trait.line_end) in spans
        ):
            trait = replace(trait, kind=_ISSUER_OF[trait.kind])
            out.relabelled["ca_issuer"] = out.relabelled.get("ca_issuer", 0) + 1
        relabelled.append(trait)
    return relabelled


def dedupe(traits: Sequence[Trait]) -> list[Trait]:
    """One trait per (kind, name, value), the first citation kept."""
    seen: set[tuple[str, str | None, str]] = set()
    out: list[Trait] = []
    for trait in traits:
        key = (trait.kind, trait.name, trait.value)
        if key not in seen:
            seen.add(key)
            out.append(trait)
    return out


async def extract(
    repo: RepoRef,
    files: Sequence[tuple[SelectedFile, bytes]],
    *,
    router: LLMRouter | None,
    prompt: Prompt | None,
    ledger: CostLedger,
) -> Extraction:
    """Traits from the selected files' contents (already fetched and integrity-checked)."""
    if prompt is not None and prompt.task != TASK:
        raise ValueError(f"expected a {TASK} prompt, got {prompt.ref}")
    out = Extraction(prompt_ref=prompt.ref if prompt is not None else None)
    for file, data in files:
        if file.read_by != "llm":
            code_traits(file, data, out)
            out.files_read += 1
            continue
        lines = decode_text(data)
        if lines is None:
            out.drop("binary_file")
            continue
        out.files_read += 1
        if router is None or prompt is None:
            continue
        for first, window in windows(lines):
            if out.calls >= MAX_CALLS:
                out.drop("call_cap")
                continue
            answer = await _ask(repo, file, first, window, router, prompt, ledger, out)
            if answer is None:
                out.failed_windows += 1
                continue
            for raw in answer:
                trait = check(raw, first, window, file, out)
                if trait is not None:
                    out.traits.append(trait)
                    body = body_from_title(trait, first, window)
                    if body is not None:
                        out.traits.append(body)
                        out.derived["body_from_title"] = out.derived.get("body_from_title", 0) + 1
    out.traits = dedupe(ca_issuers(out.traits, out))
    return out


async def _ask(
    repo: RepoRef,
    file: SelectedFile,
    first: int,
    window: Sequence[str],
    router: LLMRouter,
    prompt: Prompt,
    ledger: CostLedger,
    out: Extraction,
) -> list[_Raw] | None:
    text = numbered(first, window)
    request = LLMRequest(
        messages=[
            {
                "role": "system",
                "content": prompt.render(
                    {
                        "repository": json.dumps(repo.full_name),
                        "path": json.dumps(file.entry.path),
                        "kind": json.dumps(file.kind),
                        "first_line": str(first),
                        "last_line": str(first + len(window) - 1),
                        "kinds": ", ".join(LLM_KINDS),
                        "max_traits": str(MAX_TRAITS_PER_WINDOW),
                        "max_span": str(MAX_SPAN),
                        "content": spotlight_untrusted(text, max_len=len(text) + 1, label="DATA"),
                    }
                ),
            },
            {"role": "user", "content": "List the traits. Answer with the JSON only."},
        ],
        response_schema=schema(),
    )
    for _ in range(MAX_ATTEMPTS):
        try:
            out.calls += 1
            routed = await router.complete(
                TASK,
                request,
                data_classes={DataClass.PUBLIC_OSINT},
                ledger=ledger,
                prompt=prompt,
            )
        except LLMError:
            return None
        try:
            return read_answer(routed.response.parsed, routed.response.content)
        except ValueError:
            continue
    return None
