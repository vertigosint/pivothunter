"""Candidate hunting rules from code-analysis traits (T1.32.e, ADR-0008 decision 5).

Pure: traits in, one rule per tool out, recomputed on every read (like T1.30's outcome), so a
renderer fix applies to past analyses. The LLM never writes a query: each clause is a field
from a tool's own allowlist and every value goes through that field's validator (the Shodan,
Censys and urlscan clients through `tia.engine.query.render`, the render-only FOFA and
VirusTotal modules). A tool without a verified field for a trait says so instead of guessing.

Since T2.25.e (HR-44 decision 2, ADR-0016): the trait choice is made once, on Athar
conditions (`_athar`, Athar taxonomy keys), and each engine's rule is that choice **converted**
by `tia.athar.convert` (its `ENGINE_FIELDS` matrix, the only engine field map). Per engine, only
conditions it can express take part (`_engine_mapper`), so the next trait fills in as the
per-engine mappers did. VirusTotal and urlscan have no Athar backend: their mappers stay.
A URI path needs a custom probe and maps nowhere.

Since T1.32.i (analyst review 2026-11-16): a rule holds one value per header name (two
`Content-Type` values cannot both be true of one response); a rule that generic values narrow
also comes as its distinctive **core** (variant `core`), so a generic value from another response
never costs the rule (analyst: generic values stay building blocks, never excluded); when a
deploy file publishes ports the framework variants use those only.

Since T2.25.h: a text value code read at the start or end of its literal is matched with
`startswith` / `endswith`, and an `http_header_name` trait is a presence condition (`|exists`).

Order (T1.32.g; HR-41 change 4; live trial 2026-11-14): distinctive before generic, hardcoded
before configurable, then exact fingerprints, then values that contain the framework's name,
then `PREFERENCE` (`Server` before the title).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from tia.codeanalysis.extraction import Trait
from tia.codeanalysis.tuning import CONFIG_PATH, load_tuning
from tia.engine.query import QueryError, render
from tia.gateway.sources.fofa import syntax as fofa
from tia.gateway.sources.virustotal import intel_syntax as vt

TOOLS = ("shodan", "censys", "modat", "netlas", "zoomeye", "fofa", "virustotal", "urlscan")
# savable as a signature
QUERY_SOURCES = ("shodan", "censys", "modat", "netlas", "zoomeye", "urlscan")
# (ANALYST TUNING) HUMAN-REVIEW(HR-41): at most this many clauses per rule, most distinctive
# first. ANDing more traits narrows the rule; a trait an operator changed then loses the server.
# 4 since T1.32.h (analyst 2026-11-15): room for the generic value that narrows.
MAX_CLAUSES = 4
# (ANALYST TUNING) alternative rules per tool, one per file (see `tool_rules`).
MAX_RULES_PER_TOOL = 4
# Most distinctive first: exact fingerprints, then names an operator rarely changes, then text.
PREFERENCE = (
    "favicon_mmh3",
    "favicon_sha256",
    "http_body_sha256",
    "cert_sha256",
    "cert_sha1",
    "tls_issuer_cn",
    "tls_subject_cn",
    "http_server_header",  # HR-41 change 4 (analyst 2026-11-14): before the title
    "html_title",
    "http_header",
    "http_header_name",  # T2.25.h: a header only the product sends, its value filled at run time
    "http_body_string",
    "tls_issuer_o",
    "tls_subject_o",
    "tls_subject_ou",
    "default_port",
    "uri_path",
)
# Traits that only narrow a rule and never make one alone.
NARROWING = frozenset({"default_port", "uri_path"})
# Exact fingerprints computed by code: ranked before any text value.
EXACT = frozenset(
    {"favicon_mmh3", "favicon_sha256", "http_body_sha256", "cert_sha256", "cert_sha1"}
)
MIN_NAME_CHARS = 4  # a shorter repository name would match unrelated words
TEXT = "text"  # the full-text pseudo-field of Shodan and Censys (T2.18.d, T2.18.f)
# (ANALYST TUNING) Ports so common that they anchor nothing in a combination, and are never
# taken for the framework's own default port (T1.32.h).
COMMON_PORTS = frozenset({"80", "443"})
# (ANALYST TUNING) A framework often has several default ports (Mythic: 7443 for nginx,
# 17443 for its server): a port variant uses them as one set, as the analyst's rules do.
MAX_FRAMEWORK_PORTS = 3
# A combination's anchor besides a port (analyst 2026-11-15: "un port spécifique, un certificat,
# une bannière spécifique").
ANCHOR_KINDS = frozenset(
    {"tls_subject_cn", "tls_subject_o", "tls_subject_ou", "tls_issuer_cn", "tls_issuer_o",
     "http_server_header", "http_header", "http_header_name"}
)  # fmt: skip
COMBINATION_NOTE = (
    "A combination of default values: each alone is common, together they may not be. "
    "Count it before you hunt with it."
)
_ALNUM_RE = re.compile(r"[^a-z0-9]")

Clause = tuple[str, str]
Mapper = Callable[[Trait], Clause | None]


def ip_literal(value: str) -> bool:
    """An IP address (a loopback or default certificate CN, a bind address): it names a host or
    nothing, never a framework (T2.25.j, measure 2: interactsh's LDAP CN `127.0.0.1`, 27,684
    Shodan hosts, opened a family alternative)."""
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class GenericList:
    server_prefixes: tuple[str, ...]
    values: frozenset[str]
    header_names: tuple[str, ...] = ()
    backend_ports: frozenset[int] = frozenset()

    def is_generic(self, trait: Trait) -> bool:
        if trait.kind in NARROWING:
            return True
        value = trait.value.strip().lower()
        if value in self.values or ip_literal(value):
            return True
        header = trait.name if trait.kind == "http_header" else None
        header = trait.value if trait.kind == "http_header_name" else header
        if header and any(header.lower().startswith(n) for n in self.header_names):
            return True
        if trait.kind in ("http_server_header", "http_header"):
            return any(value.startswith(p) for p in self.server_prefixes)
        return False


def load_generic(path: Path = CONFIG_PATH) -> GenericList:
    tuning = load_tuning(path)
    return GenericList(
        server_prefixes=tuning.server_prefixes,
        values=tuning.values,
        header_names=tuning.header_names,
        backend_ports=tuning.backend_ports,
    )


def framework_token(framework: str | None) -> str | None:
    """The repository name, lowercased alphanumerics, or None when too short to mean much."""
    if not framework:
        return None
    token = _ALNUM_RE.sub("", framework.rsplit("/", 1)[-1].lower())
    return token if len(token) >= MIN_NAME_CHARS else None


def names_framework(trait: Trait, token: str | None) -> bool:
    return token is not None and token in _ALNUM_RE.sub("", trait.value.lower())


@lru_cache(maxsize=1)
def default_generic() -> GenericList:
    return load_generic()


# --- per-tool mappers -----------------------------------------------------------------------


def _header_text(trait: Trait) -> str | None:
    if trait.kind == "http_server_header":
        return f"Server: {trait.value}"
    if trait.kind == "http_header" and trait.name:
        return f"{trait.name}: {trait.value}"
    return None


def _virustotal(t: Trait) -> Clause | None:
    simple = {
        "http_server_header": "port_banner",
        "tls_subject_cn": "ssl_subject",
        "tls_subject_o": "ssl_subject",
        "tls_subject_ou": "ssl_subject",
        "tls_issuer_cn": "ssl_issuer",
        "tls_issuer_o": "ssl_issuer",
        "cert_sha1": "ssl_thumbprint",
    }
    return (simple[t.kind], t.value) if t.kind in simple else None


def _urlscan(t: Trait) -> Clause | None:
    # `hash` = the SHA-256 of any HTTP response a scanned page loaded (urlscan search docs):
    # a page that shows the framework's favicon.
    return ("hash", t.value) if t.kind == "favicon_sha256" else None


# T2.25.d (ADR-0016 §2, §4): the engine-neutral pseudo-tool `athar`: the trait choice (order,
# `MAX_CLAUSES`, generic values, combinations, core and port variants) with Athar taxonomy
# fields as keys (`field|modifier`). `tia.athar.produce` turns its rules into Athar rules; since
# T2.25.e every engine's rule is the same choice converted (`_engine_rules`).
ATHAR_TOOL = "athar"
ATHAR_FIELDS: dict[str, str] = {
    "html_title": "http.title|contains",
    "http_body_string": "http.body|contains",
    "http_server_header": "http.headers.server|contains",
    "default_port": "service.port",
    "tls_subject_cn": "tls.cert.subject.cn",
    "tls_issuer_cn": "tls.cert.issuer.cn",
    "tls_subject_o": "tls.cert.subject.o",
    "tls_issuer_o": "tls.cert.issuer.o",
    "tls_subject_ou": "tls.cert.subject.dn|contains",  # value `OU=…`: no OU field in Athar
    "cert_sha1": "tls.cert.sha1",
    "cert_sha256": "tls.cert.sha256",
    "http_body_sha256": "http.body.sha256",
    "favicon_mmh3": "http.favicon.mmh3",
    "favicon_sha256": "http.favicon.sha256",
}
_HEADER_FIELD_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


# T2.25.h: a text value that starts or ends the string the server sends (`Trait.position`, read
# by code from its literal) is matched as such, like the public rules' `startswith` on titles
# and versioned headers; anywhere else it stays `contains`.
_POSITION_MODIFIER = {"start": "startswith", "end": "endswith"}


def _positioned(key: str, t: Trait) -> str:
    name, _, modifier = key.partition("|")
    if modifier != "contains":
        return key
    return f"{name}|{_POSITION_MODIFIER.get(t.position, 'contains')}"


def _athar(t: Trait) -> Clause | None:
    """Trait -> (Athar field key, value); a URI path needs a custom probe: none."""
    if t.kind == "http_header":
        if not t.name or not _HEADER_FIELD_RE.match(t.name):
            return None
        return _positioned(f"http.headers.{t.name.lower()}|contains", t), t.value
    if t.kind == "http_header_name":
        if not _HEADER_FIELD_RE.match(t.value):
            return None
        return f"http.headers.{t.value.lower()}|exists", "true"
    key = ATHAR_FIELDS.get(t.kind)
    if key is None:
        return None
    return _positioned(key, t), (f"OU={t.value}" if t.kind == "tls_subject_ou" else t.value)


MAPPERS: dict[str, Mapper] = {
    ATHAR_TOOL: _athar,
    "virustotal": _virustotal,
    "urlscan": _urlscan,
}
# Engines whose rule is the Athar choice converted (every tool without a mapper of its own).
ATHAR_ENGINES = tuple(t for t in TOOLS if t not in MAPPERS)


def _engine_fields(engine: str, key: str, value: str) -> frozenset[str]:
    from tia.athar.produce import condition_fields

    return condition_fields(engine, key, value)


def _engine_mapper(engine: str) -> Mapper:
    """`_athar`, keeping only the conditions this engine can express."""

    def mapper(t: Trait) -> Clause | None:
        clause = _athar(t)
        return clause if clause is not None and _engine_fields(engine, *clause) else None

    return mapper


def _mapper(tool: str) -> Mapper:
    return MAPPERS[tool] if tool in MAPPERS else _engine_mapper(tool)


NOTES = {
    "fofa": f"FOFA syntax from {fofa.VERIFIED_BY}, {fofa.VERIFIED_ON}.",
    "virustotal": f"VirusTotal Intelligence modifiers ({vt.DOC}, {vt.VERIFIED_ON}); "
    "needs a key with Intelligence search.",
    "urlscan": "urlscan indexes pages and the resources they load: only a favicon's SHA-256 "
    "maps to it.",
    "netlas": "Certificate fields need a paid Netlas plan (a free key gets 403).",
    "zoomeye": "Certificate O / OU and body hashes have no ZoomEye field on this plan.",
}


def _athar_text(clauses: Sequence[tuple[str, str | list[str]]]) -> str:
    """A stable text for an `athar` rule (dedup and display); the YAML comes from the writer."""
    return " and ".join(f"{f}={v!r}" for f, v in clauses)


def _render(tool: str, clauses: Sequence[Clause]) -> str:
    """An `athar` rule's text, or VirusTotal's / urlscan's query (the other engines' queries
    come from the converter, `_engine_rules`)."""
    if tool == ATHAR_TOOL:
        return _athar_text(clauses)
    if tool == "virustotal":
        return vt.render_query(list(clauses))
    return render([(f, v, "eq") for f, v in clauses], tool)


def _render_set(tool: str, clauses: Sequence[tuple[str, str | list[str]]]) -> str:
    """Like `_render`, with a list value rendered as a set (`port:7443,17443`)."""
    if tool == ATHAR_TOOL:
        return _athar_text(clauses)
    return render([(f, v, "in") if isinstance(v, list) else (f, v, "eq") for f, v in clauses], tool)


def _clause_out(field: str, value: str | list[str], tool: str = "") -> dict[str, Any]:
    if isinstance(value, list):
        return {"field": field, "op": "in", "values": value}
    return {"field": field, "op": "eq", "value": value}


def _renders(tool: str, clause: Clause) -> bool:
    if tool not in MAPPERS:
        return True  # an engine's view of `athar`: its mapper already checked the conversion
    try:
        _render(tool, [clause])
    except (QueryError, ValueError):
        return False
    return True


# --- rules ------------------------------------------------------------------------------------


_PAGE_EXTENSIONS = (".html", ".htm")


def _page_title(trait: Trait) -> bool:
    """A `<title>` read in a page the server returns, before a title found in code (T1.32.i,
    Strix: `viewer/static/index.html` "Strix Results", 13 hosts, against a CLI banner "STRIX"
    and a PDF report's title)."""
    return trait.kind == "html_title" and trait.path.lower().endswith(_PAGE_EXTENSIONS)


def order(traits: Sequence[Trait], generic: GenericList, framework: str | None = None) -> list[int]:
    """Trait indexes, most useful first: distinctive before generic, hardcoded before
    configurable, exact fingerprints, then values naming the framework, then the `PREFERENCE`
    order, then the order they were found."""
    rank = {kind: i for i, kind in enumerate(PREFERENCE)}
    token = framework_token(framework)

    def tier(trait: Trait) -> int:
        if trait.kind in EXACT:
            return 0
        return 1 if names_framework(trait, token) else 2

    return sorted(
        range(len(traits)),
        key=lambda i: (
            generic.is_generic(traits[i]),
            traits[i].setting != "hardcoded",
            tier(traits[i]),
            rank.get(traits[i].kind, len(PREFERENCE)),
            not _page_title(traits[i]),
            i,
        ),
    )


def _empty(tool: str, missing: list[str], expressible: bool) -> dict[str, Any]:
    reason = (
        "No distinctive trait this tool can express."
        if expressible
        else f"{tool} has no verified field for these traits."
    )
    return {
        "tool": tool,
        "query": None,
        "clauses": [],
        "uses": [],
        "missing": missing,
        "coverage": "none",
        "savable": tool in QUERY_SOURCES,
        "note": " ".join(x for x in (NOTES.get(tool, ""), reason) if x),
        "file": None,
    }


_HEADER_PHRASE_RE = re.compile(r"^([A-Za-z0-9-]{1,64}): ")


def _header_name(clause: Clause) -> str | None:
    match = _HEADER_PHRASE_RE.match(clause[1]) if clause[0] == TEXT else None
    return match.group(1).lower() if match else None


def _taken(clause: Clause, used: set[tuple[str, str]], tool: str = "") -> bool:
    """One clause per field, except full text: several phrases AND together (Censys and Shodan
    full-text search; live trial 2026-11-15: Octopus's title and `Server: nginx` both need it).
    A header phrase takes its header's name (T1.32.i, Strix: `Content-Type: application/json`
    AND `Content-Type: application/octet-stream` matched nothing, by construction)."""
    if tool in ATHAR_ENGINES:
        # one clause per **engine** field: two Athar fields can render to one (Shodan's `ssl`
        # full text for a subject O and an OU); several full-text phrases still AND together
        if clause[0] in {field for field, _ in used}:
            return True
        mine = _engine_fields(tool, *clause) - {TEXT}
        return any(mine & _engine_fields(tool, f, v) for f, v in used if v)
    if clause[0] == TEXT:
        name = _header_name(clause)
        return clause in used or (name is not None and any(_header_name(c) == name for c in used))
    return clause[0] in {field for field, _ in used}


def _anchored(
    traits: Sequence[Trait], used: Sequence[tuple[int, Clause]], generic: GenericList
) -> bool:
    """A combination of default values needs one **specific** anchor (analyst 2026-11-15: "un
    port spécifique, un certificat, une bannière spécifique"): a port other than the common web
    ones and the back-end services', or a certificate field or header that is not itself
    generic. `Server: nginx` with OpenSSL's default organisation on 443 anchors nothing."""
    for i, _ in used:
        trait = traits[i]
        if trait.kind == "default_port":
            if trait.value not in COMMON_PORTS and not (
                trait.value.isdigit() and int(trait.value) in generic.backend_ports
            ):
                return True
        elif trait.kind in ANCHOR_KINDS and not generic.is_generic(trait):
            return True
    return False


def tool_rule(
    tool: str,
    traits: Sequence[Trait],
    generic: GenericList,
    only: Collection[int] | None = None,
    framework: str | None = None,
    *,
    combination: bool = False,
) -> dict[str, Any]:
    """One rule: up to `MAX_CLAUSES` clauses, one per field, a distinctive one first, built from
    the traits in `only` (all when None). `missing` always speaks for every trait.

    With `combination`, generic values may make a rule on their own (analyst 2026-11-15: a
    default is worth hunting next to a specific port, certificate or banner): at least two
    clauses and one anchor (`_anchored`), else no rule.

    For an Athar engine (`ATHAR_ENGINES`) the rule is built on Athar conditions the engine can
    express; `_engine_rules` converts it."""
    mapper = _mapper(tool)
    render_as = tool if tool in MAPPERS else ATHAR_TOOL
    used: list[tuple[int, Clause]] = []
    expressible: set[int] = set()
    for i in order(traits, generic, framework):
        clause = mapper(traits[i])
        if clause is None or not _renders(tool, clause):
            continue
        expressible.add(i)
        if only is not None and i not in only:
            continue
        if len(used) >= MAX_CLAUSES or _taken(clause, {c for _, c in used}, tool):
            continue
        if not used and not combination and generic.is_generic(traits[i]):
            continue  # a generic value never opens a rule, except in a combination
        used.append((i, clause))
    missing = sorted({traits[i].kind for i in range(len(traits)) if i not in expressible})
    if combination and (len(used) < 2 or not _anchored(traits, used, generic)):
        used = []
    if not used:
        return _empty(tool, missing, bool(expressible))
    try:
        query = _render(render_as, [c for _, c in used])
    except (QueryError, ValueError) as exc:
        return _empty(tool, missing, True) | {"note": f"Not rendered: {exc}"}
    note = NOTES.get(tool, "") if tool in MAPPERS else ""
    if combination:
        note = " ".join(x for x in (note, COMBINATION_NOTE) if x)
    return {
        "tool": tool,
        "query": query,
        "clauses": [{"field": f, "op": "eq", "value": v} for _, (f, v) in used],
        "uses": [i for i, _ in used],
        "missing": missing,
        "coverage": "partial" if missing else "full",
        "savable": tool in QUERY_SOURCES,
        "note": note,
        "file": None,
        "combination": combination,
        "variant": None,
    }


def _is_favicon_file(traits: Sequence[Trait], path: str) -> bool:
    return any(t.path == path and t.kind.startswith("favicon_") for t in traits)


# Deploy files that publish a framework's ports (Compose `ports:`/`expose:`, Dockerfile
# `EXPOSE`): what an operator actually exposes when they deploy as shipped.
_DEPLOY_FILE_RE = re.compile(
    r"^((docker-)?compose[\w.-]*\.ya?ml|dockerfile[\w.-]*|[\w.-]+\.dockerfile)$", re.IGNORECASE
)


_MAIN_DEPLOY_NAMES = frozenset(
    {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "dockerfile"}
)


def is_deploy_file(path: str) -> bool:
    return bool(_DEPLOY_FILE_RE.match(path.rsplit("/", 1)[-1]))


def deploy_tier(path: str) -> int | None:
    """0 for the main Compose file or Dockerfile, 1 for another deploy file (an add-on stack:
    PentAGI's `docker-compose-observability.yml`), None otherwise."""
    if not is_deploy_file(path):
        return None
    return 0 if path.rsplit("/", 1)[-1].lower() in _MAIN_DEPLOY_NAMES else 1


def framework_ports(
    traits: Sequence[Trait], generic: GenericList, framework: str | None = None
) -> list[int]:
    """Indexes of the ports the framework listens on by default, best first, distinct values,
    at most `MAX_FRAMEWORK_PORTS`: neither a common web port nor a back-end service's.

    When a deploy file publishes ports, only those count, the main Compose file or Dockerfile
    first (T1.32.i, PentAGI: `docker-compose.yml` publishes 8443 and sets `SERVER_PORT=8443`, so
    the code default 8080 is not what runs, and its add-on stacks' 8000 and 4000 are not it)."""
    out: list[int] = []
    values: set[str] = set()
    tiers = [deploy_tier(t.path) for t in traits if t.kind == "default_port"]
    best = min((x for x in tiers if x is not None), default=None)
    for i in order(traits, generic, framework):
        trait = traits[i]
        if trait.kind != "default_port" or trait.value in COMMON_PORTS or trait.value in values:
            continue
        if best is not None and deploy_tier(trait.path) != best:
            continue
        if trait.value.isdigit() and int(trait.value) in generic.backend_ports:
            continue
        out.append(i)
        values.add(trait.value)
        if len(out) == MAX_FRAMEWORK_PORTS:
            break
    return out


def framework_server(traits: Sequence[Trait]) -> int | None:
    """The `Server` header the framework sets for every response: the index of its trait when
    the code gives exactly one value (Octopus: `server_response_header = "nginx"`)."""
    found = [i for i, trait in enumerate(traits) if trait.kind == "http_server_header"]
    values = {traits[i].value for i in found}
    return found[0] if len(values) == 1 else None


def _framework_variant(
    tool: str,
    traits: Sequence[Trait],
    rule: dict[str, Any],
    ports: Sequence[int],
    server: int | None,
) -> dict[str, Any] | None:
    """`rule` narrowed by the framework-wide settings it lacks: the `Server` header and the
    default ports (one clause, a set when several). Room is made by dropping the rule's last
    clauses, never its first (most distinctive) one."""
    mapper = _mapper(tool)
    render_as = tool if tool in MAPPERS else ATHAR_TOOL
    used_clauses = {
        (c["field"], str(c.get("value"))) for c in rule["clauses"] if c.get("value") is not None
    } | {(c["field"], "") for c in rule["clauses"] if c.get("values") is not None}
    extras: list[tuple[int, str, str | list[str]]] = []
    if server is not None and server not in rule["uses"]:
        clause = mapper(traits[server])
        if clause is not None and not _taken(clause, used_clauses, tool) and _renders(tool, clause):
            extras.append((server, clause[0], clause[1]))
    if ports and not any(traits[i].kind == "default_port" for i in rule["uses"]):
        clause = mapper(traits[ports[0]])
        if clause is not None and not _taken(clause, used_clauses, tool) and _renders(tool, clause):
            values = [traits[i].value for i in ports]
            extras.append((ports[0], clause[0], values if len(values) > 1 else values[0]))
    if not extras:
        return None
    keep = max(1, MAX_CLAUSES - len(extras))
    base = list(zip(rule["uses"], rule["clauses"], strict=True))[:keep]
    clauses: list[tuple[str, str | list[str]]] = [
        (c["field"], c["values"] if c.get("values") is not None else c["value"]) for _, c in base
    ]
    clauses += [(field, value) for _, field, value in extras][: MAX_CLAUSES - len(clauses)]
    try:
        query = _render_set(render_as, clauses)
    except (QueryError, ValueError):
        return None
    taken = {i for i, _, _ in extras}
    cited = {traits[i].path for i in taken}
    if ports and ports[0] in taken:
        cited |= {traits[i].path for i in ports}
    sources = sorted(cited)
    parts = []
    if server is not None and any(i == server for i, _, _ in extras):
        parts.append(f"the Server header {traits[server].value!r}")
    if any(i in ports for i, _, _ in extras):
        parts.append("default port(s) " + ", ".join(traits[i].value for i in ports))
    note = (
        f"Narrowed by the framework's own settings: {' and '.join(parts)}, "
        f"from {', '.join(sources)}."
    )
    return rule | {
        "query": query,
        "clauses": [_clause_out(f, v, tool) for f, v in clauses],
        "uses": [i for i, _ in base] + [i for i, _, _ in extras],
        "variant": "port",
        "port_from": sources[0],
        "note": " ".join(x for x in (NOTES.get(tool, "") if tool in MAPPERS else "", note) if x),
    }


CORE_NOTE = (
    "The same rule without its generic values: one of them may come from another response "
    "than the page a scanner indexes."
)


def _core_variant(
    tool: str, traits: Sequence[Trait], rule: dict[str, Any], generic: GenericList
) -> dict[str, Any] | None:
    """`rule` kept to its distinctive clauses, when generic values narrow it (T1.32.i, analyst
    2026-11-16: a generic value is a building block, never excluded; Strix's banner with its
    root page's `Content-Type: text/html` counted 12 hosts, with its API's
    `application/json` 0)."""
    kept = [(i, c) for i, c in zip(rule["uses"], rule["clauses"], strict=True)
            if not generic.is_generic(traits[i])]  # fmt: skip
    if not kept or len(kept) == len(rule["uses"]):
        return None
    clauses = [(c["field"], c["value"]) for _, c in kept]
    try:
        query = _render(tool if tool in MAPPERS else ATHAR_TOOL, clauses)
    except (QueryError, ValueError):
        return None
    return rule | {
        "query": query,
        "clauses": [_clause_out(f, v, tool) for f, v in clauses],
        "uses": [i for i, _ in kept],
        "variant": "core",
        "note": " ".join(
            x for x in (NOTES.get(tool, "") if tool in MAPPERS else "", CORE_NOTE) if x
        ),
    }


def tool_rules(
    tool: str, traits: Sequence[Trait], generic: GenericList, framework: str | None = None
) -> list[dict[str, Any]]:
    """One tool's rules as `build_rules` shows them (`rules_for`)."""
    return rules_for(tool, traits, generic, framework)


def _choose(
    tool: str, traits: Sequence[Trait], generic: GenericList, framework: str | None = None
) -> list[dict[str, Any]]:
    """The trait choice of one tool (`athar`, an Athar engine's view of it, VirusTotal or
    urlscan): up to `MAX_RULES_PER_TOOL` rules, each from the traits of **one file**, then
    their port variants.

    A scanner matches one service banner at a time, and a framework's surfaces (the operator
    UI, each listener) live in different files and answer on different ports: ANDing a favicon
    from the UI with a title from a listener profile would match nothing (live check
    2026-11-13 on cobbr/Covenant). Files come in the order of their best trait.

    Since T1.32.h (analyst 2026-11-15):
    - a file with no distinctive value may still give a **combination** of generic values with
      an anchor, the framework's default port included; these come after the regular rules;
    - each rule gets a **framework variant** narrowed by the framework-wide settings it lacks,
      which usually live in another file: the default ports as one set (Mythic: the certificate
      in a Dockerfile, 7443 in the CLI's defaults) and the one `Server` header the framework
      sets (Octopus: its profile). Variants do not count against `MAX_RULES_PER_TOOL`.
    """
    files: list[str] = []
    for i in order(traits, generic, framework):
        if traits[i].path not in files:
            files.append(traits[i].path)
    # A framework often ships several favicons (.ico, .svg, PNG sizes) while a server answers
    # `/favicon.ico` with one: the first favicon file keeps its rank, the others go last, so
    # they do not crowd out a listener's own rule (live check 2026-11-13, cobbr/Covenant).
    favicons = [f for f in files if _is_favicon_file(traits, f)]
    files = [f for f in files if f not in favicons[1:]] + favicons[1:]
    ports = framework_ports(traits, generic, framework)
    port_ok = bool(ports) and _mapper(tool)(traits[ports[0]]) is not None
    port = ports[0] if ports else None  # a combination's anchor
    regular: list[dict[str, Any]] = []
    combos: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in files:
        group = {i for i, trait in enumerate(traits) if trait.path == path}
        rule = tool_rule(tool, traits, generic, only=group, framework=framework)
        if rule["query"] is None:
            with_port = group | ({port} if port_ok and port is not None else set())
            rule = tool_rule(
                tool, traits, generic, only=with_port, framework=framework, combination=True
            )
            if rule["query"] is not None and rule["query"] not in seen:
                seen.add(rule["query"])
                combos.append(rule | {"file": path})
            continue
        if rule["query"] in seen:
            continue
        seen.add(rule["query"])
        regular.append(rule | {"file": path})
    out = (regular + combos)[:MAX_RULES_PER_TOOL]
    variants: list[dict[str, Any]] = []
    server = framework_server(traits)
    for rule in out:
        if rule["combination"]:
            continue
        core = _core_variant(tool, traits, rule, generic)
        if core is not None and core["query"] not in seen:
            seen.add(core["query"])
            variants.append(core)
        variant = _framework_variant(tool, traits, rule, ports, server)
        if variant is None or variant["query"] in seen:
            continue
        seen.add(variant["query"])
        variants.append(variant)
    if not out:
        return [tool_rule(tool, traits, generic, only=set())]
    return out + variants


def _engine_rules(
    engine: str, traits: Sequence[Trait], generic: GenericList, framework: str | None
) -> list[dict[str, Any]]:
    """One Athar engine's rules (T2.25.e): `tool_rules` on the Athar conditions the engine
    expresses, each rule converted by `tia.athar.convert`. A rule keeps its metadata (file,
    variant, combination, `missing`); its query, clauses and `uses` are the conversion's (one
    rule per query when the engine needs several), with the converter's fidelity and notes."""
    from tia.athar.convert import ConvertError
    from tia.athar.produce import branch_rules, selection_conversion

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    athar = _choose(engine, traits, generic, framework)
    for rule in athar:
        if not rule.get("query"):
            continue
        selection: dict[str, Any] = {}
        lookup: dict[tuple[str, str], int] = {}
        for index, clause in zip(rule["uses"], rule["clauses"], strict=True):
            value = clause["values"] if clause.get("values") is not None else clause["value"]
            selection[clause["field"]] = value
            for v in value if isinstance(value, list) else [value]:
                lookup[(clause["field"].partition("|")[0], str(v))] = index
        try:
            conversion = selection_conversion(selection, engine)
        except ConvertError:
            continue
        why = [n for n in conversion.notes] if conversion.fidelity != "exact" else []
        note = " ".join(x for x in (NOTES.get(engine, ""), rule.get("note") or "", *why) if x)
        for branch in branch_rules(engine, conversion, lookup):
            if branch["query"] in seen:
                continue
            seen.add(branch["query"])
            out.append(rule | branch | {"note": note})
    if out:
        return out
    empty = next((r for r in athar if not r.get("query")), None)
    missing = empty["missing"] if empty else sorted({t.kind for t in traits})
    return [_empty(engine, missing, any(_engine_mapper(engine)(t) for t in traits))]


def rules_for(
    tool: str,
    traits: Sequence[Trait],
    generic: GenericList | None = None,
    framework: str | None = None,
) -> list[dict[str, Any]]:
    """One tool's rules as `build_rules` shows them: an Athar engine's converted from the
    Athar choice, VirusTotal's and urlscan's from their own mappers."""
    generic = generic or default_generic()
    if tool in MAPPERS:
        return _choose(tool, traits, generic, framework)
    return _engine_rules(tool, traits, generic, framework)


def build_rules(
    traits: Sequence[Trait], generic: GenericList | None = None, framework: str | None = None
) -> dict[str, Any]:
    """Every tool's rule plus the labels the UI shows per trait (indicative, ADR-0007)."""
    generic = generic or default_generic()
    labels = [
        {
            "index": i,
            "generic": generic.is_generic(t),
            "configurable": t.setting == "configurable_default",
            "backend_port": t.kind == "default_port"
            and t.value.isdigit()
            and int(t.value) in generic.backend_ports,
            "tools": [tool for tool in TOOLS if _mapper(tool)(t) is not None],
        }
        for i, t in enumerate(traits)
    ]
    return {
        "rules": [rule for tool in TOOLS for rule in rules_for(tool, traits, generic, framework)],
        "labels": labels,
        "max_clauses": MAX_CLAUSES,
    }
