"""Athar rule -> one query per engine, rendered by TIA's own source validators (ADR-0016 §1-§3).

How a rule becomes queries:
1. Each selection is expanded into a disjunction of conjunctions of **atoms** (one field
   condition: field, operator, values). A list of values stays one atom (an OR set) unless
   `all`; a list of maps is an OR; `keywords` are an OR of contains atoms.
2. The `condition` is put in DNF over selections (`tia.athar.condition.to_dnf`); a negated
   selection is negated atom by atom (De Morgan). Each resulting conjunction is a **branch**.
3. Per engine, every atom is lowered to the engine's typed clauses (`ENGINES` below, the ADR-0016
   §2 matrix), each value through the source client's own validator. An atom the engine cannot
   express is dropped from its branch (Athar's superset rule: the query can only over-match).
   A branch left with no positive clause is **not covered** on that engine: it is left out and
   named, instead of turning the whole OR into "match everything" (Athar refuses the whole
   rule then; TIA keeps the alternatives it can express).
4. Engines that OR across fields (ZoomEye, Censys, Modat, Netlas, FOFA) get one query; Shodan,
   which cannot, gets one query per branch, each counted for free before any search.

Fidelity, per Athar's definitions, from best to worst: `exact`, `approximate` (looser operator:
tokenised text, prefix as substring), `superset` (a part was dropped, or conditions may hold on
two services of one host), then TIA's `partial` (an alternative is not covered, so the queries
can miss what only it finds) and `unsupported` (nothing left).

TIA's own rules (`tia.athar.produce.convert_own`) pass `weak`, which says which conditions are
generic: a branch that lost a condition and keeps only generic ones is **not covered** instead
of `superset` (T2.25.j, measure 2 of T2.25.i: reverse_ssh's alternative lost its body SHA-256
on Shodan and searched `nginx` + `keep-alive` + `text/html`, 27,250,472 hosts). Rules from
elsewhere convert as Athar defines it.

Under `not` only an `exact` atom is kept: a looser operator would exclude too much (spec §10).
Engines that index whole hosts (Censys, Modat) cannot keep two conditions on one service with
TIA's renderers, so a branch with conditions on two fields is `superset` there.
Probe-bound selections are never converted (engines index the baseline probe only), and TIA
never sends a probe.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final

from tia.athar import condition as cond
from tia.athar import fields
from tia.athar import profile as p
from tia.athar.loader import AtharRule
from tia.engine.query import (
    LIST_FILTERS_BY_SOURCE,
    Clause,
    CompositeQuery,
    QueryError,
    render,
)
from tia.gateway.sources.censys import client as censys
from tia.gateway.sources.fofa import syntax as fofa
from tia.gateway.sources.modat import client as modat
from tia.gateway.sources.netlas import client as netlas
from tia.gateway.sources.shodan import client as shodan
from tia.gateway.sources.zoomeye import client as zoomeye

EXACT: Final = "exact"
APPROXIMATE: Final = "approximate"
SUPERSET: Final = "superset"
PARTIAL: Final = "partial"
UNSUPPORTED: Final = "unsupported"
_RANK: Final = {EXACT: 0, APPROXIMATE: 1, SUPERSET: 2}

ENGINES: Final = ("shodan", "zoomeye", "censys", "modat", "netlas", "fofa")
RUNNABLE: Final = frozenset({"shodan", "zoomeye", "censys", "modat", "netlas"})
HOST_LEVEL: Final = frozenset({"censys", "modat"})  # one record per host in TIA's renderers
OR_JOIN: Final = {
    "zoomeye": " || ",
    "censys": " or ",
    "modat": " or ",
    "netlas": " OR ",
    "fofa": " || ",
}
MAX_QUERY_CHARS: Final = {
    "shodan": shodan.MAX_QUERY_CHARS,
    "zoomeye": zoomeye.MAX_QUERY_CHARS,
    "censys": censys.MAX_QUERY_CHARS,
    "modat": modat.MAX_QUERY_CHARS,
    "netlas": netlas.MAX_QUERY_CHARS,
    "fofa": 1000,
}
MAX_LOWERED: Final = 64  # sub-branches per engine after splitting value sets (safety cap)
# TIA's validators refuse quotes, backslashes and control characters rather than escape them
# (ADR-0006). A text value holding one is searched by its parts between them (each part is a
# necessary condition, so the query can only over-match): at most this many, each with at
# least two letters or digits.
_REFUSED: Final = re.compile(r'["\\\x00-\x1f\x7f]+')
MAX_FRAGMENTS: Final = 4

Triple = tuple[str, Any, str]  # (engine field, value or [values], TIA op)
# (Athar field, operator, value) -> True when the condition alone names nothing (a default).
Weak = Callable[[str, str, str], bool]


class ConvertError(ValueError):
    pass


# --- atoms -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Atom:
    field: str  # Athar field, or "keywords"
    op: str  # exact | contains | startswith | endswith | re | exists | gt… | cidr
    values: tuple[str, ...]  # an OR set (AND when negated: none of them)
    cased: bool = False
    hexed: bool = False
    probe: str = p.DEFAULT_PROBE
    negated: bool = False

    def negate(self) -> Atom:
        return replace(self, negated=not self.negated)


Conj = tuple[Atom, ...]


def _has_wildcard(value: str) -> bool:
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            i += 2
            continue
        if value[i] in "*?":
            return True
        i += 1
    return False


def _unescape(value: str) -> str:
    return value.replace("\\*", "*").replace("\\?", "?").replace("\\\\", "\\")


def _field_dnf(key: str, value: Any, probe: str) -> list[Conj]:
    name, *mods = key.split("|")
    op = next((m for m in mods if m in p.OPERATORS), EXACT)
    cased, hexed, every = "cased" in mods, "hex" in mods, "all" in mods
    if value is None:
        return [(Atom(name, "exists", ("false",), probe=probe),)]
    values = [str(v) for v in (value if isinstance(value, list) else [value])]
    if op == "exists":
        return [(Atom(name, "exists", (values[0].lower(),), probe=probe),)]
    if every:
        return [tuple(Atom(name, op, (v,), cased, hexed, probe) for v in values)]
    return [(Atom(name, op, tuple(values), cased, hexed, probe),)]


def _product(parts: Sequence[list[Conj]]) -> list[Conj]:
    out: list[Conj] = [()]
    for part in parts:
        if len(out) * max(len(part), 1) > cond.DNF_HARD_CAP:
            raise ConvertError(f"the rule expands to more than {cond.DNF_HARD_CAP} branches")
        out = [a + b for a in out for b in part]
    return out


def _selection_dnf(value: Any) -> list[Conj]:
    if isinstance(value, dict):
        probe = str(value.get("probe", p.DEFAULT_PROBE))
        parts = [_field_dnf(k, v, probe) for k, v in value.items() if k != "probe"]
        return _product(parts)
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return [c for item in value for c in _selection_dnf(item)]
    words = value if isinstance(value, list) else [value]
    return [(Atom("keywords", "contains", (str(w),)),) for w in words]


def _negate(dnf: list[Conj]) -> list[Conj]:
    """not (A1 or A2 …) with Ai = (a1 and a2 …) -> product over i of (not a1 or not a2 …)."""
    return _product([[(atom.negate(),) for atom in conj] for conj in dnf])


@dataclass(frozen=True)
class RuleBranch:
    atoms: Conj
    selections: tuple[str, ...]  # the positive selections it comes from (for naming)


def branches(rule: AtharRule) -> list[RuleBranch]:
    """The rule's condition as a disjunction of atom conjunctions."""
    selections = rule.selections
    node = cond.parse(str(rule.condition), list(selections))
    dnfs = {name: _selection_dnf(value) for name, value in selections.items()}
    out: list[RuleBranch] = []
    seen: set[frozenset[Atom]] = set()
    for literals in cond.to_dnf(node):
        parts = [dnfs[name] if positive else _negate(dnfs[name]) for name, positive in literals]
        for conj in _product(parts):
            atoms = frozenset(conj)
            if any(a.negate() in atoms for a in atoms) or atoms in seen:
                continue
            seen.add(atoms)
            names = tuple(sorted(name for name, positive in literals if positive))
            out.append(RuleBranch(tuple(dict.fromkeys(conj)), names))
    return out


# --- engine field map (ADR-0016 §2) ----------------------------------------------------------


@dataclass(frozen=True)
class Target:
    field: str
    text: bool  # free text: contains and exact semantics; else a value (hash, number)
    contains: tuple[str, str] | None = None  # (TIA op, fidelity) for Athar `contains`
    exact: tuple[str, str] | None = None  # (TIA op, fidelity) for a bare value
    value: Callable[[str, str], str] | None = None  # (Athar field, value) -> engine value
    note: str = ""


def _text(
    engine_field: str,
    contains: str | None,
    exact: tuple[str, str] | None,
    *,
    value: Callable[[str, str], str] | None = None,
    note: str = "",
) -> Target:
    return Target(
        engine_field, True, None if contains is None else ("eq", contains), exact, value, note
    )


def _value(engine_field: str) -> Target:
    return Target(engine_field, False, None, ("eq", EXACT))


# Engine fields that hold headers as text (T2.25.h): Shodan's and Censys's full text, the
# ZoomEye and FOFA header block. A header's presence is searched there as `Name:`.
_HEADER_TEXT_FIELDS: Final = frozenset({"text", "http.header", "header"})


def _header_name(athar_field: str) -> str:
    return "-".join(w.capitalize() for w in athar_field[len(fields.HEADER_PREFIX) :].split("-"))


def _header_line(athar_field: str, value: str) -> str:
    return f"{_header_name(athar_field)}: {value}"


def _as_is(athar_field: str, value: str) -> str:
    return value


_CERT_TEXT = "searched in the whole certificate text"
_BODY = "engines index only part of large bodies: a body condition can miss hosts"

ENGINE_FIELDS: Final[dict[str, dict[str, Target]]] = {
    "shodan": {
        "http.title": _text("http.title", APPROXIMATE, ("eq", APPROXIMATE)),
        "http.body": _text("http.html", APPROXIMATE, ("eq", APPROXIMATE), note=_BODY),
        "http.body.mmh3": _value("http.html_hash"),
        "http.favicon.mmh3": _value("http.favicon.hash"),
        "http.status_code": _value("http.status"),
        "http.headers.*": _text(
            "text", APPROXIMATE, ("eq", APPROXIMATE), value=_header_line, note="full text"
        ),
        "http.headers_raw": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.jarm": _value("ssl.jarm"),
        "tls.ja3s": _value("ssl.ja3s"),
        "tls.cert.subject.cn": _text("ssl.cert.subject.cn", APPROXIMATE, ("eq", APPROXIMATE)),
        "tls.cert.issuer.cn": _text("ssl.cert.issuer.cn", APPROXIMATE, ("eq", APPROXIMATE)),
        "tls.cert.subject.o": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.o": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.subject.dn": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.dn": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.sha1": _value("ssl.cert.fingerprint"),
        "tls.alpn": _value("ssl.alpn"),
        "service.port": _value("port"),
        "service.banner": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "ssh.banner": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "keywords": _text("text", APPROXIMATE, None, note="full text"),
    },
    "zoomeye": {
        "http.title": _text("title", EXACT, ("eq", APPROXIMATE)),
        "http.body": _text("http.body", EXACT, ("eq", APPROXIMATE), note=_BODY),
        "http.headers.server": _text("http.header.server", EXACT, ("eq", APPROXIMATE)),
        "http.headers.*": _text(
            "http.header",
            APPROXIMATE,
            ("eq", APPROXIMATE),
            value=_as_is,
            note="searched in the whole header block",
        ),
        "http.headers_raw": _text("http.header", APPROXIMATE, ("eq", APPROXIMATE)),
        "http.favicon.mmh3": _value("iconhash"),
        "http.favicon.md5": _value("iconhash"),
        "tls.jarm": _value("ssl.jarm"),
        "tls.cert.sha1": _value("ssl.cert.fingerprint"),
        "tls.cert.subject.cn": _text("ssl.cert.subject.cn", EXACT, ("eq", APPROXIMATE)),
        "tls.cert.issuer.cn": _text("ssl.cert.issuer.cn", EXACT, ("eq", APPROXIMATE)),
        "tls.cert.subject.o": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.o": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.subject.dn": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.dn": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.san": _text("ssl", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "service.port": _value("port"),
    },
    "censys": {
        "http.title": _text(
            "host.services.endpoints.http.html_title", APPROXIMATE, ("eq", APPROXIMATE)
        ),
        "http.body": _text(
            "host.services.endpoints.http.body", APPROXIMATE, ("eq", APPROXIMATE), note=_BODY
        ),
        "http.body.sha256": _value("host.services.endpoints.http.body_hash_sha256"),
        "http.favicon.md5": _value("host.services.endpoints.http.favicons.hash_md5"),
        "http.favicon.sha256": _value("host.services.endpoints.http.favicons.hash_sha256"),
        "http.headers.*": _text(
            "text", APPROXIMATE, ("eq", APPROXIMATE), value=_header_line, note="full text"
        ),
        "http.headers_raw": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.jarm": _value("host.services.jarm.fingerprint"),
        "tls.ja3s": _value("host.services.tls.ja3s"),
        "tls.cert.sha256": _value("host.services.cert.fingerprint_sha256"),
        "tls.cert.sha1": _value("host.services.cert.fingerprint_sha1"),
        "tls.cert.subject.o": _text(
            "host.services.cert.parsed.subject.organization", APPROXIMATE, ("eq", APPROXIMATE)
        ),
        "tls.cert.issuer.o": _text(
            "host.services.cert.parsed.issuer.organization", APPROXIMATE, ("eq", APPROXIMATE)
        ),
        "tls.cert.subject.cn": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.cert.issuer.cn": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.cert.subject.dn": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.cert.issuer.dn": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "tls.cert.san": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "service.port": _value("host.services.port"),
        "service.banner": _text("text", APPROXIMATE, ("eq", APPROXIMATE), note="full text"),
        "keywords": _text("text", APPROXIMATE, None, note="full text"),
    },
    "modat": {
        "http.title": _text("http.title", EXACT, ("exact", EXACT)),
        "http.body": _text(
            "http.body", APPROXIMATE, ("eq", APPROXIMATE), note="Modat matches whole words"
        ),
        "http.body.sha256": _value("http.body_sha256"),
        "http.body.mmh3": _value("http.body_mmh3"),
        "http.favicon.mmh3": _value("http.favicon.mmh3"),
        "http.favicon.sha256": _value("http.favicon.sha256"),
        "http.status_code": _value("http.status_code"),
        "http.headers.*": _text("http.headers", EXACT, ("exact", EXACT), value=_header_line),
        "http.headers_raw": _text("banner", APPROXIMATE, ("eq", APPROXIMATE)),
        "service.banner": _text("banner", APPROXIMATE, ("eq", APPROXIMATE)),
        "keywords": _text("banner", APPROXIMATE, None),
        "tls.jarm": _value("tls.jarm"),
        "tls.cert.sha256": _value("tls.fingerprint_sha256"),
        "tls.cert.sha1": _value("tls.fingerprint_sha1"),
        "tls.cert.subject.cn": _text("tls.subject.common_name", EXACT, ("exact", EXACT)),
        "tls.cert.issuer.cn": _text("tls.issuer.common_name", EXACT, ("exact", EXACT)),
        "tls.cert.subject.o": _text("tls.subject.organization", EXACT, ("exact", EXACT)),
        "tls.cert.issuer.o": _text("tls.issuer.organization", EXACT, ("exact", EXACT)),
        "tls.cert.subject.dn": _text("tls.raw_subject", APPROXIMATE, ("eq", APPROXIMATE)),
        "tls.cert.issuer.dn": _text("tls.raw_issuer", APPROXIMATE, ("eq", APPROXIMATE)),
        "tls.cert.san": _text("tls.extensions.subject_alt_name.dns", EXACT, ("exact", EXACT)),
        "ssh.banner": _text("ssh.server_id", EXACT, ("exact", EXACT)),
        "service.port": _value("port"),
    },
    "netlas": {
        "http.title": _text("http.title", APPROXIMATE, ("eq", APPROXIMATE)),
        "http.body": _text("http.body", APPROXIMATE, ("eq", APPROXIMATE), note=_BODY),
        "http.body.sha256": _value("http.body_sha256"),
        "http.favicon.sha256": _value("http.favicon.hash_sha256"),
        "http.headers.server": _text("http.headers.server", APPROXIMATE, ("eq", APPROXIMATE)),
        "tls.jarm": _value("jarm"),
        "service.port": _value("port"),
    },
    "fofa": {
        "http.title": _text("title", EXACT, ("eq", APPROXIMATE)),
        "http.body": _text("body", EXACT, ("eq", APPROXIMATE), note=_BODY),
        "http.headers.server": _text("server", None, ("eq", EXACT)),  # FOFA `server==`
        "http.headers.*": _text(
            "header",
            APPROXIMATE,
            ("eq", APPROXIMATE),
            value=_as_is,
            note="searched in the whole header block",
        ),
        "http.headers_raw": _text("header", APPROXIMATE, ("eq", APPROXIMATE)),
        "http.favicon.mmh3": _value("icon_hash"),
        "tls.jarm": _value("jarm"),
        "tls.cert.issuer.cn": _text("cert.issuer.cn", EXACT, ("eq", APPROXIMATE)),
        "tls.cert.subject.cn": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.subject.o": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.o": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.subject.dn": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.issuer.dn": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "tls.cert.san": _text("cert", APPROXIMATE, ("eq", APPROXIMATE), note=_CERT_TEXT),
        "service.port": _value("port"),
        "service.banner": _text("banner", APPROXIMATE, ("eq", APPROXIMATE)),
        "keywords": _text("banner", APPROXIMATE, None),
    },
}
_ENGINE_ALLOWLIST: Final[dict[str, frozenset[str]]] = {
    "shodan": frozenset(shodan.FILTERS),
    "zoomeye": frozenset(zoomeye.FIELDS),
    "censys": frozenset(censys.FIELDS),
    "modat": frozenset(modat.FIELDS),
    "netlas": frozenset(netlas.FIELDS),
    "fofa": frozenset(fofa.FIELDS),
}
_CLAUSE_RENDER: Final[dict[str, Callable[[Any], str]]] = {
    "shodan": shodan.render_clause,
    "zoomeye": zoomeye.render_clause,
    "censys": censys.render_clause,
    "modat": modat.render_clause,
    "netlas": netlas.render_clause,
    "fofa": lambda item: fofa.render_query([(item[0], item[1])]),
}


def _target(engine: str, athar_field: str) -> Target | None:
    table = ENGINE_FIELDS[engine]
    if athar_field in table:
        return table[athar_field]
    owner = fields.engine_specific(athar_field)
    if owner is not None:
        name = athar_field.split(".", 1)[1]
        if owner == engine and name in _ENGINE_ALLOWLIST[engine]:
            return _value(name)
        return None
    if athar_field.startswith(fields.HEADER_PREFIX):
        return table.get("http.headers.*")
    return None


# --- lowering --------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Lowered:
    variants: list[list[Triple]]  # OR of AND clause lists
    fidelity: str
    note: str = ""


def _worse(a: str, b: str) -> str:
    return a if _RANK[a] >= _RANK[b] else b


def _ok(engine: str, triple: Triple) -> bool:
    """Whether the engine's own validator accepts the clause (a `neq` is probed as `eq`)."""
    if engine == "fofa" and triple[2] not in ("eq", "exact"):
        return False  # TIA's FOFA syntax renders (field, value) pairs with a fixed operator
    item = (triple[0], triple[1]) if engine == "fofa" else triple
    probe = (item[0], item[1], "eq") if engine != "fofa" and triple[2] == "neq" else item
    try:
        _CLAUSE_RENDER[engine](list(probe))
    except (ValueError, KeyError, TypeError):
        return False
    return True


def _lower(engine: str, atom: Atom) -> _Lowered | str:
    """One atom -> engine clauses, or the reason it is dropped."""
    if atom.probe != p.DEFAULT_PROBE:
        return "a custom probe: engines index the baseline probe only"
    target = _target(engine, atom.field)
    if target is None:
        return f"{engine} has no field for {atom.field}"
    if atom.op == "cidr" or atom.hexed:
        return (
            f"`{atom.op if not atom.hexed else 'hex'}` on {atom.field} is not rendered for {engine}"
        )
    if atom.op == "re":
        return _lower_regex(engine, atom, target)
    if atom.op in _COMPARE:
        return _lower_compare(engine, atom, target)
    if atom.op == "exists":
        return _lower_exists(engine, atom, target)
    if any(_has_wildcard(v) for v in atom.values):
        return f"a wildcard value on {atom.field} is not rendered for {engine}"
    if atom.op in p.TEXT_POSITIONS and target.text and target.contains is None:
        fallback = ENGINE_FIELDS[engine].get("http.headers.*")
        if atom.field.startswith(fields.HEADER_PREFIX) and fallback is not None:
            target = fallback  # e.g. FOFA: `server==` is exact, the header block holds the rest
    if atom.op in p.TEXT_POSITIONS:
        if not target.text or target.contains is None:
            return f"{engine} cannot search part of {atom.field}"
        op, fidelity = target.contains
        if atom.op != "contains":
            fidelity = _worse(fidelity, APPROXIMATE)  # a prefix or suffix searched as a substring
    else:
        if target.exact is None:
            return f"{engine} cannot match the whole value of {atom.field}"
        op, fidelity = target.exact
    if atom.cased and target.text:
        fidelity = _worse(fidelity, APPROXIMATE)
    if atom.negated and (fidelity != EXACT or op != "eq"):
        # `neq` renders the negation of the engine's `eq`: only an exact `eq` negates safely
        # (Modat's `not field~v` is the negation of contains, not of `field=v`).
        return f"a looser match of {atom.field} under `not` would exclude too much"
    if engine == "fofa" and atom.negated:
        return "TIA's FOFA syntax has no negation"
    values = [
        (target.value or _as_is)(atom.field, _unescape(v)) for v in dict.fromkeys(atom.values)
    ]
    triples = [(target.field, v, "neq" if atom.negated else op) for v in values]
    if not all(_ok(engine, t) for t in triples):
        if atom.negated or not target.text:
            return f"a value of {atom.field} is refused by {engine}'s validator"
        variants = []
        for value in values:
            parts = _fragments(engine, target.field, value)
            if not parts:
                return f"a value of {atom.field} is refused by {engine}'s validator"
            variants.append(
                [
                    (target.field, part, target.contains[0] if target.contains else op)
                    for part in parts
                ]
            )
        note = f"a value of {atom.field} holding quotes is searched by its parts between them"
        return _Lowered(variants, SUPERSET, note)
    if atom.negated:
        return _Lowered([triples], fidelity, target.note)
    lists = LIST_FILTERS_BY_SOURCE.get(engine, set())
    if len(values) > 1 and op == "eq" and target.field in lists and engine != "fofa":
        return _Lowered([[(target.field, values, "in")]], fidelity, target.note)
    return _Lowered([[t] for t in triples], fidelity, target.note)


_COMPARE: Final = frozenset({"gt", "gte", "lt", "lte"})
_COMPLEMENT: Final = {"gt": "lte", "gte": "lt", "lt": "gte", "lte": "gt"}


def _lower_regex(engine: str, atom: Atom, target: Target) -> _Lowered | str:
    """`re` -> Censys `=~` / Modat `=~` or `==~` where the field takes one (T2.25.c2). The
    engines' dialects are not RE2, so it is `approximate`; never under `not`."""
    if not target.text or target.value not in (None, _as_is):
        return f"{engine} cannot search {atom.field} with a regex"
    if atom.negated:
        return f"a regex on {atom.field} under `not` would exclude too much"
    triples = [(target.field, v, "regex") for v in dict.fromkeys(atom.values)]
    if not all(_ok(engine, t) for t in triples):
        return f"`re` on {atom.field} is not rendered for {engine}"
    return _Lowered([[t] for t in triples], APPROXIMATE, f"{engine}'s regex dialect is not RE2")


def _lower_compare(engine: str, atom: Atom, target: Target) -> _Lowered | str:
    """`gt`/`gte`/`lt`/`lte` -> the engine's comparison on a number field; under `not`, the
    complement (`not > 5` is `<= 5`)."""
    if target.text:
        return f"{engine} cannot compare {atom.field}"
    op = _COMPLEMENT[atom.op] if atom.negated else atom.op
    triples = [(target.field, v, op) for v in dict.fromkeys(atom.values)]
    if not all(_ok(engine, t) for t in triples):
        return f"`{atom.op}` on {atom.field} is not rendered for {engine}"
    if atom.negated:  # not (a or b) = not a and not b
        return _Lowered([triples], EXACT)
    return _Lowered([[t] for t in triples], EXACT)


def _lower_exists(engine: str, atom: Atom, target: Target) -> _Lowered | str:
    """`exists` -> Censys `field:*` (present) or `not (field:*)` (absent).

    T2.25.h: a header's presence on an engine that searches headers as text (Shodan and Censys
    full text, the ZoomEye and FOFA header block) is the phrase `Name:`, approximate (the
    words may sit elsewhere in the text); never under `not`. Modat's key/value group cannot
    test one header for presence alone (Athar spec §10, `main` 2026-11-30): refused there."""
    present = (atom.values[0] == "true") != atom.negated
    if atom.field.startswith(fields.HEADER_PREFIX) and target.text:
        if not present or atom.negated:
            return f"{engine} cannot test whether {atom.field} is absent"
        if target.contains is None or target.field not in _HEADER_TEXT_FIELDS:
            return f"{engine} cannot test whether {atom.field} is present"
        triple = (target.field, f"{_header_name(atom.field)}:", target.contains[0])
        if not _ok(engine, triple):
            return f"`exists` on {atom.field} is not rendered for {engine}"
        return _Lowered([[triple]], APPROXIMATE, f"{atom.field} searched as its name in the text")
    if target.text and target.field == "text":
        return f"{engine} cannot test whether {atom.field} is present"
    triple = (target.field, "true" if present else "false", "exists")
    if not _ok(engine, triple):
        return f"`exists` on {atom.field} is not rendered for {engine}"
    return _Lowered([[triple]], EXACT)


def _fragments(engine: str, engine_field: str, value: str) -> list[str]:
    parts = [s.strip(" ,;=") for s in _REFUSED.split(value)]
    good = [
        s
        for s in parts
        if sum(c.isalnum() for c in s) >= 2 and _ok(engine, (engine_field, s, "eq"))
    ]
    return sorted(good, key=len, reverse=True)[:MAX_FRAGMENTS]


# --- results ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Branch:
    selections: tuple[str, ...]
    clauses: tuple[Triple, ...]
    text: str
    fidelity: str
    query: CompositeQuery | None  # the typed query (None for render-only FOFA)
    atoms: tuple[Atom, ...] = ()  # the atom each clause comes from (T2.25.d provenance)


@dataclass(frozen=True)
class Conversion:
    engine: str
    fidelity: str
    queries: tuple[str, ...]  # what to run, in order (one, or one per branch on Shodan)
    branches: tuple[Branch, ...]
    uncovered: tuple[str, ...]  # selections whose alternative this engine cannot express
    notes: tuple[str, ...]
    choose: bool = False  # more Shodan queries than MAX_BRANCHES: the analyst picks
    runnable: bool = True


def upper_bound(conversion: Conversion) -> bool:
    """Whether a count on this engine can only be an upper bound of the rule (T2.33): an
    alternative's render is a `superset` (a part of the rule was dropped, or its conditions may
    hold on two services of a host), so the engine counts at least what the rule matches. The
    overall fidelity hides it behind `partial`, so the branches are read."""
    return any(b.fidelity == SUPERSET for b in conversion.branches)


def engine_view(conversion: Conversion) -> dict[str, Any]:
    """One engine's render as the API shows it (rules, previews, outcomes): the same keys
    everywhere. `alternatives` is what a count sends, one request each."""
    return {
        "fidelity": conversion.fidelity,
        "queries": list(conversion.queries),
        "uncovered": list(conversion.uncovered),
        "notes": list(conversion.notes),
        "runnable": conversion.runnable,
        "choose": conversion.choose,
        "alternatives": len(conversion.branches),
        "upper_bound": upper_bound(conversion),
    }


_CENSYS_SERVICE: Final = "host.services."


def _groupable(engine: str, triples: list[Triple]) -> bool:
    """Censys groups only `host.services.*` fields (not the full-text `text`); Modat any."""
    if engine == "censys":
        return all(f.startswith(_CENSYS_SERVICE) for f, _, _ in triples)
    return engine == "modat"


def _render(
    engine: str, triples: list[Triple], same_service: bool = False
) -> tuple[str, CompositeQuery | None]:
    """The typed query and its canonical render (one-service groups rendered by the clients:
    Censys `host.services: ( … )`, Modat `same_service( … )`, T2.25.c2)."""
    if engine == "fofa":
        return fofa.render_query([(f, str(v)) for f, v, _ in triples]), None
    clauses = [
        Clause.model_validate({"field": f, "op": op, "values" if op == "in" else "value": v})
        for f, v, op in triples
    ]
    query = CompositeQuery.model_validate(
        {"source": engine, "clauses": clauses, "facets": [], "same_service": same_service}
    )
    return render(list(triples), engine, same_service=same_service), query


def _weak_atom(atom: Atom, weak: Weak) -> bool:
    return not atom.negated and all(weak(atom.field, atom.op, v) for v in atom.values)


def convert_engine(
    rule: AtharRule,
    engine: str,
    rule_branches: list[RuleBranch],
    weak: Weak | None = None,
) -> Conversion:
    notes: list[str] = []
    out: list[Branch] = []
    uncovered: list[str] = []
    for rb in rule_branches:
        fidelity = EXACT
        dropped = False
        parts: list[list[list[tuple[Triple, Atom]]]] = []
        for atom in rb.atoms:
            lowered = _lower(engine, atom)
            if isinstance(lowered, str):
                notes.append(lowered)
                fidelity = SUPERSET
                dropped = True
                continue
            fidelity = _worse(fidelity, lowered.fidelity)
            if lowered.note:
                notes.append(lowered.note)
            parts.append([[(t, atom) for t in variant] for variant in lowered.variants])
        tagged: list[list[tuple[Triple, Atom]]] = [[]]
        for variants in parts:
            tagged = [a + b for a in tagged for b in variants]
            if len(tagged) > MAX_LOWERED:
                raise ConvertError("the rule expands to too many queries")
        kept = False
        for pairs in tagged:
            # two atoms can render the same clause (subject and issuer O both as Shodan's
            # `ssl:` full text): keep one, the query means the same
            unique_pairs: dict[tuple[Any, ...], tuple[Triple, Atom]] = {}
            for triple, atom in pairs:
                unique_pairs.setdefault(_key(triple), (triple, atom))
            pairs = list(unique_pairs.values())
            sub = [t for t, _ in pairs]
            if not any(op != "neq" and not (op == "exists" and v == "false") for _, v, op in sub):
                continue
            if (
                dropped
                and weak is not None
                and all(_weak_atom(a, weak) for _, a in pairs if not a.negated)
            ):
                notes.append(
                    f"only generic conditions are left on {engine} once the others are dropped"
                )
                continue
            branch_fidelity = fidelity
            grouped = engine in HOST_LEVEL and len({f for f, _, _ in sub}) > 1
            if grouped and not _groupable(engine, sub):
                grouped = False
                branch_fidelity = SUPERSET
                notes.append(f"{engine} indexes hosts: the conditions may hold on two services")
            if rule.target.tls in ("required", "none") and not any(
                a.field.startswith("tls.") for a in rb.atoms
            ):
                branch_fidelity = SUPERSET
                notes.append(f"{engine} queries cannot require tls: {rule.target.tls}")
            if len(sub) > 8:
                notes.append(f"a branch needs more than 8 clauses on {engine}")
                continue
            try:
                text, query = _render(engine, sub, grouped)
            except (QueryError, ValueError):
                notes.append(f"a branch could not be rendered for {engine}")
                continue
            kept = True
            out.append(
                Branch(
                    rb.selections,
                    tuple(sub),
                    text,
                    branch_fidelity,
                    query,
                    tuple(a for _, a in pairs),
                )
            )
        if not kept:
            uncovered.extend(rb.selections or ("(a branch of exclusions only)",))
    unique: dict[str, Branch] = {}
    for b in out:
        unique.setdefault(b.text, b)
    kept_branches = _absorb(tuple(unique.values()))
    uncovered_names = tuple(dict.fromkeys(u for u in uncovered if not _covered(u, kept_branches)))
    if not kept_branches:
        return Conversion(
            engine,
            UNSUPPORTED,
            (),
            (),
            uncovered_names,
            tuple(dict.fromkeys(notes + ["nothing convertible is left"])),
            runnable=engine in RUNNABLE,
        )
    fidelity = EXACT
    for b in kept_branches:
        fidelity = _worse(fidelity, b.fidelity)
    if uncovered_names:
        notes.append(
            f"not covered on {engine}: {', '.join(uncovered_names)} "
            "(the queries miss what only these alternatives find)"
        )
        fidelity = PARTIAL
    queries = _join(engine, kept_branches, notes)
    return Conversion(
        engine,
        fidelity,
        queries,
        kept_branches,
        uncovered_names,
        tuple(dict.fromkeys(notes)),
        choose=engine == "shodan" and len(queries) > p.MAX_BRANCHES,
        runnable=engine in RUNNABLE,
    )


def _key(triple: Triple) -> tuple[str, Any, str]:
    f, v, op = triple
    return f, tuple(v) if isinstance(v, list) else v, op


def _absorb(kept: tuple[Branch, ...]) -> tuple[Branch, ...]:
    """In an OR, a branch whose clauses include another branch's is redundant (A or (A and B)
    is A): drop it. Its selections stay covered by the broader branch."""
    sets = [frozenset(_key(t) for t in b.clauses) for b in kept]
    out = []
    for i, b in enumerate(kept):
        broader = [j for j, s in enumerate(sets) if j != i and s < sets[i]]
        if broader:
            j = broader[0]
            kept_j = kept[j]
            kept = tuple(
                replace(
                    kept_j, selections=tuple(sorted(set(kept_j.selections) | set(b.selections)))
                )
                if k == j
                else x
                for k, x in enumerate(kept)
            )
            continue
        out.append(i)
    return tuple(kept[i] for i in out)


def _covered(selection: str, kept: tuple[Branch, ...]) -> bool:
    return any(selection in b.selections for b in kept)


def _join(engine: str, kept: tuple[Branch, ...], notes: list[str]) -> tuple[str, ...]:
    texts = [b.text for b in kept]
    if len(texts) == 1 or engine not in OR_JOIN:
        return tuple(texts)
    joined = OR_JOIN[engine].join(f"({t})" for t in texts)
    if len(joined) > MAX_QUERY_CHARS[engine]:
        notes.append(f"the OR of the branches is too long for {engine}: one query each")
        return tuple(texts)
    return (joined,)


@dataclass(frozen=True)
class RuleConversion:
    rule_id: str
    engines: dict[str, Conversion] = field(default_factory=dict)


def convert(
    rule: AtharRule, engines: Sequence[str] = ENGINES, *, weak: Weak | None = None
) -> RuleConversion:
    """The rule, rendered for each engine (raises `ConvertError` on a rule TIA cannot expand).
    `weak`: see the module docstring (TIA's own rules only)."""
    unknown = [e for e in engines if e not in ENGINE_FIELDS]
    if unknown:
        raise ConvertError(f"unknown engine {unknown[0]!r}")
    try:
        rule_branches = branches(rule)
    except cond.ConditionError as exc:
        raise ConvertError(str(exc)) from None
    return RuleConversion(
        rule.id, {e: convert_engine(rule, e, rule_branches, weak) for e in engines}
    )


# --- the other way: one engine query -> an Athar rule (ADR-0016 §5 "Convert to Athar") -------

# Which Athar field an engine field stands for, when several share it (full text first).
_REVERSE_PREFERRED: Final[dict[str, dict[str, str]]] = {
    "shodan": {"text": "keywords", "ssl": "tls.cert.subject.dn"},
    "censys": {"text": "keywords"},
    "zoomeye": {"ssl": "tls.cert.subject.dn", "http.header": "http.headers_raw"},
    "modat": {"banner": "service.banner", "http.headers": "http.headers.*"},
    "fofa": {
        "cert": "tls.cert.subject.dn",
        "header": "http.headers_raw",
        "banner": "service.banner",
    },
}


def reverse_field(engine: str, engine_field: str) -> str | None:
    """The Athar field an engine field renders, or None (then `x-<engine>.<field>`)."""
    preferred = _REVERSE_PREFERRED.get(engine, {}).get(engine_field)
    if preferred is not None:
        return preferred
    for athar_field, target in ENGINE_FIELDS[engine].items():
        if target.field == engine_field and athar_field != "http.headers.*":
            return athar_field
    return None


def detection_from_triples(engine: str, triples: Sequence[Triple]) -> dict[str, Any]:
    """Typed engine clauses (one AND query) -> an Athar `detection` (code-built, ADR-0016 §4).

    A text field searched by `eq` becomes `|contains`, `exact` a bare value, `in` a value list,
    `neq` a `filter` selection under `and not`. Full-text search becomes `keywords`; Modat's
    header group `Name: value` becomes `http.headers.<name>`; a field with no taxonomy name
    becomes `x-<engine>.<field>`. Raises `ConvertError`."""
    maps: dict[str, dict[str, Any]] = {"selection": {}, "filter": {}}
    words: dict[str, list[str]] = {"keywords": [], "filter_keywords": []}
    for engine_field, value, op in triples:
        values = [str(v) for v in value] if isinstance(value, list) else [str(value)]
        negated = op == "neq"
        athar_field = reverse_field(engine, engine_field) or f"x-{engine}.{engine_field}"
        if athar_field == "keywords":
            words["filter_keywords" if negated else "keywords"].extend(values)
            continue
        if athar_field == "http.headers.*":
            name, sep, rest = values[0].partition(":")
            if not sep or len(values) != 1:
                raise ConvertError("a header clause is one `Name: value` line")
            athar_field, values = fields.HEADER_PREFIX + name.strip().lower(), [rest.strip()]
        target = _target(engine, athar_field)
        key = athar_field
        if target is not None and target.text and op in ("eq", "in", "neq"):
            key = f"{athar_field}|contains"
        bucket = maps["filter" if negated else "selection"]
        if key in bucket:
            raise ConvertError("the same field twice in one query")
        bucket[key] = values if len(values) > 1 else values[0]
    positive = [n for n in ("selection", "keywords") if maps.get(n) or words.get(n)]
    negative = [n for n in ("filter", "filter_keywords") if maps.get(n) or words.get(n)]
    if not positive:
        raise ConvertError("a query needs a positive clause")
    detection: dict[str, Any] = {}
    for name in positive + negative:
        detection[name] = maps[name] if name in maps else words[name]
    condition = " and ".join(positive)
    if negative:
        condition += " and not " + (negative[0] if len(negative) == 1 else "1 of filter*")
    detection["condition"] = condition
    return detection
