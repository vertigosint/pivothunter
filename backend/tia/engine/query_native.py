"""Native query syntax behind a parser gate (ADR-0006 decision 2, T2.18.d/.f).

The analyst and the planner may write each engine's own query syntax. Nothing they write is ever
sent to the source: the string is lexed and parsed here (hand-written lexer + recursive descent,
no `eval`, no regex pass-through), every field must be on the source allowlist, every value goes
through the field's own validator, and the query is re-rendered canonically by the source client
(`tia.gateway.sources.<source>.client.render_query`). Anything the parser does not recognise is
refused with a short, safe message. Unknown fields must be refused by the parser itself: Shodan
answers `total: 0` for an unknown filter instead of an error.

Grammars (each source pack's `references/syntax.md`; official docs + live probes 2026-11-05):

- **Shodan** (T2.18.d):
      query  := term (whitespace term)*
      term   := "-" filter ":" value | filter ":" value | quoted-phrase | bare-word
      value  := "…" (no escape sequence inside quotes) | bare (comma list where the filter
               allows it; ">N" / "<N" comparisons on numeric filters)
      filter := [a-z][a-z0-9_.]{1,40} on the allowlist (`text` = full-text pseudo-field)
      entity references: `filter:@E12`, resolved by the caller through `refs`
- **Censys CenQL** (T2.18.f, AND/NOT subset):
      query  := term (("and")? term)*          # juxtaposition is AND; `or` is refused
      term   := "not" clause | clause
      clause := "(" simple ")" | simple
      simple := field ":" value | field "=" value | quoted-phrase | bare-word
      value  := '…' | "…" | `…` | {set, of, values} | bare | @E12
      field  := [a-z][a-z0-9_.]{1,40} on the allowlist (`text` = full-text pseudo-field);
               parenthesised groups may wrap a single clause only (the canonical `not (…)`),
               nested matches, `or`, regex `=~` and comparisons come later
- **urlscan** (T2.18.g, Elasticsearch query-string subset; operators are UPPER-CASE — lower
  case ones are search terms for urlscan and silently return 0, so TIA refuses them):
      query  := term (("AND")? term)*     # juxtaposition is AND; a top-level OR is refused
      term   := "NOT" clause | clause
      clause := field ":" value | field ":" "(" value ("OR" value)* ")"
      value  := "…" | bare | @E12
      field  := case-sensitive name on the allowlist (urlscan terms always name the field;
               there is no bare full-text term, and `field:*` presence is refused for now)

- **Netlas** (T2.22): the urlscan grammar above (Lucene query syntax, UPPER-CASE operators)
  over Netlas's own allowlist (`tia.gateway.sources.netlas.client.FIELDS`).
- **Modat MQL** (T2.21, AND/NOT subset; `GET /search/spec/v1`, 2026-11-21):
      query  := term (("and")? term)*          # juxtaposition is AND; `or` is refused
      term   := "not" clause | clause
      clause := "(" simple ")" | simple
      simple := field op value
      op     := "=" | ":" (alias of "=") | "~" (contains) | "!=" | "!~" (negations)
      value  := "…" | {set, of, values} | bare | @E12
      field  := a name on the client allowlist. On text fields `=` is the exact match and `~`
               contains; on the others only `=`. Regex (`=~`), case-sensitive (`==`, `~~`) and
               comparison operators are refused for now.

- **ZoomEye** (T2.23.b; help centre "Search Syntax", 2026-11-28; `||` checked live):
      query  := term ("&&" term)*              # `&&` is required between terms
      term   := clause | "(" clause ("||" clause)* ")"
      clause := field op value
      op     := "=" (contains for text, equality otherwise) | "==" (exact) | "!=" (not)
      value  := "…" | bare | @E12
      field  := a name on the client allowlist. A group is a set: every clause in it names the
               same field with `=` (rendered `(f="a" || f="b")`). A top-level `||`, a group
               mixing fields or operators, nested groups and `!` alone are refused.

Output: a `CompositeQuery` (typed clauses) plus the origin of each literal (`entity_ref`,
`analyst` or `planner`), so run events can record the canonical query and where each literal came
from without ever carrying raw source text.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from tia.engine.query import MAX_CLAUSES, Clause, CompositeQuery
from tia.gateway.sources.censys.client import FIELDS as CENSYS_FIELDS
from tia.gateway.sources.censys.client import LIST_FIELDS as CENSYS_LIST_FIELDS
from tia.gateway.sources.censys.client import MAX_LIST_VALUES as CENSYS_MAX_LIST
from tia.gateway.sources.censys.client import TEXT_FIELD as CENSYS_TEXT_FIELD
from tia.gateway.sources.censys.client import render_clause as render_censys_clause
from tia.gateway.sources.modat.client import FIELDS as MODAT_FIELDS
from tia.gateway.sources.modat.client import HEADERS_FIELD as MODAT_HEADERS_FIELD
from tia.gateway.sources.modat.client import MAX_LIST_VALUES as MODAT_MAX_LIST
from tia.gateway.sources.modat.client import render_clause as render_modat_clause
from tia.gateway.sources.netlas.client import FIELDS as NETLAS_FIELDS
from tia.gateway.sources.netlas.client import LIST_FIELDS as NETLAS_LIST_FIELDS
from tia.gateway.sources.netlas.client import MAX_LIST_VALUES as NETLAS_MAX_LIST
from tia.gateway.sources.shodan.client import (
    FILTERS,
    LIST_FILTERS,
    MAX_LIST_VALUES,
    TEXT_FIELD,
)
from tia.gateway.sources.urlscan.client import FIELDS as URLSCAN_FIELDS
from tia.gateway.sources.urlscan.client import LIST_FIELDS as URLSCAN_LIST_FIELDS
from tia.gateway.sources.urlscan.client import MAX_LIST_VALUES as URLSCAN_MAX_LIST
from tia.gateway.sources.zoomeye.client import FIELDS as ZOOMEYE_FIELDS
from tia.gateway.sources.zoomeye.client import LIST_FIELDS as ZOOMEYE_LIST_FIELDS
from tia.gateway.sources.zoomeye.client import MAX_LIST_VALUES as ZOOMEYE_MAX_LIST

MAX_NATIVE_CHARS = 2000
# T2.25.c: as `Clause.field` (Censys paths reach 49 characters).
FILTER_NAME_RE = re.compile(r"^[a-z][a-z0-9_.]{1,63}$")
_REF_RE = re.compile(r"[^A-Za-z0-9-]")
ORIGINS = ("entity_ref", "analyst", "planner")
_CENQL_QUOTES = ('"', "'", "`")
# CenQL words stop at the operators/brackets as well as quotes (so `host.ip:` lexes as a field).
_CENQL_STOP = ":=(){}" + "".join(_CENQL_QUOTES)
# urlscan words may contain upper case (field names are case-sensitive; the allowlist rejects
# unknown ones) and stop at `:`, brackets and quotes.
_URLSCAN_STOP = ":()" + '"'
# MQL words stop at the operator characters, brackets and quotes (`port=443` lexes as three).
_MQL_STOP = ':=~!<>(){}"'
MODAT_VALIDATORS = {name: f.render for name, f in MODAT_FIELDS.items()}
# ZoomEye words stop at its operator characters, brackets and quotes (`port=443` lexes as three).
_ZOOMEYE_STOP = '=!&|()~<>"'


class NativeQueryError(ValueError):
    """Refusal message, safe to show to the planner or the analyst: it names allowed fields but
    never echoes a value (validator messages are static for the same reason)."""


@dataclass(frozen=True)
class LiteralOrigin:
    """Where one clause's literal came from; events carry this, never raw text."""

    field: str
    op: str
    origin: Literal["entity_ref", "analyst", "planner"]

    def as_dict(self) -> dict[str, str]:
        return {"field": self.field, "op": self.op, "origin": self.origin}


@dataclass(frozen=True)
class ParsedNative:
    query: CompositeQuery
    origins: list[LiteralOrigin]  # aligned with query.clauses, same order


def origins_for(
    query: CompositeQuery, default: Literal["analyst", "planner"] = "analyst"
) -> list[dict[str, str]]:
    """Origins of a structured (non-native) query: entity references, else the caller's origin."""
    return [
        LiteralOrigin(c.field, c.op, "entity_ref" if c.entity_id is not None else default).as_dict()
        for c in query.clauses
    ]


class _Lexer:
    """Hand-written scanner: whitespace separates terms; a quote starts a quoted value;
    a bare word runs until whitespace, a quote or a stop char."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._i = 0

    def eof(self) -> bool:
        return self._i >= len(self._text)

    def peek(self) -> str:
        return self._text[self._i] if self._i < len(self._text) else ""

    def peek_next(self) -> str:
        """The character after the next one (two-character operators: `=~`, `:*`)."""
        return self._text[self._i + 1] if self._i + 1 < len(self._text) else ""

    def take(self, char: str) -> bool:
        if self.peek() == char:
            self._i += 1
            return True
        return False

    def skip_ws(self) -> None:
        while not self.eof() and self._text[self._i].isspace():
            self._i += 1

    def read_word(self, stop: str = '"') -> str:
        """A word: until whitespace, a quote, or a char in `stop`. Shodan uses the default
        (only `"` stops, so apostrophes stay inside values); CenQL passes its operator chars."""
        start = self._i
        while (
            not self.eof() and not self._text[self._i].isspace() and self._text[self._i] not in stop
        ):
            self._i += 1
        return self._text[start : self._i]

    def peek_word(self, stop: str = '"') -> str:
        saved = self._i
        word = self.read_word(stop)
        self._i = saved
        return word

    def read_bare(self, stop: str = "") -> str:
        """A bare value: until whitespace, a quote, or a stop char (e.g. `)` for CenQL)."""
        start = self._i
        while (
            not self.eof()
            and not self._text[self._i].isspace()
            and self._text[self._i] not in ('"', "'", "`")
            and self._text[self._i] not in stop
        ):
            self._i += 1
        return self._text[start : self._i]

    def read_until(self, char: str) -> str:
        """Read raw text up to `char` (which is consumed); used for CenQL sets `{…}`."""
        start = self._i
        while not self.eof() and self._text[self._i] != char:
            self._i += 1
        if self.eof():
            raise NativeQueryError(f"unbalanced `{char}`")
        value = self._text[start : self._i]
        self._i += 1  # the closing char
        return value

    def read_quoted(self, qchar: str = '"') -> str:
        self.take(qchar)
        start = self._i
        while not self.eof() and self._text[self._i] != qchar:
            self._i += 1
        if self.eof():
            raise NativeQueryError(
                f"unbalanced {qchar}: no escape sequence exists inside quotes, "
                "a quoted value ends at the next quote"
            )
        value = self._text[start : self._i]
        self._i += 1  # closing quote
        if not self.eof() and not self._text[self._i].isspace() and self._text[self._i] not in ")":
            raise NativeQueryError("unexpected characters after the closing quote")
        return value


# --- shared helpers ---------------------------------------------------------------------------


def _unquote(rendered: str) -> str:
    """Validator output -> canonical raw value (validators quote text values; the Clause keeps
    the raw value, the renderer adds the quotes)."""
    if len(rendered) >= 2 and rendered.startswith('"') and rendered.endswith('"'):
        return rendered[1:-1]
    return rendered


def _canonical(validators: Mapping[str, object], field: str, raw: str) -> str:
    """Run one value through the field's validator; return the canonical raw value."""
    validator = validators[field]
    try:
        rendered = validator(raw)  # type: ignore[operator]
    except ValueError as exc:
        raise NativeQueryError(f"invalid value for `{field}`: {exc}") from None
    return _unquote(rendered)


def _entity_ref(raw: str, refs: Mapping[str, uuid.UUID] | None) -> tuple[uuid.UUID, str] | None:
    """`@E12` -> (entity id, sanitized echo) when refs are available, else None."""
    if not raw.startswith("@"):
        return None
    if refs is None:
        raise NativeQueryError("entity references are not available in this context")
    entity_id = refs.get(raw[1:])
    if entity_id is None:
        raise NativeQueryError(f"unknown entity reference `{_REF_RE.sub('', raw[1:])[:20]}`")
    return entity_id, raw


def _add_literal(
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    field: str,
    op: str,
    value: object,
    origin: Literal["analyst", "planner"],
) -> None:
    clauses.append(Clause(field=field, op=op, value=value))
    origins.append(LiteralOrigin(field, op, origin))


def _add_ref(
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    field: str,
    op: str,
    raw: str,
    refs: Mapping[str, uuid.UUID] | None,
) -> None:  # origin is always entity_ref
    resolved = _entity_ref(raw, refs)
    assert resolved is not None
    clauses.append(Clause(field=field, op=op, entity_id=resolved[0]))
    origins.append(LiteralOrigin(field, op, "entity_ref"))


# --- Shodan grammar (T2.18.d) -----------------------------------------------------------------


def _shodan_allowed() -> str:
    return ", ".join(sorted(FILTERS))


def _shodan_add_text(
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    raw: str,
    origin: Literal["analyst", "planner"],
) -> None:
    value = _canonical(FILTERS, TEXT_FIELD, raw)
    _add_literal(clauses, origins, TEXT_FIELD, "eq", value, origin)


def _shodan_add_filter(
    field: str,
    raw_value: str,
    negated: bool,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    *,
    quoted: bool,
) -> None:
    if field == TEXT_FIELD and (negated or (not quoted and "," in raw_value)):
        raise NativeQueryError("a full-text term is a single phrase: not negated, not a list")
    if raw_value.startswith("@"):
        op = "neq" if negated else "eq"
        _add_ref(clauses, origins, field, op, raw_value, refs)
        return
    # A quoted value is one value, even with commas inside; a bare value may be a comma list.
    parts = [raw_value] if quoted else raw_value.split(",")
    if len(parts) > 1 and field not in LIST_FILTERS:
        raise NativeQueryError(
            f"filter `{field}` does not take a comma list (only {', '.join(sorted(LIST_FILTERS))})"
        )
    if len(parts) > MAX_LIST_VALUES:
        raise NativeQueryError(f"a comma list is limited to {MAX_LIST_VALUES} values")
    canonical = [_canonical(FILTERS, field, part) for part in parts]
    if negated:
        for value in canonical:  # -port:22,80 == NOT 22 AND NOT 80
            _add_literal(clauses, origins, field, "neq", value, origin)
    elif len(canonical) > 1:
        clauses.append(Clause(field=field, op="in", values=canonical))
        origins.append(LiteralOrigin(field, "in", origin))
    else:
        _add_literal(clauses, origins, field, "eq", canonical[0], origin)


def _shodan_term(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
) -> None:
    negated = lex.take("-")
    if lex.peek() == '"':
        if negated:
            raise NativeQueryError("`-` negates a filter, not a full-text phrase")
        _shodan_add_text(clauses, origins, lex.read_quoted(), origin)
        return
    word = lex.read_word()
    if not word:
        raise NativeQueryError("unexpected `-`")
    prefix, sep, rest = word.partition(":")
    if sep and FILTER_NAME_RE.match(prefix):
        if prefix not in FILTERS:
            raise NativeQueryError(
                f"filter `{prefix}` is not allowed; allowed: {_shodan_allowed()}"
            )
        if rest:
            if lex.peek() == '"':  # e.g. `port:80"x"`
                raise NativeQueryError("unexpected characters after the value")
            value, quoted = rest, False
        elif lex.peek() == '"':
            value, quoted = lex.read_quoted(), True
        else:
            raise NativeQueryError(f"empty value for filter `{prefix}`")
        _shodan_add_filter(prefix, value, negated, clauses, origins, origin, refs, quoted=quoted)
        return
    # No valid `filter:` prefix: the whole word is a full-text term (e.g. `220:x`).
    if negated:
        raise NativeQueryError("`-` negates a filter, not a full-text term")
    if word.startswith("@"):
        raise NativeQueryError("entity references go in a value: `filter:@E12`")
    _shodan_add_text(clauses, origins, word, origin)


def _parse_shodan(
    text: str, origin: Literal["analyst", "planner"], refs: Mapping[str, uuid.UUID] | None
) -> tuple[list[Clause], list[LiteralOrigin]]:
    lex = _Lexer(text)
    clauses: list[Clause] = []
    origins: list[LiteralOrigin] = []
    while True:
        lex.skip_ws()
        if lex.eof():
            break
        _shodan_term(lex, clauses, origins, origin, refs)
        if len(clauses) > MAX_CLAUSES:
            raise NativeQueryError(f"too many clauses (max {MAX_CLAUSES})")
    return clauses, origins


# --- Censys CenQL grammar, AND/NOT subset (T2.18.f) ---------------------------------------------


def _censys_allowed() -> str:
    return ", ".join(sorted(CENSYS_FIELDS))


def _censys_add_text(
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    raw: str,
    origin: Literal["analyst", "planner"],
    negated: bool,
) -> None:
    if negated:
        raise NativeQueryError("`not` applies to field clauses, not to a full-text term")
    value = _canonical(CENSYS_FIELDS, CENSYS_TEXT_FIELD, raw)
    _add_literal(clauses, origins, CENSYS_TEXT_FIELD, "eq", value, origin)


def _censys_add_clause(
    field: str,
    op: str,
    raw_value: str,
    kind: str,  # "quoted" | "bare" | "set"
    negated: bool,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
) -> None:
    if field == CENSYS_TEXT_FIELD:
        if op != "eq" or kind != "bare" and kind != "quoted" or negated:
            raise NativeQueryError(
                "a full-text term is a single quoted phrase, not negated or a set"
            )
        _censys_add_text(clauses, origins, raw_value, origin, negated=False)
        return
    if raw_value.startswith("@"):
        if kind == "set":
            raise NativeQueryError("a set cannot contain an entity reference")
        ref_op = "neq" if negated else op
        _add_ref(clauses, origins, field, ref_op, raw_value, refs)
        return
    if negated and op == "exact":
        # `not (field = v)` would silently become not-contains on render: refuse instead
        raise NativeQueryError(
            "`not (field = value)` is refused; negate the contains form: `not field: value`"
        )
    if kind == "set":
        if field not in CENSYS_LIST_FIELDS:
            raise NativeQueryError(
                f"field `{field}` does not take a set "
                f"(only {', '.join(sorted(CENSYS_LIST_FIELDS))})"
            )
        parts = [p.strip() for p in raw_value.split(",") if p.strip()]
        if not parts or len(parts) > CENSYS_MAX_LIST:
            raise NativeQueryError(f"a set needs 1 to {CENSYS_MAX_LIST} values")
        canonical = [_canonical(CENSYS_FIELDS, field, p) for p in parts]
        if negated:  # not field:{a, b} == not a AND not b
            for value in canonical:
                _add_literal(clauses, origins, field, "neq", value, origin)
        else:
            clauses.append(Clause(field=field, op="in", values=canonical))
            origins.append(LiteralOrigin(field, "in", origin))
        return
    value = _canonical(CENSYS_FIELDS, field, raw_value)
    op_out = "neq" if negated else op
    _add_literal(clauses, origins, field, op_out, value, origin)


def _censys_read_value(lex: _Lexer) -> tuple[str, str]:
    """After `field:` or `field =`: quoted value, `{set}` or bare value -> (raw, kind)."""
    lex.skip_ws()
    ch = lex.peek()
    if ch in _CENQL_QUOTES:
        return lex.read_quoted(ch), "quoted"
    if ch == "{":
        lex.take("{")
        return lex.read_until("}"), "set"
    if ch == "(":
        raise NativeQueryError(
            "nested matches `field: (…)` are not in TIA's CenQL subset yet (AND/NOT only)"
        )
    raw = lex.read_bare(stop=")")
    if not raw:
        raise NativeQueryError("empty value")
    return raw, "bare"


def _censys_extended(
    lex: _Lexer,
    field: str,
    negated: bool,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
) -> bool:
    """T2.25.c2: `field =~ "re"`, `field > "n"` (and `>=`, `<`, `<=`), `field:*`; True when
    one of them was read (the lexer then stands after it)."""
    if lex.peek() == "=" and lex.peek_next() == "~":
        lex.take("=")
        lex.take("~")
        lex.skip_ws()
        quote = lex.peek()
        if quote not in _CENQL_QUOTES:
            raise NativeQueryError("a regex is quoted")
        if negated:
            raise NativeQueryError("a negated regex is not in TIA's CenQL subset")
        pattern = lex.read_quoted(quote)
        try:
            render_censys_clause((field, pattern, "regex"))
        except ValueError as exc:
            raise NativeQueryError(f"invalid regex for `{field}`: {exc}") from None
        _add_literal(clauses, origins, field, "regex", pattern, origin)
        return True
    if lex.peek() in ("<", ">"):
        op = _COMPARISON_OPS[_read_comparison(lex)]
        raw, kind = _censys_read_value(lex)
        if kind == "set" or raw.startswith("@"):
            raise NativeQueryError("a comparison takes one number")
        try:
            render_censys_clause((field, raw, op))
        except ValueError as exc:
            raise NativeQueryError(f"invalid comparison for `{field}`: {exc}") from None
        value = _canonical(CENSYS_FIELDS, field, raw)
        _add_literal(clauses, origins, field, _COMPLEMENT[op] if negated else op, value, origin)
        return True
    if lex.peek() == ":" and lex.peek_next() == "*":
        lex.take(":")
        lex.take("*")
        if field == CENSYS_TEXT_FIELD:
            raise NativeQueryError("full text has no presence test")
        _add_literal(clauses, origins, field, "exists", "false" if negated else "true", origin)
        return True
    return False


def _censys_simple(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    *,
    negated: bool,
    prefix: str = "",
) -> None:
    """One simple clause: `field: value`, `field = value`, quoted phrase, bare word. Inside a
    one-service group (`prefix`), field names are relative to `host.services.`."""
    lex.skip_ws()
    ch = lex.peek()
    if ch in _CENQL_QUOTES:
        _censys_add_text(clauses, origins, lex.read_quoted(ch), origin, negated)
        return
    word = lex.read_word(stop=_CENQL_STOP)
    if not word:
        raise NativeQueryError("expected a field, a quoted phrase or a value")
    lex.skip_ws()  # CenQL allows spaces around the operator: `field = "value"`, `field : value`
    nxt = lex.peek()
    if nxt not in (":", "=", "<", ">"):
        if word.startswith("@"):
            raise NativeQueryError("entity references go in a value: `field: @E12`")
        # A bare word that is not a field term: CenQL full text is a *quoted* term, so refuse
        # (this also refuses comparison/regex leftovers like `field > 22` instead of reading
        # them as text).
        raise NativeQueryError(
            'in CenQL a full-text term is quoted ("..."); a bare word is only a value after '
            "`field:` or `field =`"
        )
    if prefix and word.startswith(prefix):
        raise NativeQueryError("inside `host.services: ( … )` field names are relative")
    field = prefix + word
    if not FILTER_NAME_RE.match(field) or field not in CENSYS_FIELDS:
        raise NativeQueryError(f"field `{field}` is not allowed; allowed: {_censys_allowed()}")
    if _censys_extended(lex, field, negated, clauses, origins, origin):
        return
    if lex.take("="):
        op = "exact"
    else:
        lex.take(":")
        op = "eq"
    raw_value, kind = _censys_read_value(lex)
    _censys_add_clause(field, op, raw_value, kind, negated, clauses, origins, origin, refs)


def _censys_term(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    prefix: str = "",
) -> None:
    lex.skip_ws()
    word = lex.peek_word(stop=_CENQL_STOP)
    low = word.lower()
    if low == "and":
        raise NativeQueryError("unexpected `and` (two separators in a row)")
    if low == "or":
        raise NativeQueryError("`or` is not accepted yet: TIA's CenQL subset is AND/NOT only")
    if low == "not":
        lex.read_word(stop=_CENQL_STOP)
        lex.skip_ws()
        if lex.peek() == "(":
            # the canonical negated render is `not (field: value)`: unwrap one parenthesised
            # simple clause (no and/or/not inside — that comes with full parentheses support)
            lex.take("(")
            _censys_simple(lex, clauses, origins, origin, refs, negated=True, prefix=prefix)
            lex.skip_ws()
            if not lex.take(")"):
                raise NativeQueryError("unbalanced `(`")
            return
        nxt = lex.peek_word(stop=_CENQL_STOP).lower()
        if nxt in ("and", "or", "not"):
            raise NativeQueryError(f"`{nxt}` cannot follow `not`")
        _censys_simple(lex, clauses, origins, origin, refs, negated=True, prefix=prefix)
        return
    if lex.peek() == "(":
        lex.take("(")
        _censys_simple(lex, clauses, origins, origin, refs, negated=False, prefix=prefix)
        lex.skip_ws()
        if not lex.take(")"):
            raise NativeQueryError("unbalanced `(`")
        # operators inside the parens are refused by _censys_simple (it stops after one clause)
        return
    _censys_simple(lex, clauses, origins, origin, refs, negated=False, prefix=prefix)


def _parse_censys(
    text: str,
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    *,
    prefix: str = "",
) -> tuple[list[Clause], list[LiteralOrigin]]:
    lex = _Lexer(text)
    clauses: list[Clause] = []
    origins: list[LiteralOrigin] = []
    while True:
        lex.skip_ws()
        if lex.eof():
            break
        if lex.peek_word(stop=_CENQL_STOP).lower() == "and":  # explicit separator between terms
            lex.read_word(stop=_CENQL_STOP)
            lex.skip_ws()
            if lex.eof():
                raise NativeQueryError("trailing `and`")
            continue
        _censys_term(lex, clauses, origins, origin, refs, prefix)
        if len(clauses) > MAX_CLAUSES:
            raise NativeQueryError(f"too many clauses (max {MAX_CLAUSES})")
    return clauses, origins


# --- urlscan query-string grammar, subset with UPPER-CASE operators (T2.18.g) --------------------


@dataclass(frozen=True)
class _QueryStringGrammar:
    """An Elasticsearch/Lucene query-string engine: its name in messages and its allowlist.
    urlscan (T2.18.g) and Netlas (T2.22) share the grammar, never the fields."""

    label: str
    fields: Mapping[str, Callable[[object], str]]
    list_fields: frozenset[str]
    max_list: int


URLSCAN_GRAMMAR = _QueryStringGrammar(
    "urlscan", URLSCAN_FIELDS, frozenset(URLSCAN_LIST_FIELDS), URLSCAN_MAX_LIST
)
NETLAS_GRAMMAR = _QueryStringGrammar(
    "Netlas", NETLAS_FIELDS, frozenset(NETLAS_LIST_FIELDS), NETLAS_MAX_LIST
)


def _urlscan_allowed(grammar: _QueryStringGrammar = URLSCAN_GRAMMAR) -> str:
    return ", ".join(sorted(grammar.fields))


_URLSCAN_FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,40}$")


def _urlscan_read_value(lex: _Lexer) -> tuple[str, str]:
    """After `field:`: quoted value, `(…)` OR group, or bare value -> (raw, kind)."""
    lex.skip_ws()
    ch = lex.peek()
    if ch == '"':
        return lex.read_quoted(), "quoted"
    if ch == "(":
        return "", "group"  # handled by _urlscan_group
    if ch == "*":
        raise NativeQueryError("presence `field:*` is not supported yet")
    raw = lex.read_bare(stop="()")
    if not raw:
        raise NativeQueryError("empty value")
    return raw, "bare"


def _urlscan_group(lex: _Lexer, grammar: _QueryStringGrammar) -> list[str]:
    """`(a OR b OR …)`: values separated by UPPER-CASE OR. Returns the raw values."""
    lex.take("(")
    values: list[str] = []
    while True:
        lex.skip_ws()
        ch = lex.peek()
        if ch == '"':
            values.append(lex.read_quoted())
        elif ch == ")":
            raise NativeQueryError("empty OR group")
        else:
            raw = lex.read_bare(stop="()")
            if not raw:
                raise NativeQueryError("empty value in an OR group")
            values.append(raw)
        lex.skip_ws()
        word = lex.peek_word(stop=_URLSCAN_STOP)
        if word == "OR":
            lex.read_word(stop=_URLSCAN_STOP)
            continue
        if word == "AND":
            raise NativeQueryError("only OR inside a field group: `field:(a OR b)`")
        if word and word.isupper() and word.isalpha():
            raise NativeQueryError(f"unexpected operator `{word}` (operators are UPPER-CASE)")
        break
    if not lex.take(")"):
        raise NativeQueryError("unbalanced `(` in an OR group")
    if len(values) > grammar.max_list:
        raise NativeQueryError(f"an OR group is limited to {grammar.max_list} values")
    return values


def _urlscan_clause(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    *,
    negated: bool,
    grammar: _QueryStringGrammar = URLSCAN_GRAMMAR,
) -> None:
    lex.skip_ws()
    word = lex.read_word(stop=_URLSCAN_STOP)
    if not word:
        raise NativeQueryError(
            f"expected `field:value` ({grammar.label} terms always name the field)"
        )
    if word.lower() in ("and", "or", "not") and word != word.upper():
        raise NativeQueryError(
            f"{grammar.label} operator `{word}` must be UPPER-CASE (`AND`, `OR`, `NOT`); "
            f"lower-case ones are search terms for {grammar.label} and silently return 0"
        )
    if not _URLSCAN_FIELD_RE.match(word) or word not in grammar.fields:
        raise NativeQueryError(
            f"field `{word}` is not allowed; allowed: {_urlscan_allowed(grammar)}"
        )
    field = word
    lex.skip_ws()
    if not lex.take(":"):
        if word in ("AND", "OR", "NOT") or word.lower() in ("and", "or", "not"):
            raise NativeQueryError(
                f"{grammar.label} operators are UPPER-CASE (`AND`, `OR`, `NOT`); lower-case "
                f"ones are search terms for {grammar.label} and silently return 0"
            )
        raise NativeQueryError("expected `field:value` after the field name")
    raw, kind = _urlscan_read_value(lex)
    if kind == "group":
        raw_values = _urlscan_group(lex, grammar)
        if field not in grammar.list_fields:
            raise NativeQueryError(
                f"field `{field}` does not take an OR group "
                f"(only {', '.join(sorted(grammar.list_fields))})"
            )
        if any(v.startswith("@") for v in raw_values):
            raise NativeQueryError("an OR group cannot contain an entity reference")
        canonical = list(dict.fromkeys(_canonical(grammar.fields, field, v) for v in raw_values))
        if negated:  # NOT field:(a OR b) == NOT a AND NOT b
            for value in canonical:
                _add_literal(clauses, origins, field, "neq", value, origin)
        else:
            clauses.append(Clause(field=field, op="in", values=canonical))
            origins.append(LiteralOrigin(field, "in", origin))
        return
    if raw.startswith("@"):
        _add_ref(clauses, origins, field, "neq" if negated else "eq", raw, refs)
        return
    value = _canonical(grammar.fields, field, raw)
    _add_literal(clauses, origins, field, "neq" if negated else "eq", value, origin)


def _parse_urlscan(
    text: str,
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    grammar: _QueryStringGrammar = URLSCAN_GRAMMAR,
) -> tuple[list[Clause], list[LiteralOrigin]]:
    lex = _Lexer(text)
    clauses: list[Clause] = []
    origins: list[LiteralOrigin] = []
    while True:
        lex.skip_ws()
        if lex.eof():
            break
        word = lex.peek_word(stop=_URLSCAN_STOP)
        if word == "AND":  # explicit separator between terms
            lex.read_word(stop=_URLSCAN_STOP)
            lex.skip_ws()
            if lex.eof():
                raise NativeQueryError("trailing `AND`")
            continue
        if word == "OR":
            raise NativeQueryError(
                "a top-level OR is not supported yet; bracket the OR group inside one field: "
                "`field:(a OR b)`"
            )
        negated = False
        if word == "NOT":
            lex.read_word(stop=_URLSCAN_STOP)
            negated = True
            lex.skip_ws()
            if lex.peek_word(stop=_URLSCAN_STOP) in ("AND", "OR", "NOT"):
                raise NativeQueryError("an operator cannot follow `NOT`")
        _urlscan_clause(lex, clauses, origins, origin, refs, negated=negated, grammar=grammar)
        if len(clauses) > MAX_CLAUSES:
            raise NativeQueryError(f"too many clauses (max {MAX_CLAUSES})")
    return clauses, origins


# --- Modat MQL, AND/NOT subset (T2.21) ----------------------------------------------------------


def _modat_allowed() -> str:
    return ", ".join(sorted(MODAT_FIELDS))


def _modat_op(lex: _Lexer, field: str) -> tuple[str, bool]:
    """Read the operator after a field -> (TIA op, negated). Refuses what TIA cannot render."""
    lex.skip_ws()
    negated = lex.take("!")
    spec = MODAT_FIELDS[field]
    if lex.peek() in ("=", ":"):
        if lex.take(":") and negated:
            raise NativeQueryError("`!:` is not an operator; write `!=`")
        if lex.take("="):
            # T2.25.c2: `=~` (case-insensitive regex) and `==~` (case-sensitive regex)
            if lex.take("~"):
                return _modat_regex_op(spec, field, negated, insensitive=True)
            if lex.peek() == "=":
                lex.take("=")
                if lex.take("~"):
                    return _modat_regex_op(spec, field, negated, insensitive=False)
                raise NativeQueryError("`==` (case-sensitive exact) is not in TIA's MQL subset")
        if spec.exact == "=":
            op = "exact"
        elif spec.eq == "=":
            op = "eq"
        else:  # e.g. `banner`: `=` would silently become contains
            raise NativeQueryError(f"field `{field}` takes `~` (contains), not `=`")
    elif lex.take("~"):
        if lex.peek() == "~":
            raise NativeQueryError("`~~` (case-sensitive contains) is not in TIA's MQL subset yet")
        if MODAT_FIELDS[field].eq != "~":
            raise NativeQueryError(f"field `{field}` takes `=`, not `~`")
        op = "eq"
    elif lex.peek() in ("<", ">"):
        symbol = _read_comparison(lex)
        if not spec.numeric:
            raise NativeQueryError(f"field `{field}` does not take a comparison")
        if negated:
            raise NativeQueryError("comparisons are not negatable with `!`: use `not`")
        op = _COMPARISON_OPS[symbol]
    else:
        raise NativeQueryError(f"expected an operator after `{field}` (`=`, `~`, `!=`, `!~`)")
    return op, negated


_COMPARISON_OPS = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}
_COMPLEMENT = {"gt": "lte", "gte": "lt", "lt": "gte", "lte": "gt"}


def _read_comparison(lex: _Lexer) -> str:
    symbol = "<" if lex.take("<") else ">" if lex.take(">") else ""
    if not symbol:
        raise NativeQueryError("expected a comparison")
    return symbol + ("=" if lex.take("=") else "")


def _modat_regex_op(
    spec: object, field: str, negated: bool, *, insensitive: bool
) -> tuple[str, bool]:
    if not getattr(spec, "regex", False):
        raise NativeQueryError(f"field `{field}` does not take a regex")
    if negated:
        raise NativeQueryError("a negated regex is not in TIA's MQL subset")
    return ("regex_ci" if insensitive else "regex"), False


def _modat_read_value(lex: _Lexer) -> tuple[str, str]:
    lex.skip_ws()
    ch = lex.peek()
    if ch == '"':
        return lex.read_quoted('"'), "quoted"
    if ch == "{":
        lex.take("{")
        return lex.read_until("}"), "set"
    if ch == "(":
        raise NativeQueryError("key/value groups `field: (…)` are not in TIA's MQL subset yet")
    raw = lex.read_bare(stop=")")
    if not raw:
        raise NativeQueryError("empty value")
    return raw, "bare"


def _modat_header_group(lex: _Lexer) -> tuple[str, str]:
    """T2.25.c: the one key/value group TIA renders, `http.headers: (key = "Name" and value ~
    "v")` (`value = "v"` for exact) -> (TIA op, `Name: v`). Any other shape is refused."""
    lex.skip_ws()
    if not (lex.take(":") or lex.take("=")):
        raise NativeQueryError("expected `http.headers: (key = … and value ~ …)`")
    lex.skip_ws()
    if not lex.take("("):
        raise NativeQueryError("expected `(` after `http.headers:`")

    def word(expected: str) -> None:
        lex.skip_ws()
        if lex.read_word(stop=_MQL_STOP).lower() != expected:
            raise NativeQueryError(f"expected `{expected}` in the header group")

    def quoted() -> str:
        lex.skip_ws()
        if lex.peek() != '"':
            raise NativeQueryError("header names and values are quoted in the group")
        return lex.read_quoted('"')

    word("key")
    lex.skip_ws()
    if not lex.take("="):
        raise NativeQueryError('expected `key = "Name"`')
    name = quoted()
    word("and")
    word("value")
    lex.skip_ws()
    if lex.take("~"):
        op = "eq"
    elif lex.take("="):
        op = "exact"
    else:
        raise NativeQueryError("expected `value ~` or `value =` in the header group")
    if lex.peek() in ("~", "="):
        raise NativeQueryError("case-sensitive and regex header matches are not in TIA's subset")
    text = quoted()
    lex.skip_ws()
    if not lex.take(")"):
        raise NativeQueryError("expected `)` closing the header group")
    return op, f"{name}: {text}"


def _modat_simple(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
    *,
    negated: bool,
) -> None:
    lex.skip_ws()
    field = lex.read_word(stop=_MQL_STOP)
    if not field:
        raise NativeQueryError("expected a field (MQL has no bare full-text term)")
    if not FILTER_NAME_RE.match(field) or field not in MODAT_FIELDS:
        raise NativeQueryError(f"field `{field}` is not allowed; allowed: {_modat_allowed()}")
    if field == MODAT_HEADERS_FIELD:
        op, line = _modat_header_group(lex)
        if negated and op == "exact":
            raise NativeQueryError("an exact header match cannot be negated in TIA's subset")
        try:
            render_modat_clause((field, line, "neq" if negated else op))
        except ValueError as exc:
            raise NativeQueryError(f"invalid value for `{field}`: {exc}") from None
        _add_literal(clauses, origins, field, "neq" if negated else op, line, origin)
        return
    op, bang = _modat_op(lex, field)
    if bang and negated:
        raise NativeQueryError("`not` and `!` together are a double negation: write one")
    negated = negated or bang
    raw, kind = _modat_read_value(lex)
    if op in ("regex", "regex_ci"):
        if kind != "quoted":
            raise NativeQueryError("a regex is quoted")
        if negated:
            raise NativeQueryError("a negated regex is not in TIA's MQL subset")
        pattern = ("(?i)" + raw) if op == "regex_ci" else raw
        try:
            render_modat_clause((field, pattern, "regex"))
        except ValueError as exc:
            raise NativeQueryError(f"invalid regex for `{field}`: {exc}") from None
        _add_literal(clauses, origins, field, "regex", pattern, origin)
        return
    if op in _COMPLEMENT:
        if kind == "set" or raw.startswith("@"):
            raise NativeQueryError("a comparison takes one number")
        value = _canonical(MODAT_VALIDATORS, field, raw)
        _add_literal(clauses, origins, field, _COMPLEMENT[op] if negated else op, value, origin)
        return
    if negated and op == "exact":
        # The canonical negation uses the field's contains operator: refuse rather than change
        # the meaning silently.
        raise NativeQueryError(
            "an exact match cannot be negated in TIA's subset; negate the contains form: "
            f"`not {field}~value`"
        )
    if raw.startswith("@"):
        if kind == "set":
            raise NativeQueryError("a set cannot contain an entity reference")
        _add_ref(clauses, origins, field, "neq" if negated else op, raw, refs)
        return
    if kind == "set":
        if not MODAT_FIELDS[field].in_list:
            raise NativeQueryError(f"field `{field}` does not take a set")
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts or len(parts) > MODAT_MAX_LIST:
            raise NativeQueryError(f"a set needs 1 to {MODAT_MAX_LIST} values")
        canonical = list(dict.fromkeys(_canonical(MODAT_VALIDATORS, field, p) for p in parts))
        if negated:  # not field={a, b} == not a AND not b
            for value in canonical:
                _add_literal(clauses, origins, field, "neq", value, origin)
        else:
            clauses.append(Clause(field=field, op="in", values=canonical))
            origins.append(LiteralOrigin(field, "in", origin))
        return
    value = _canonical(MODAT_VALIDATORS, field, raw)
    _add_literal(clauses, origins, field, "neq" if negated else op, value, origin)


def _modat_term(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
) -> None:
    lex.skip_ws()
    low = lex.peek_word(stop=_MQL_STOP).lower()
    if low == "and":
        raise NativeQueryError("unexpected `and` (two separators in a row)")
    if low == "or":
        raise NativeQueryError("`or` is not accepted yet: TIA's MQL subset is AND/NOT only")
    negated = False
    if low == "not":
        lex.read_word(stop=_MQL_STOP)
        lex.skip_ws()
        negated = True
        nxt = lex.peek_word(stop=_MQL_STOP).lower()
        if nxt in ("and", "or", "not"):
            raise NativeQueryError(f"`{nxt}` cannot follow `not`")
    if lex.take("("):
        _modat_simple(lex, clauses, origins, origin, refs, negated=negated)
        lex.skip_ws()
        if not lex.take(")"):
            raise NativeQueryError("unbalanced `(`: a group holds one clause in TIA's subset")
        return
    _modat_simple(lex, clauses, origins, origin, refs, negated=negated)


def _parse_modat(
    text: str, origin: Literal["analyst", "planner"], refs: Mapping[str, uuid.UUID] | None
) -> tuple[list[Clause], list[LiteralOrigin]]:
    lex = _Lexer(text)
    clauses: list[Clause] = []
    origins: list[LiteralOrigin] = []
    while True:
        lex.skip_ws()
        if lex.eof():
            break
        if lex.peek_word(stop=_MQL_STOP).lower() == "and":
            if not clauses:
                raise NativeQueryError("a query cannot start with `and`")
            lex.read_word(stop=_MQL_STOP)
            lex.skip_ws()
            if lex.eof():
                raise NativeQueryError("trailing `and`")
            # `_modat_term` refuses a second `and` right after this one
        _modat_term(lex, clauses, origins, origin, refs)
        if len(clauses) > MAX_CLAUSES:
            raise NativeQueryError(f"too many clauses (max {MAX_CLAUSES})")
    return clauses, origins


# --- ZoomEye (T2.23.b) --------------------------------------------------------------------------


def _zoomeye_allowed() -> str:
    return ", ".join(sorted(ZOOMEYE_FIELDS))


def _zoomeye_clause(lex: _Lexer) -> tuple[str, str, str, str]:
    """`field op value` -> (field, TIA op, raw value, kind: quoted | bare)."""
    lex.skip_ws()
    field = lex.read_word(stop=_ZOOMEYE_STOP)
    if not field:
        raise NativeQueryError("expected a field (ZoomEye terms always name a field)")
    if not FILTER_NAME_RE.match(field) or field not in ZOOMEYE_FIELDS:
        raise NativeQueryError(f"field `{field}` is not allowed; allowed: {_zoomeye_allowed()}")
    lex.skip_ws()
    if lex.take("!"):
        if not lex.take("="):
            raise NativeQueryError("`!` is only the start of `!=`")
        op = "neq"
    elif lex.take("="):
        op = "exact" if lex.take("=") else "eq"
    else:
        raise NativeQueryError(f"expected an operator after `{field}` (`=`, `==`, `!=`)")
    if lex.peek() in ("=", "~", "<", ">"):
        raise NativeQueryError("ZoomEye's operators here are `=`, `==` and `!=` only")
    lex.skip_ws()
    if lex.peek() == '"':
        return field, op, lex.read_quoted('"'), "quoted"
    if lex.peek() in ("(", ")", "&", "|", "'"):
        raise NativeQueryError(f"expected a value after `{field}`")
    raw = lex.read_bare(stop=")&|")
    if not raw:
        raise NativeQueryError("empty value")
    return field, op, raw, "bare"


def _zoomeye_add(
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    field: str,
    op: str,
    raw: str,
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
) -> None:
    if raw.startswith("@"):
        _add_ref(clauses, origins, field, op, raw, refs)
        return
    _add_literal(clauses, origins, field, op, _canonical(ZOOMEYE_FIELDS, field, raw), origin)


def _zoomeye_group(
    lex: _Lexer,
    clauses: list[Clause],
    origins: list[LiteralOrigin],
    origin: Literal["analyst", "planner"],
    refs: Mapping[str, uuid.UUID] | None,
) -> None:
    """`( f="a" || f="b" )` -> one `in` clause; `( clause )` -> that clause."""
    members = [_zoomeye_clause(lex)]
    while True:
        lex.skip_ws()
        if lex.take(")"):
            break
        if lex.take("|"):
            if not lex.take("|"):
                raise NativeQueryError("`|` is not an operator; write `||`")
            lex.skip_ws()
            if lex.peek() == "(":
                raise NativeQueryError("nested groups are not in TIA's ZoomEye subset")
            members.append(_zoomeye_clause(lex))
            continue
        if lex.peek() == "&":
            raise NativeQueryError("`&&` inside a group is not in TIA's ZoomEye subset")
        raise NativeQueryError("unbalanced `(`")
    if len(members) == 1:
        field, op, raw, _ = members[0]
        _zoomeye_add(clauses, origins, field, op, raw, origin, refs)
        return
    field = members[0][0]
    if any(m[0] != field or m[1] != "eq" for m in members):
        raise NativeQueryError("a `||` group must repeat one field with `=` (a set of values)")
    if field not in ZOOMEYE_LIST_FIELDS:
        raise NativeQueryError(f"field `{field}` does not take a set")
    if any(m[2].startswith("@") for m in members):
        raise NativeQueryError("a set cannot contain an entity reference")
    if len(members) > ZOOMEYE_MAX_LIST:
        raise NativeQueryError(f"a set needs 1 to {ZOOMEYE_MAX_LIST} values")
    values = list(dict.fromkeys(_canonical(ZOOMEYE_FIELDS, field, m[2]) for m in members))
    clauses.append(Clause(field=field, op="in", values=values))
    origins.append(LiteralOrigin(field, "in", origin))


def _parse_zoomeye(
    text: str, origin: Literal["analyst", "planner"], refs: Mapping[str, uuid.UUID] | None
) -> tuple[list[Clause], list[LiteralOrigin]]:
    lex = _Lexer(text)
    clauses: list[Clause] = []
    origins: list[LiteralOrigin] = []
    while True:
        lex.skip_ws()
        if lex.eof():
            raise NativeQueryError("a query cannot end with `&&`" if clauses else "empty query")
        if lex.peek() in ("&", "|"):
            raise NativeQueryError("expected a term, not an operator")
        if lex.take("("):
            _zoomeye_group(lex, clauses, origins, origin, refs)
        else:
            field, op, raw, _ = _zoomeye_clause(lex)
            _zoomeye_add(clauses, origins, field, op, raw, origin, refs)
        if len(clauses) > MAX_CLAUSES:
            raise NativeQueryError(f"too many clauses (max {MAX_CLAUSES})")
        lex.skip_ws()
        if lex.eof():
            return clauses, origins
        if lex.take("&"):
            if not lex.take("&"):
                raise NativeQueryError("`&` is not an operator; write `&&`")
            continue
        if lex.take("|"):
            raise NativeQueryError(
                "`||` is accepted only inside a group of one field: `(port=443 || port=8443)`"
            )
        raise NativeQueryError("terms are joined with `&&`")


# --- entry point --------------------------------------------------------------------------------


_CENSYS_SERVICE = "host.services."


def _closing(text: str, start: int, quotes: str) -> int:
    """Index of the `)` closing the `(` at `start`, quoted text skipped; -1 if unbalanced."""
    depth, quote = 0, ""
    for i in range(start, len(text)):
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in quotes:
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _unwrap_service_group(text: str, source: str) -> tuple[str, bool]:
    """T2.25.c2: a whole query in one service group -> (its inside, True): Modat
    `same_service( … )`, Censys `host.services: ( … )`. A group next to other terms is refused."""
    stripped = text.strip()
    if source == "modat" and stripped.lower().startswith("same_service"):
        rest = stripped[len("same_service") :].lstrip()
        quotes = '"'
    elif source == "censys" and stripped.startswith("host.services"):
        after = stripped[len("host.services") :].lstrip()
        if not after.startswith(":"):
            return text, False
        rest = after[1:].lstrip()
        if not rest.startswith("("):
            return text, False  # `host.services: value` is not a group
        quotes = "".join(_CENQL_QUOTES)
    else:
        return text, False
    if not rest.startswith("("):
        raise NativeQueryError("expected `(` opening the one-service group")
    if _closing(rest, 0, quotes) != len(rest) - 1:
        raise NativeQueryError("a one-service group must hold the whole query in TIA's subset")
    return rest[1:-1], True


def parse_native(
    text: str,
    *,
    source: str = "shodan",
    origin: Literal["analyst", "planner"] = "planner",
    refs: Mapping[str, uuid.UUID] | None = None,
) -> ParsedNative:
    """Parse a native query string into a validated `CompositeQuery` plus literal origins.

    `source` selects the grammar: `shodan` (T2.18.d), `censys` (T2.18.f, AND/NOT CenQL subset)
    `urlscan` (T2.18.g, query-string subset with UPPER-CASE operators), `netlas` (T2.22, the same
    grammar over Netlas's fields), `modat` (T2.21, AND/NOT MQL subset) or `zoomeye` (T2.23.b,
    `&&` joins, `||` only as a one-field set). `refs` maps digest
    references (`E12`) to entity ids for `field:@E12` values; without it, references are refused.
    The returned query renders canonically through the source client.
    """
    if origin not in ("analyst", "planner"):
        raise NativeQueryError(f"unknown literal origin {origin!r}")
    if not isinstance(text, str) or not text.strip():
        raise NativeQueryError("empty query")
    if len(text) > MAX_NATIVE_CHARS:
        raise NativeQueryError(f"query too long (max {MAX_NATIVE_CHARS} characters)")
    text, same_service = _unwrap_service_group(text, source)
    if source == "shodan":
        clauses, origins = _parse_shodan(text, origin, refs)
    elif source == "censys":
        clauses, origins = _parse_censys(
            text, origin, refs, prefix=_CENSYS_SERVICE if same_service else ""
        )
    elif source == "urlscan":
        clauses, origins = _parse_urlscan(text, origin, refs)
    elif source == "modat":
        clauses, origins = _parse_modat(text, origin, refs)
    elif source == "netlas":
        clauses, origins = _parse_urlscan(text, origin, refs, NETLAS_GRAMMAR)
    elif source == "zoomeye":
        clauses, origins = _parse_zoomeye(text, origin, refs)
    else:
        raise NativeQueryError(f"unknown query source {source!r}")
    if not clauses:
        raise NativeQueryError("empty query")
    if all(c.op == "neq" or (c.op == "exists" and c.value == "false") for c in clauses):
        raise NativeQueryError("a query needs at least one positive clause")
    try:
        query = CompositeQuery(source=source, clauses=clauses, same_service=same_service)
    except ValidationError as exc:
        raise NativeQueryError(f"invalid query: {exc.errors()[0]['msg']}") from None
    return ParsedNative(query=query, origins=origins)
