"""A passive Athar evaluator (ADR-0016 §3): a rule against responses written as taxonomy fields
(a rule's `tests`, or a host already in a case). It contacts nothing.

Semantics are the pinned CLI's (`cli/internal/eval/{eval,match,tests}.go` at v0.5.0, read
2026-11-29), re-implemented here, not copied:
- every value is compared as the text the rule or the response gives;
- matching is case-insensitive unless `cased`; a bare value is a whole-value match; `*` and `?`
  are wildcards (`\\*`, `\\?`, `\\\\` literals); `contains`, `startswith`, `endswith` place it;
- `re` is used as written (case-sensitive unless it sets `(?i)`), `all` needs every value,
  `exists` (or a null value) tests presence, `gt`/`gte`/`lt`/`lte` compare numbers, `cidr`
  addresses, `hex` bytes;
- a list field (or a repeated header) holds when one element matches;
- a map is AND, a list of maps is OR, a list of plain values is `keywords` (contains across
  `service.banner`, `http.headers_raw`, `http.body`); `probe:` binds a selection to a custom
  probe's response (absent response: the selection does not hold).

**Every regular expression runs on RE2** (`google-re2`, linear time, memory capped): the
wildcard patterns built here and the rule's own `re` and `extract` expressions alike. Python's
backtracking `re` never sees a rule's pattern (ReDoS, ADR-0016 E6).
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

import re2

from tia.athar import condition as cond
from tia.athar import fields
from tia.athar import profile as p
from tia.athar.loader import AtharRule, Problem, check

_RE2_MAX_MEM: Final = 8 << 20
_META: Final = frozenset("\\.+*?()|[]{}^$")

Fields = Mapping[str, Any]
Responses = Mapping[str, Fields]


class CompileError(ValueError):
    """The rule's detection cannot be compiled (an `athar verify` error)."""


def _options() -> Any:
    options = re2.Options()
    options.max_mem = _RE2_MAX_MEM
    options.log_errors = False
    return options


def _compile_re(pattern: str) -> Any:
    try:
        return re2.compile(pattern, _options())
    except Exception as exc:  # re2.error and friends; the pattern is never echoed
        raise CompileError("invalid regular expression") from exc


def _to_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    return str(value)


def _wildcard(value: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append("\\" + value[i + 1])
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif c in _META:
            out.append("\\" + c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


class _Value(Protocol):
    def match(self, value: str) -> bool: ...


@dataclass(frozen=True)
class _Regex:
    regex: Any

    def match(self, value: str) -> bool:
        return self.regex.search(value) is not None


@dataclass(frozen=True)
class _Bytes:
    op: str
    needle: bytes

    def match(self, value: str) -> bool:
        data = value.encode("utf-8", "surrogateescape")
        if self.op == "contains":
            return self.needle in data
        if self.op == "startswith":
            return data.startswith(self.needle)
        if self.op == "endswith":
            return data.endswith(self.needle)
        return data == self.needle


@dataclass(frozen=True)
class _Number:
    op: str
    number: float

    def match(self, value: str) -> bool:
        try:
            got = float(value)
        except ValueError:
            return False
        return {
            "gt": got > self.number,
            "gte": got >= self.number,
            "lt": got < self.number,
            "lte": got <= self.number,
        }[self.op]


@dataclass(frozen=True)
class _Cidr:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network

    def match(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.version == self.network.version and address in self.network


def _compile_value(op: str, value: str, cased: bool, hexed: bool) -> _Value:
    if op in ("gt", "gte", "lt", "lte"):
        try:
            return _Number(op, float(value))
        except ValueError:
            raise CompileError(f"{op} needs a number") from None
    if op == "cidr":
        try:
            return _Cidr(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError:
            raise CompileError("invalid cidr") from None
    if op == "re":
        if len(value.encode()) > p.MAX_PATTERN_BYTES:
            raise CompileError(f"re pattern longer than {p.MAX_PATTERN_BYTES} bytes")
        return _Regex(_compile_re(value))
    if hexed:
        try:
            return _Bytes(op, bytes.fromhex(value.replace(" ", "")))
        except ValueError:
            raise CompileError("invalid hex value") from None
    pattern = _wildcard(value)
    if op == "startswith":
        pattern = "^" + pattern
    elif op == "endswith":
        pattern = pattern + "$"
    elif op != "contains":
        pattern = "^" + pattern + "$"
    return _Regex(_compile_re(("(?s)" if cased else "(?is)") + pattern))


@dataclass(frozen=True)
class _FieldMatcher:
    field: str
    all: bool
    exists: bool | None
    values: tuple[_Value, ...]

    def match(self, response: Fields) -> bool:
        value = response.get(self.field)
        present = self.field in response and value is not None
        if self.exists is not None:
            return present == self.exists
        if not present:
            return False
        for matcher in self.values:
            ok = _any_element(value, matcher)
            if self.all and not ok:
                return False
            if not self.all and ok:
                return True
        return self.all


def _any_element(value: Any, matcher: _Value) -> bool:
    if isinstance(value, list):
        return any(e is not None and matcher.match(_to_text(e)) for e in value)
    return matcher.match(_to_text(value))


def _compile_field(key: str, value: Any) -> _FieldMatcher:
    name, *mods = key.split("|")
    op = ""
    flags: set[str] = set()
    for mod in mods:
        if mod in p.OPERATORS:
            if op:
                raise CompileError(f"{name}: modifiers {op!r} and {mod!r} can't be combined")
            op = mod
        elif mod in p.FLAGS:
            flags.add(mod)
        else:
            raise CompileError(f"{name}: unknown modifier {mod[:32]!r}")
    if "hex" in flags and op not in ("", *p.TEXT_POSITIONS):
        raise CompileError(f"{name}: hex only combines with contains, startswith or endswith")
    if value is None:
        if op:
            raise CompileError(f"{name}: a null value can't take modifiers")
        return _FieldMatcher(name, False, False, ())
    if op == "exists":
        if not isinstance(value, str) or value.lower() not in ("true", "false"):
            raise CompileError(f"{name}: exists takes true or false")
        return _FieldMatcher(name, False, value.lower() == "true", ())
    values = value if isinstance(value, list) else [value]
    if not values:
        raise CompileError(f"{name}: empty value list")
    if len(values) > p.MAX_VALUES_PER_FIELD:
        raise CompileError(f"{name}: more than {p.MAX_VALUES_PER_FIELD} values")
    matchers = []
    for v in values:
        if v is None:
            raise CompileError(f"{name}: null inside a value list")
        if isinstance(v, dict | list):
            raise CompileError(f"{name}: value must be a scalar or a list of scalars")
        matchers.append(_compile_value(op, _to_text(v), "cased" in flags, "hex" in flags))
    return _FieldMatcher(name, "all" in flags, None, tuple(matchers))


@dataclass(frozen=True)
class _MapSelection:
    probe: str
    matchers: tuple[_FieldMatcher, ...]

    def match(self, responses: Responses) -> bool:
        response = responses.get(self.probe)
        if response is None:
            return False
        return all(m.match(response) for m in self.matchers)

    def used(self) -> list[tuple[str, str]]:
        return [(self.probe, m.field) for m in self.matchers]


@dataclass(frozen=True)
class _AnySelection:
    maps: tuple[_MapSelection, ...]

    def match(self, responses: Responses) -> bool:
        return any(m.match(responses) for m in self.maps)

    def used(self) -> list[tuple[str, str]]:
        return [u for m in self.maps for u in m.used()]


@dataclass(frozen=True)
class _Keywords:
    values: tuple[_Value, ...]

    def match(self, responses: Responses) -> bool:
        response = responses.get(p.DEFAULT_PROBE, {})
        for matcher in self.values:
            for name in fields.KEYWORD_FIELDS:
                value = response.get(name)
                if value is not None and _any_element(value, matcher):
                    return True
        return False

    def used(self) -> list[tuple[str, str]]:
        return [(p.DEFAULT_PROBE, f) for f in fields.KEYWORD_FIELDS]


_Selection = _MapSelection | _AnySelection | _Keywords


def _compile_map(name: str, data: dict[str, Any], rule: AtharRule) -> _MapSelection:
    probe = p.DEFAULT_PROBE
    matchers = []
    for key in sorted(data):
        if key == "probe":
            probe_id = data[key]
            if not isinstance(probe_id, str) or not probe_id:
                raise CompileError(f"{name}: probe must be a probe id")
            if probe_id != p.DEFAULT_PROBE and probe_id not in rule.probes:
                raise CompileError(f"{name}: probe is not declared under probes")
            probe = probe_id
            continue
        field_name = key.split("|", 1)[0]
        if not fields.known(field_name):
            raise CompileError(f"{name}: unknown field {field_name[:64]!r}")
        matchers.append(_compile_field(key, data[key]))
    if not matchers:
        raise CompileError(f"{name}: no field conditions")
    return _MapSelection(probe, tuple(matchers))


def _compile_keywords(name: str, values: list[Any]) -> _Keywords:
    out = []
    for value in values:
        if value is None or isinstance(value, dict | list):
            raise CompileError(f"{name}: keywords must be plain values")
        out.append(_compile_value("contains", _to_text(value), False, False))
    return _Keywords(tuple(out))


def _compile_selection(name: str, value: Any, rule: AtharRule) -> _Selection:
    if isinstance(value, dict):
        return _compile_map(name, value, rule)
    if isinstance(value, list):
        if not value:
            raise CompileError(f"{name}: empty selection")
        if isinstance(value[0], dict):
            if not all(isinstance(v, dict) for v in value):
                raise CompileError(f"{name}: a list of maps can't also hold plain values")
            return _AnySelection(tuple(_compile_map(name, v, rule) for v in value))
        return _compile_keywords(name, value)
    if isinstance(value, str):
        return _compile_keywords(name, [value])
    raise CompileError(f"{name}: a selection is a map, a list of maps or a list of keywords")


@dataclass(frozen=True)
class _Extractor:
    name: str
    field: str
    regex: Any = None
    group: int | str = 0
    path: tuple[str, ...] = ()

    def apply(self, text: str) -> str | None:
        if self.regex is not None:
            found = self.regex.search(text)
            if found is None:
                return None
            got = found.group(self.group)
            return got if isinstance(got, str) else ""
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        for segment in self.path:
            if not isinstance(doc, dict) or segment not in doc:
                return None
            doc = doc[segment]
        if doc is None or isinstance(doc, dict | list):
            return None
        return _to_text(doc)


def _compile_extract(
    name: str, field_name: str, regex: str | None, jsonpath: str | None
) -> _Extractor:
    if not field_name:
        raise CompileError(f"extract {name}: missing field")
    if not fields.known(field_name):
        raise CompileError(f"extract {name}: unknown field")
    if regex and jsonpath:
        raise CompileError(f"extract {name}: use either regex or jsonpath, not both")
    if regex:
        compiled = _compile_re(regex)
        group: int | str = name if name in compiled.groupindex else min(1, compiled.groups)
        return _Extractor(name, field_name, regex=compiled, group=group)
    if jsonpath:
        rest = jsonpath[2:] if jsonpath.startswith("$.") else ""
        if not rest or any(c in rest for c in "[]*"):
            raise CompileError(f"extract {name}: only dotted jsonpaths like $.a.b are supported")
        return _Extractor(name, field_name, path=tuple(rest.split(".")))
    raise CompileError(f"extract {name}: needs a regex or a jsonpath")


@dataclass(frozen=True)
class Result:
    match: bool
    matched: tuple[str, ...]  # selections that held, sorted
    extracted: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CompiledRule:
    rule: AtharRule
    selections: dict[str, _Selection]
    node: cond.Node
    extractors: tuple[_Extractor, ...]
    warnings: tuple[Problem, ...]

    def evaluate(self, responses: Responses) -> Result:
        truth = {name: s.match(responses) for name, s in self.selections.items()}
        matched = tuple(sorted(n for n, held in truth.items() if held))
        if not cond.evaluate(self.node, truth):
            return Result(False, matched)
        return Result(True, matched, self._extract(responses.get(p.DEFAULT_PROBE, {})))

    def _extract(self, response: Fields) -> dict[str, str]:
        out: dict[str, str] = {}
        for x in self.extractors:
            value = response.get(x.field)
            if value is None:
                continue
            for element in value if isinstance(value, list) else [value]:
                got = x.apply(_to_text(element))
                if got is not None:
                    out[x.name] = got
                    break
        return out

    def fields_used(self) -> dict[str, list[str]]:
        used: dict[str, set[str]] = {}
        for s in self.selections.values():
            for probe, name in s.used():
                used.setdefault(probe, set()).add(name)
        for x in self.extractors:
            used.setdefault(p.DEFAULT_PROBE, set()).add(x.field)
        return {probe: sorted(names) for probe, names in used.items()}


def compile_rule(rule: AtharRule) -> CompiledRule:
    detection = rule.detection
    if "condition" not in detection:
        raise CompileError("detection: missing condition")
    condition_text = detection["condition"]
    if not isinstance(condition_text, str):
        raise CompileError("detection: condition must be a single string")
    selections = {
        name: _compile_selection(name, value, rule) for name, value in rule.selections.items()
    }
    if not selections:
        raise CompileError("detection: no selections")
    try:
        node = cond.parse(condition_text, list(selections))
    except cond.ConditionError as exc:
        raise CompileError(f"detection: condition: {exc}") from None
    used = cond.names(node)
    warnings = tuple(
        Problem("warning", f"selection {n[:64]!r} is not used in the condition")
        for n in sorted(selections)
        if n not in used
    )
    extractors = tuple(
        _compile_extract(name, x.field, x.regex, x.jsonpath)
        for name, x in sorted(rule.extract.items())
    )
    return CompiledRule(rule, selections, node, extractors, warnings)


@dataclass(frozen=True)
class TestResult:
    name: str
    passed: bool
    detail: str = ""


def run_tests(compiled: CompiledRule) -> list[TestResult]:
    out = []
    for i, test in enumerate(compiled.rule.tests):
        name = test.name or f"#{i + 1}"
        unknown = sorted(
            [f for f in test.response if not fields.known(f)]
            + [
                f"{pid}: {f}"
                for pid, resp in test.probes.items()
                for f in resp
                if not fields.known(f)
            ]
        )
        if unknown:
            out.append(TestResult(name, False, f"{len(unknown)} unknown field(s) in the response"))
            continue
        responses: dict[str, Fields] = {p.DEFAULT_PROBE: test.response, **test.probes}
        result = compiled.evaluate(responses)
        held = ", ".join(result.matched) or "none"
        if test.expect == "match" and not result.match:
            out.append(TestResult(name, False, f"expected match, got no_match (held: {held})"))
            continue
        if test.expect == "no_match" and result.match:
            out.append(TestResult(name, False, f"expected no_match, got match (held: {held})"))
            continue
        if test.expect not in p.EXPECTS:
            out.append(TestResult(name, False, "expect must be match or no_match"))
            continue
        if test.extracted:
            if test.expect != "match":
                out.append(TestResult(name, False, "extracted is only checked on expect: match"))
                continue
            wrong = sorted(k for k, v in test.extracted.items() if result.extracted.get(k) != v)
            if wrong:
                out.append(TestResult(name, False, f"extracted values differ: {', '.join(wrong)}"))
                continue
        out.append(TestResult(name, True))
    return out


@dataclass(frozen=True)
class Verdict:
    """`athar verify -strict` for one rule: problems, then the tests."""

    problems: tuple[Problem, ...]
    tests: tuple[TestResult, ...]

    @property
    def ok(self) -> bool:  # strict: a warning fails too
        return not self.problems and all(t.passed for t in self.tests)


def verify(rule: AtharRule) -> Verdict:
    problems = list(check(rule))
    try:
        compiled = compile_rule(rule)
    except CompileError as exc:
        return Verdict(tuple([*problems, Problem("error", str(exc))]), ())
    problems += compiled.warnings
    return Verdict(tuple(problems), tuple(run_tests(compiled)))
