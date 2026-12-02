"""Read an Athar rule safely and type it (ADR-0016 §3, spec §2-§9 of the pinned release).

YAML safety (a rule is untrusted input):
- the text is capped (`MAX_RULE_BYTES`) before parsing; one document only;
- anchors and aliases are refused (no alias bombs), and so is any explicit tag;
- nesting depth and node count are capped while composing;
- duplicate mapping keys are refused (YAML would keep the last one silently);
- **every scalar stays the text the author wrote** (the only implicit type kept is null), so
  a string field's `0100` stays `0100` (spec §6); ints, booleans and ports are converted where
  the spec types them.

`load()` raises `AtharError` when the text is not a rule TIA can type. `check()` lists the
problems `athar verify` reports (errors and warnings, `cli/internal/rule/check.go` at v0.5.0),
and TIA refuses unknown top-level keys outright (ADR-0016 §1). Probes are typed and checked for
safety, never sent. `untrusted_flags()` screens every free-text field.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Final

import yaml

from tia.athar import profile as p
from tia.trust.injection import is_injection_suspect
from tia.trust.tokens import is_suspect

_UUID4: Final = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_NULL_TAG: Final = "tag:yaml.org,2002:null"
_ALLOWED_TAGS: Final = frozenset(
    {"tag:yaml.org,2002:str", "tag:yaml.org,2002:seq", "tag:yaml.org,2002:map", _NULL_TAG}
)
_HEADER_NAME: Final = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class AtharError(ValueError):
    """The text is not a rule TIA can read. The message never quotes the rule's text."""


@dataclass(frozen=True)
class Problem:
    severity: str  # "error" | "warning"
    message: str


# --- safe YAML -------------------------------------------------------------------------------


class _Loader(yaml.SafeLoader):
    """SafeLoader with text scalars, no aliases or anchors, no explicit tags, bounded size."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if isinstance(event, yaml.AliasEvent):
            raise AtharError("YAML aliases are not accepted")
        if getattr(event, "anchor", None):
            raise AtharError("YAML anchors are not accepted")
        self._nodes += 1
        if self._nodes > p.MAX_YAML_NODES:
            raise AtharError(f"more than {p.MAX_YAML_NODES} YAML nodes")
        self._depth += 1
        if self._depth > p.MAX_YAML_DEPTH:
            raise AtharError(f"YAML nested deeper than {p.MAX_YAML_DEPTH}")
        node = super().compose_node(parent, index)
        self._depth -= 1
        if node is None or node.tag not in _ALLOWED_TAGS:
            raise AtharError("explicit YAML tags are not accepted")
        return node

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise AtharError("mapping keys must be text")
            if key in seen:
                raise AtharError(f"duplicate key {key[:64]!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=True)


# Keep only the null resolver: every other plain scalar is text.
_Loader.yaml_implicit_resolvers = {
    first: [(tag, regex) for tag, regex in resolvers if tag == _NULL_TAG]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def safe_yaml(text: str) -> Any:
    if not isinstance(text, str):
        raise AtharError("a rule is text")
    if len(text.encode("utf-8", "surrogatepass")) > p.MAX_RULE_BYTES:
        raise AtharError(f"rule larger than {p.MAX_RULE_BYTES} bytes")
    try:
        return yaml.load(text, Loader=_Loader)  # noqa: S506  # nosec B506
    except AtharError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark is not None else ""
        raise AtharError(f"not valid YAML{where}") from None


# --- the typed rule --------------------------------------------------------------------------


@dataclass(frozen=True)
class Related:
    id: str
    type: str


@dataclass(frozen=True)
class Target:
    protocol: str
    transport: str | None = None
    tls: str | None = None
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class Probe:
    """A custom probe (spec §4). Kept with the rule, checked for safety, never sent by TIA."""

    protocol: str
    method: str | None = None
    path: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    send: str | None = None
    read_max_bytes: int | None = None
    read_timeout_ms: int | None = None
    has_request: bool = False


@dataclass(frozen=True)
class Extract:
    field: str
    regex: str | None = None
    jsonpath: str | None = None


@dataclass(frozen=True)
class Test:
    name: str
    expect: str
    response: dict[str, Any] = field(default_factory=dict)
    probes: dict[str, dict[str, Any]] = field(default_factory=dict)
    extracted: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class AtharRule:
    title: str
    id: str
    status: str
    target: Target
    detection: dict[str, Any]
    identifies: dict[str, str]
    confidence: str
    related: tuple[Related, ...] = ()
    description: str | None = None
    references: tuple[str, ...] = ()
    author: str | None = None
    date: str | None = None
    modified: str | None = None
    tags: tuple[str, ...] = ()
    probes: dict[str, Probe] = field(default_factory=dict)
    extract: dict[str, Extract] = field(default_factory=dict)
    falsepositives: tuple[str, ...] = ()
    tests: tuple[Test, ...] = ()
    native: dict[str, str] = field(default_factory=dict)
    unknown_keys: tuple[str, ...] = ()

    @property
    def selections(self) -> dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k != "condition"}

    @property
    def condition(self) -> Any:
        return self.detection.get("condition")


# --- conversion helpers ----------------------------------------------------------------------


def _text(value: Any, where: str, *, cap: int = p.MAX_TEXT_FIELD, empty: bool = False) -> str:
    if not isinstance(value, str):
        raise AtharError(f"{where} must be text")
    if len(value) > cap:
        raise AtharError(f"{where} longer than {cap} characters")
    if not empty and not value.strip():
        raise AtharError(f"{where} is empty")
    return value


def _opt_text(value: Any, where: str, *, cap: int = p.MAX_TEXT_FIELD) -> str | None:
    return None if value is None else _text(value, where, cap=cap, empty=True)


def _texts(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise AtharError(f"{where} must be a list")
    return tuple(_text(v, f"{where}[{i}]") for i, v in enumerate(value))


def _map(value: Any, where: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AtharError(f"{where} must be a mapping")
    return value


def _int(value: Any, where: str, low: int, high: int) -> int:
    text = value if isinstance(value, str) else ""
    if not re.fullmatch(r"[+-]?[0-9]+", text.strip()):
        raise AtharError(f"{where} must be an integer")
    number = int(text)
    if not low <= number <= high:
        raise AtharError(f"{where} must be in {low}..{high}")
    return number


def _scalar_tree(value: Any, where: str, depth: int = 0) -> Any:
    """Detection and test values: text, null, lists and mappings of them (already bounded)."""
    if value is None or isinstance(value, str):
        if isinstance(value, str) and len(value) > p.MAX_RESPONSE_VALUE:
            raise AtharError(f"{where}: value too long")
        return value
    if isinstance(value, list):
        return [_scalar_tree(v, where, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _scalar_tree(v, where, depth + 1) for k, v in value.items()}
    raise AtharError(f"{where}: unexpected value")


def _related(value: Any) -> tuple[Related, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise AtharError("related must be a list")
    out = []
    for i, item in enumerate(value):
        item = _map(item, f"related[{i}]")
        extra = set(item) - {"id", "type"}
        if extra:
            raise AtharError(f"related[{i}] has unknown keys")
        out.append(
            Related(_text(item.get("id"), "related.id"), _text(item.get("type"), "related.type"))
        )
    return tuple(out)


def _target(value: Any) -> Target:
    data = _map(value, "target")
    extra = set(data) - set(p.TARGET_KEYS)
    if extra:
        raise AtharError("target has unknown keys")
    ports = data.get("ports")
    if ports is not None and not isinstance(ports, list):
        raise AtharError("target.ports must be a list")
    return Target(
        protocol=_text(data.get("protocol", ""), "target.protocol", empty=True),
        transport=_opt_text(data.get("transport"), "target.transport"),
        tls=_opt_text(data.get("tls"), "target.tls"),
        ports=tuple(_int(v, "target.ports", 1, 65535) for v in ports or []),
    )


def _probe(name: str, value: Any) -> Probe:
    data = _map(value, f"probes.{name}")
    if set(data) - p.PROBE_KEYS:
        raise AtharError(f"probes.{name} has unknown keys")
    request = data.get("request")
    req = _map(request, f"probes.{name}.request")
    if set(req) - p.REQUEST_KEYS:
        raise AtharError(f"probes.{name}.request has unknown keys")
    headers = _map(req.get("headers"), f"probes.{name}.request.headers")
    read = _map(data.get("read"), f"probes.{name}.read")
    if set(read) - p.READ_KEYS:
        raise AtharError(f"probes.{name}.read has unknown keys")
    return Probe(
        protocol=_text(data.get("protocol", ""), f"probes.{name}.protocol", empty=True),
        method=_opt_text(req.get("method"), f"probes.{name}.method"),
        path=_opt_text(req.get("path"), f"probes.{name}.path"),
        headers=tuple(
            (_text(k, "probe header"), _text(v, "probe header", empty=True))
            for k, v in headers.items()
        ),
        send=_opt_text(data.get("send"), f"probes.{name}.send"),
        read_max_bytes=(
            None
            if read.get("max_bytes") is None
            else _int(read["max_bytes"], "read.max_bytes", 1, 1 << 20)
        ),
        read_timeout_ms=(
            None
            if read.get("timeout_ms") is None
            else _int(read["timeout_ms"], "read.timeout_ms", 1, 600_000)
        ),
        has_request=request is not None,
    )


def _extract(name: str, value: Any) -> Extract:
    data = _map(value, f"extract.{name}")
    if set(data) - p.EXTRACT_KEYS:
        raise AtharError(f"extract.{name} has unknown keys")
    return Extract(
        field=_text(data.get("field", ""), f"extract.{name}.field", empty=True),
        regex=_opt_text(data.get("regex"), f"extract.{name}.regex", cap=p.MAX_PATTERN_BYTES),
        jsonpath=_opt_text(data.get("jsonpath"), f"extract.{name}.jsonpath"),
    )


def _test(i: int, value: Any) -> Test:
    data = _map(value, f"tests[{i}]")
    if set(data) - set(p.TEST_KEYS):
        raise AtharError(f"tests[{i}] has unknown keys (this release knows {list(p.TEST_KEYS)})")
    response = _map(data.get("response"), f"tests[{i}].response")
    probes = _map(data.get("probes"), f"tests[{i}].probes")
    extracted = _map(data.get("extracted"), f"tests[{i}].extracted")
    return Test(
        name=_text(data.get("name", ""), f"tests[{i}].name", empty=True),
        expect=_text(data.get("expect", ""), f"tests[{i}].expect", empty=True),
        response=_scalar_tree(response, f"tests[{i}].response"),
        probes={k: _scalar_tree(_map(v, "test probe"), "test probe") for k, v in probes.items()},
        extracted={k: _text(v, "extracted", empty=True) for k, v in extracted.items()},
    )


def load(text: str) -> AtharRule:
    """Athar YAML -> typed rule. Raises `AtharError`."""
    data = safe_yaml(text)
    if not isinstance(data, dict):
        raise AtharError("a rule is a YAML mapping")
    detection = _map(data.get("detection"), "detection")
    selections = [k for k in detection if k != "condition"]
    if len(selections) > p.MAX_SELECTIONS:
        raise AtharError(f"more than {p.MAX_SELECTIONS} selections")
    tests = data.get("tests")
    if tests is not None and not isinstance(tests, list):
        raise AtharError("tests must be a list")
    if tests and len(tests) > p.MAX_TESTS:
        raise AtharError(f"more than {p.MAX_TESTS} tests")
    identifies = _map(data.get("identifies"), "identifies")
    if set(identifies) - set(p.IDENTIFIES_KEYS):
        raise AtharError("identifies has unknown keys")
    native = _map(data.get("native"), "native")
    return AtharRule(
        title=_text(data.get("title", ""), "title", empty=True),
        id=_text(data.get("id", ""), "id", empty=True),
        status=_text(data.get("status", ""), "status", empty=True),
        target=_target(data.get("target")),
        detection=_scalar_tree(detection, "detection"),
        identifies={k: _text(v, f"identifies.{k}", empty=True) for k, v in identifies.items()},
        confidence=_text(data.get("confidence", ""), "confidence", empty=True),
        related=_related(data.get("related")),
        description=_opt_text(data.get("description"), "description"),
        references=_texts(data.get("references"), "references"),
        author=_opt_text(data.get("author"), "author"),
        date=_opt_text(data.get("date"), "date"),
        modified=_opt_text(data.get("modified"), "modified"),
        tags=_texts(data.get("tags"), "tags"),
        probes={k: _probe(k, v) for k, v in _map(data.get("probes"), "probes").items()},
        extract={k: _extract(k, v) for k, v in _map(data.get("extract"), "extract").items()},
        falsepositives=_texts(data.get("falsepositives"), "falsepositives"),
        tests=tuple(_test(i, t) for i, t in enumerate(tests or [])),
        native={k: _text(v, f"native.{k}") for k, v in native.items()},
        unknown_keys=tuple(sorted(k for k in data if k not in p.TOP_LEVEL_KEYS)),
    )


# --- checks (`athar verify`) -----------------------------------------------------------------


def _unsafe_probe(probe: Probe) -> list[str]:
    why = []
    if probe.protocol.lower() == "http" and probe.has_request:
        if probe.method and probe.method.upper() not in p.SAFE_METHODS:
            why.append("method is not GET, HEAD or OPTIONS")
        if probe.path and (
            not probe.path.startswith("/") or any(c <= " " or c == "\x7f" for c in probe.path)
        ):
            why.append("path must start with / and hold no space or control character")
        for name, value in probe.headers:
            if not _HEADER_NAME.match(name):
                why.append("a header name is not an HTTP token")
            elif name.lower() in p.UNSAFE_PROBE_HEADERS:
                why.append("a header sends credentials, a body or a method override")
            if any((c < " " and c != "\t") or c == "\x7f" for c in value):
                why.append("a header value holds a control character")
    return why


def check(rule: AtharRule) -> list[Problem]:
    """What `athar verify` reports about the rule itself (not its tests)."""
    out: list[Problem] = []

    def error(message: str) -> None:
        out.append(Problem("error", message))

    def warning(message: str) -> None:
        out.append(Problem("warning", message))

    for key in rule.unknown_keys:
        error(f"unknown top-level key {key[:64]!r}")  # TIA refuses them (ADR-0016 §1)
    if not rule.title.strip():
        error("missing title")
    if not rule.id:
        error("missing id")
    elif not _UUID4.match(rule.id):
        error("id is not a lowercase UUIDv4")
    if not rule.status:
        error("missing status")
    elif rule.status not in p.STATUSES:
        error(f"status is not one of {sorted(p.STATUSES)}")
    if not rule.confidence:
        error("missing confidence")
    elif rule.confidence not in p.CONFIDENCES:
        error(f"confidence is not one of {list(p.CONFIDENCES)}")
    for rel in rule.related:
        if not _UUID4.match(rel.id):
            error("a related id is not a lowercase UUIDv4")
        if rel.type not in p.RELATED_TYPES:
            error(f"related type is not one of {sorted(p.RELATED_TYPES)}")
    if not rule.target.protocol:
        error("missing target.protocol")
    if rule.target.transport and rule.target.transport not in p.TRANSPORTS:
        error("target.transport is not tcp or udp")
    if rule.target.tls and rule.target.tls not in p.TLS_MODES:
        error("target.tls is not auto, required or none")
    for name, probe in sorted(rule.probes.items()):
        if name == p.DEFAULT_PROBE:
            error("probe id 'default' is reserved for the baseline probe")
        if not probe.protocol:
            error(f"probe {name[:64]!r}: missing protocol")
        for why in _unsafe_probe(probe):
            error(f"probe {name[:64]!r}: {why}")
    if not rule.detection:
        error("missing detection")
    if not rule.identifies.get("product") and not rule.identifies.get("family"):
        error("identifies needs at least a product or a family")
    category = rule.identifies.get("category")
    if not category:
        error("missing identifies.category")
    elif category not in p.CATEGORIES:
        error("identifies.category is not in the spec's list")
    for engine in rule.native:
        if engine not in p.NATIVE_ENGINES:
            warning(f"native engine {engine[:32]!r} is not one the spec names")
    positive = negative = False
    for i, test in enumerate(rule.tests):
        label = test.name or f"#{i + 1}"
        if not test.name:
            error(f"test {label}: missing name")
        if test.expect not in p.EXPECTS:
            error(f"test {label[:64]!r}: expect must be match or no_match")
        positive |= test.expect == "match"
        negative |= test.expect == "no_match"
        if not test.response and not test.probes:
            error(f"test {label[:64]!r}: missing response")
        for probe_id in sorted(test.probes):
            if probe_id not in rule.probes:
                error(f"test {label[:64]!r}: probe {probe_id[:64]!r} is not declared")
    if not positive:
        warning("no test with expect: match")
    if not negative:
        warning("no test with expect: no_match")
    return out


def untrusted_flags(rule: AtharRule) -> list[str]:
    """Names of free-text fields a screener flags (the text itself is never returned)."""
    fields: list[tuple[str, str]] = [("title", rule.title)]
    fields += [("description", rule.description or ""), ("author", rule.author or "")]
    fields += [(f"references[{i}]", v) for i, v in enumerate(rule.references)]
    fields += [(f"falsepositives[{i}]", v) for i, v in enumerate(rule.falsepositives)]
    fields += [(f"tags[{i}]", v) for i, v in enumerate(rule.tags)]
    fields += [(f"identifies.{k}", v) for k, v in rule.identifies.items()]
    fields += [(f"native.{k}", v) for k, v in rule.native.items()]
    fields += [(f"tests[{i}].name", t.name) for i, t in enumerate(rule.tests)]
    return sorted({name for name, text in fields if text and _suspect(text)})


def _suspect(text: str) -> bool:
    return is_injection_suspect(text) or is_suspect(text)
