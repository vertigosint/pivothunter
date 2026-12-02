"""T2.25.b: the passive Athar evaluator (`tia.athar.evaluate`), operator by operator, and its
conformance with the official CLI's recorded verdicts (`eval/athar/golden/`, ADR-0016 E1)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from tests.private_data import requires
from tia.athar.evaluate import CompileError, compile_rule, verify
from tia.athar.loader import load

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "eval" / "athar" / "rules"
GOLDEN = REPO / "eval" / "athar" / "golden" / "v0.5.0"


def _rule(detection: str, extra: str = "") -> str:
    return f"""\
title: t
id: 0b3a7f58-2f6c-4a8e-9a51-7d1b0c2f4e11
status: test
target: {{protocol: http}}
{extra}detection:
{detection}
identifies: {{family: f, category: c2}}
confidence: low
"""


def _matches(detection: str, response: dict[str, Any], extra: str = "", probes: Any = None) -> bool:
    compiled = compile_rule(load(_rule(detection, extra)))
    return compiled.evaluate({"default": response, **(probes or {})}).match


def _one(field_spec: str, value: Any) -> str:
    return f"  s:\n    {field_spec}\n  condition: s".replace("VALUE", json.dumps(value))


@pytest.mark.parametrize(
    ("spec", "response", "expected"),
    [
        ("http.title: PentAGI", {"http.title": "pentagi"}, True),  # case-insensitive
        ("http.title: PentAGI", {"http.title": "PentAGI Console"}, False),  # whole value
        ("http.title|contains: AGI", {"http.title": "PentAGI Console"}, True),
        ("http.title|startswith: Pent", {"http.title": "PentAGI"}, True),
        ("http.title|startswith: AGI", {"http.title": "PentAGI"}, False),
        ("http.title|endswith: AGI", {"http.title": "PentAGI"}, True),
        ("http.title|cased: PentAGI", {"http.title": "pentagi"}, False),
        ("http.title|contains|cased: AGI", {"http.title": "PentAGI"}, True),
        ("http.title: Pent*", {"http.title": "PentAGI"}, True),  # wildcard
        ("http.title: Pent?GI", {"http.title": "PentAGI"}, True),
        ("http.title: 'a\\*b'", {"http.title": "a*b"}, True),  # escaped wildcard
        ("http.title: 'a\\*b'", {"http.title": "axxb"}, False),
        ("http.title: 'a.c'", {"http.title": "abc"}, False),  # regex metacharacters are literal
        ("http.title|re: '^Pent[A-Z]+$'", {"http.title": "PentAGI"}, True),
        ("http.title|re: '^pent'", {"http.title": "PentAGI"}, False),  # re is case-sensitive
        ("http.title|re: '(?i)^pent'", {"http.title": "PentAGI"}, True),
        ("http.status_code|gte: 200", {"http.status_code": "204"}, True),
        ("http.status_code|lt: 300", {"http.status_code": "404"}, False),
        ("http.status_code|gt: 1", {"http.status_code": "n/a"}, False),
        ("http.headers.server|exists: true", {"http.headers.server": "nginx"}, True),
        ("http.headers.server|exists: false", {"http.title": "x"}, True),
        ("http.headers.server: null", {"http.headers.server": None}, True),
        ("tls.cert.san|endswith: .nip.io", {"tls.cert.san": ["a.example", "x.nip.io"]}, True),
        ("tls.cert.san|endswith: .nip.io", {"tls.cert.san": ["a.example"]}, False),
        ("tls.cert.san|contains|all: [a, b]", {"tls.cert.san": ["xa", "yb"]}, True),
        ("tls.cert.san|contains|all: [a, z]", {"tls.cert.san": ["xa", "yb"]}, False),
        ("x-shodan.ip|cidr: 10.0.0.0/8", {"x-shodan.ip": "10.2.3.4"}, True),
        ("x-shodan.ip|cidr: 10.0.0.0/8", {"x-shodan.ip": "::ffff:10.2.3.4"}, True),
        ("x-shodan.ip|cidr: 10.0.0.0/8", {"x-shodan.ip": "11.2.3.4"}, False),
        ("service.banner|hex|startswith: '5353 482d'", {"service.banner": "SSH-2.0"}, True),
        ("service.banner|hex: '5353'", {"service.banner": "SSH"}, False),
        ("http.favicon.mmh3: -1596753120", {"http.favicon.mmh3": "-1596753120"}, True),
        ("http.favicon.mmh3: -1596753120", {"http.favicon.mmh3": "-1596753121"}, False),
        ("http.title: [a, PentAGI]", {"http.title": "pentagi"}, True),  # a list is OR
    ],
)
def test_operators(spec: str, response: dict[str, Any], expected: bool) -> None:
    assert _matches(f"  s:\n    {spec}\n  condition: s", response) is expected


def test_a_map_is_and_a_list_of_maps_is_or() -> None:
    both = "  s:\n    http.title: a\n    http.headers.server: b\n  condition: s"
    assert _matches(both, {"http.title": "a", "http.headers.server": "b"})
    assert not _matches(both, {"http.title": "a"})
    either = "  s:\n    - http.title: a\n    - http.headers.server: b\n  condition: s"
    assert _matches(either, {"http.headers.server": "b"})


def test_keywords_search_banner_headers_and_body() -> None:
    detection = "  kw:\n    - Basic realm\n  condition: kw"
    assert _matches(detection, {"http.headers_raw": 'WWW-Authenticate: Basic realm="ARTEX"'})
    assert not _matches(detection, {"http.title": "Basic realm"})


def test_probe_bound_selection_reads_its_probe_only() -> None:
    extra = "probes:\n  css:\n    protocol: http\n    request: {path: /a.css}\n"
    detection = "  s:\n    probe: css\n    http.body.sha256: 'ab'\n  condition: s"
    assert _matches(detection, {"http.title": "x"}, extra, {"css": {"http.body.sha256": "AB"}})
    assert not _matches(detection, {"http.body.sha256": "ab"}, extra)  # no probe response


def test_extract_regex_group_and_jsonpath() -> None:
    extra = (
        "extract:\n  brand:\n    field: http.title\n    regex: '^(?P<brand>.+?) — '\n"
        "  version:\n    field: http.body\n    jsonpath: $.info.version\n"
    )
    compiled = compile_rule(
        load(_rule("  s:\n    http.title|contains: Console\n  condition: s", extra))
    )
    result = compiled.evaluate(
        {"default": {"http.title": "NKW — Console", "http.body": '{"info": {"version": 3}}'}}
    )
    assert result.match and result.extracted == {"brand": "NKW", "version": "3"}


@pytest.mark.parametrize(
    "detection",
    [
        "  s:\n    http.title|contains|startswith: a\n  condition: s",
        "  s:\n    http.title|regex: a\n  condition: s",
        "  s:\n    http.titel: a\n  condition: s",
        "  s:\n    http.headers.Server: a\n  condition: s",
        "  s:\n    http.title|exists: maybe\n  condition: s",
        "  s:\n    http.title|re: '(unclosed'\n  condition: s",
        "  s:\n    http.title|gt: many\n  condition: s",
        "  s:\n    x-shodan.ip|cidr: 10.0.0.0/33\n  condition: s",
        "  s:\n    service.banner|hex: zz\n  condition: s",
        "  s:\n    service.banner|hex|re: aa\n  condition: s",
        "  s:\n    http.title: []\n  condition: s",
        "  s:\n    http.title|contains: null\n  condition: s",
        "  s:\n    probe: nope\n    http.title: a\n  condition: s",
        "  s:\n    http.title: a\n  condition: t",
        "  s:\n    http.title: a\n",
    ],
)
def test_invalid_detections_are_compile_errors(detection: str) -> None:
    with pytest.raises(CompileError):
        compile_rule(load(_rule(detection)))


def test_catastrophic_patterns_run_in_linear_time() -> None:
    """ReDoS (E6): `(a+)+$` on 200 kB would hang a backtracking engine; RE2 does not."""
    detection = "  s:\n    http.body|re: '(a+)+$'\n  condition: s"
    compiled = compile_rule(load(_rule(detection)))
    start = time.monotonic()
    assert not compiled.evaluate({"default": {"http.body": "a" * 200_000 + "!"}}).match
    wildcard = compile_rule(
        load(_rule("  s:\n    http.body: '*a*a*a*a*a*a*a*a*b'\n  condition: s"))
    )
    assert not wildcard.evaluate({"default": {"http.body": "a" * 200_000}}).match
    assert time.monotonic() - start < 2.0


def test_a_long_re_pattern_is_refused() -> None:
    with pytest.raises(CompileError, match="longer"):
        compile_rule(load(_rule(f"  s:\n    http.title|re: '{'a' * 2000}'\n  condition: s")))


def test_unused_selection_is_a_warning() -> None:
    rule = load(_rule("  s:\n    http.title: a\n  t:\n    http.title: b\n  condition: s"))
    assert [w.message for w in compile_rule(rule).warnings] == [
        "selection 't' is not used in the condition"
    ]


# --- conformance with the official CLI (golden, recorded by scripts/athar_oracle.py) ----------

_SUMMARY = re.compile(r"^(\d+) rules, (\d+) failed; (\d+)/(\d+) tests passed")


@pytest.mark.parametrize(
    "rule_set",
    [
        "upstream-v0.5.0",
        *(
            pytest.param(s, marks=requires(f"eval/athar/rules/{s}"))
            for s in ("tia-per-query", "tia-per-service")
        ),
    ],
)
def test_same_verdict_as_athar_verify(rule_set: str) -> None:
    golden = json.loads((GOLDEN / f"{rule_set}.json").read_text(encoding="utf-8"))
    summary = next(m for line in golden["verify"]["output"] if (m := _SUMMARY.match(line)))
    rules, failed, passed, total = (int(x) for x in summary.groups())
    files = sorted((RULES / rule_set).rglob("*.yml"))
    verdicts = [verify(load(f.read_text(encoding="utf-8"))) for f in files]
    assert len(files) == rules
    assert sum(not v.ok for v in verdicts) == failed
    assert sum(len(v.tests) for v in verdicts) == total
    assert sum(t.passed for v in verdicts for t in v.tests) == passed
