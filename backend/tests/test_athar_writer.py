"""T2.25.b: canonical Athar YAML out (`tia.athar.writer`). The oracle checked on 2026-11-29 that
`athar verify -strict` accepts the writer's output of every rule under `eval/athar/rules/`
(57/57, 176/176 tests) and converts it as the original (342/342 conversions)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.private_data import requires
from tia.athar.evaluate import verify
from tia.athar.loader import load, safe_yaml
from tia.athar.writer import dump, near_miss, stable_id

RULES = Path(__file__).resolve().parents[2] / "eval" / "athar" / "rules"
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


@pytest.mark.parametrize(
    "path", sorted(RULES.rglob("*.yml")), ids=lambda p: f"{p.parent.name}/{p.name}"
)
def test_round_trip(path: Path) -> None:
    rule = load(path.read_text(encoding="utf-8"))
    text = dump(rule)
    again = load(text)
    assert again == rule
    assert dump(again) == text  # canonical: a second pass changes nothing
    assert verify(again).ok


@requires("eval/athar/rules/tia-per-service")
def test_key_order_and_quoting() -> None:
    rule = load((RULES / "tia-per-service" / "tia_pentagi.yml").read_text(encoding="utf-8"))
    text = dump(rule)
    keys = [line.split(":")[0] for line in text.splitlines() if re.match(r"^[a-z]", line)]
    assert keys == [
        "title",
        "id",
        "status",
        "description",
        "references",
        "author",
        "date",
        "tags",
        "target",
        "detection",
        "identifies",
        "confidence",
        "falsepositives",
        "tests",
        "native",
    ]
    assert "http.favicon.mmh3: -1596753120" in text  # an int field stays a bare integer
    assert "date: '2026-11-29'" in text  # text stays quoted
    assert "condition: '1 of sel_*'" in text


@requires("eval/athar/rules/tia-per-service")
def test_text_that_looks_like_another_type_stays_text() -> None:
    rule = load(
        (RULES / "tia-per-service" / "tia_strix.yml")
        .read_text(encoding="utf-8")
        .replace("http.title|contains: Strix Results", "tls.cert.serial: '0100'")
        .replace("Welcome - Strix Results -", "x")
    )
    text = dump(rule)
    assert "tls.cert.serial: '0100'" in text
    assert safe_yaml(text)["detection"]["sel_title"]["tls.cert.serial"] == "0100"


@requires("eval/athar/rules/tia-per-service")
def test_a_rule_with_unknown_keys_is_never_written() -> None:
    rule = load(
        (RULES / "tia-per-service" / "tia_strix.yml").read_text(encoding="utf-8") + "x: 1\n"
    )
    with pytest.raises(ValueError, match="unknown"):
        dump(rule)


def test_stable_id() -> None:
    a = stable_id("pentagi", "html_title=PentAGI")
    assert UUID4.match(a)
    assert a == stable_id("pentagi", "html_title=PentAGI")
    assert a != stable_id("pentagi", "html_title=PentAGI ")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("http.title", "ARTEX"),
        ("http.title", "#"),
        ("http.favicon.mmh3", "-1596753120"),
        ("http.body.sha256", "26f76fcfac4b29f4508615d74244793cef02d7f3027e410fe192d96c05c52d1d"),
        ("tls.cert.issuer.cn", "PentAGI CA"),
    ],
)
def test_near_miss_differs_by_more_than_case(field: str, value: str) -> None:
    other = near_miss(field, value)
    assert other.lower() != value.lower()
    assert value.lower() not in other.lower()
