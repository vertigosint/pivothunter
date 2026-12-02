"""T2.32: an Athar rule read as typed rows for the Rules tab (`tia.athar.summary`)."""

from __future__ import annotations

from tests.test_athar_loader import RULE
from tia.athar.loader import load
from tia.athar.summary import (
    KEYWORDS_FIELD,
    MAX_ALTERNATIVES,
    MAX_CONDITIONS,
    MAX_VALUE_CHARS,
    MAX_VALUES,
    summarise,
)

HEAD = """\
title: A rule
id: eb676741-65ea-4f68-a958-70647b398721
status: experimental
target:
  protocol: http
identifies:
  family: example
  category: offensive-tool
confidence: medium
"""


def _rule(detection: str) -> dict[str, object]:
    return summarise(load(HEAD + detection))


def test_the_summary_is_the_rules_own_content() -> None:
    out = summarise(load(RULE))
    assert out["status"] == "experimental" and out["confidence"] == "high"
    assert out["identifies"] == {
        "product": "PentAGI",
        "family": "pentagi",
        "category": "offensive-tool",
    }
    assert out["target"] == {"protocol": "http", "transport": None, "tls": "auto", "ports": [8443]}
    assert out["condition"] == "1 of sel_*"
    assert (out["selection_count"], out["condition_count"], out["tests"]) == (2, 2, 2)
    assert out["selections"] == [
        {
            "name": "sel_title",
            "alternatives": [
                [
                    {
                        "field": "http.title",
                        "modifiers": ["contains"],
                        "values": ["PentAGI"],
                        "more": 0,
                    }
                ]
            ],
            "more": 0,
        },
        {
            "name": "sel_ca",
            "alternatives": [
                [
                    {
                        "field": "tls.cert.issuer.cn",
                        "modifiers": [],
                        "values": ["PentAGI CA"],
                        "more": 0,
                    }
                ]
            ],
            "more": 0,
        },
    ]


def test_value_lists_null_values_and_the_probe_key() -> None:
    out = _rule(
        """\
detection:
  sel:
    service.port: [80, 443, 8080]
    http.headers.server: null
    http.title|exists: true
  condition: sel
"""
    )
    conditions = out["selections"][0]["alternatives"][0]  # type: ignore[index]
    assert conditions == [
        {"field": "service.port", "modifiers": [], "values": ["80", "443", "8080"], "more": 0},
        {"field": "http.headers.server", "modifiers": ["exists"], "values": ["false"], "more": 0},
        {"field": "http.title", "modifiers": ["exists"], "values": ["true"], "more": 0},
    ]
    assert out["condition_count"] == 3


def test_a_list_of_maps_is_alternatives_and_keywords_are_one_condition() -> None:
    out = _rule(
        """\
detection:
  any:
    - http.title: One
    - http.title: Two
      service.port: 8443
  words:
    - beacon
    - teamserver
  condition: any or words
"""
    )
    by_name = {s["name"]: s for s in out["selections"]}  # type: ignore[union-attr]
    assert [len(a) for a in by_name["any"]["alternatives"]] == [1, 2]
    assert by_name["words"]["alternatives"] == [
        [
            {
                "field": KEYWORDS_FIELD,
                "modifiers": ["contains"],
                "values": ["beacon", "teamserver"],
                "more": 0,
            }
        ]
    ]
    assert out["condition_count"] == 5


def test_an_oversized_rule_is_clipped_and_counted() -> None:
    values = ", ".join(str(1000 + n) for n in range(MAX_VALUES + 5))
    fields = "\n".join(f"    http.headers.x-h{n}: v" for n in range(MAX_CONDITIONS + 3))
    maps = "\n".join(f"    - http.title: t{n}" for n in range(MAX_ALTERNATIVES + 2))
    out = _rule(
        f"""\
detection:
  ports:
    service.port: [{values}]
  long:
    http.title: {"x" * (MAX_VALUE_CHARS + 50)}
  wide:
{fields}
  many:
{maps}
  condition: 1 of them
"""
    )
    by_name = {s["name"]: s for s in out["selections"]}  # type: ignore[union-attr]
    ports = by_name["ports"]["alternatives"][0][0]
    assert len(ports["values"]) == MAX_VALUES and ports["more"] == 5
    long_value = by_name["long"]["alternatives"][0][0]["values"][0]
    assert len(long_value) == MAX_VALUE_CHARS and long_value.endswith("…")
    assert len(by_name["wide"]["alternatives"][0]) == MAX_CONDITIONS
    assert len(by_name["many"]["alternatives"]) == MAX_ALTERNATIVES and by_name["many"]["more"] == 2
    # Every condition is counted, shown or not.
    assert out["condition_count"] == 1 + 1 + (MAX_CONDITIONS + 3) + (MAX_ALTERNATIVES + 2)
