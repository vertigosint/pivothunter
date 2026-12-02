"""What an Athar rule says, as typed rows a list can show (T2.32).

The Rules tab lists several rules side by side: the analyst tells them apart by what each one
matches, not by its title. This is that reading of the typed rule (`loader.AtharRule`): the
target, what it identifies, and each selection's field conditions with their modifiers and
values. It is a view of the rule's own text, nothing more: no score, no verdict.

Values are the rule's text (third-party or analyst text): clipped, shown as plain text by the
UI, never put in a prompt. Lists are capped so one oversized rule cannot swell a response.
"""

from __future__ import annotations

from typing import Any, Final

from tia.athar import profile as p
from tia.athar.loader import AtharRule

MAX_VALUE_CHARS: Final = 160
MAX_VALUES: Final = 6  # values shown per condition; the rest is counted in `more`
MAX_CONDITIONS: Final = 12  # conditions shown per alternative
MAX_ALTERNATIVES: Final = 8  # maps of a list-of-maps selection
MAX_LISTED_SELECTIONS: Final = 16
KEYWORDS_FIELD: Final = "keywords"


def _clip(value: Any) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= MAX_VALUE_CHARS else text[: MAX_VALUE_CHARS - 1] + "…"


def _condition(key: str, value: Any) -> dict[str, Any]:
    name, *modifiers = key.split("|")
    if value is None:  # a null value: the field must be absent
        return {"field": _clip(name), "modifiers": ["exists"], "values": ["false"], "more": 0}
    values = value if isinstance(value, list) else [value]
    scalars = [v for v in values if not isinstance(v, dict | list)]
    return {
        "field": _clip(name),
        "modifiers": [_clip(m) for m in modifiers[:4]],
        "values": [_clip(v) for v in scalars[:MAX_VALUES]],
        "more": max(0, len(scalars) - MAX_VALUES),
    }


def _map(data: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """One map's field conditions (the `probe` key is not a condition), and how many it has."""
    keys = [k for k in data if k != "probe"]
    return [_condition(k, data[k]) for k in keys[:MAX_CONDITIONS]], len(keys)


def _selection(name: str, value: Any) -> tuple[dict[str, Any], int]:
    """A selection as alternatives (any one holds), each a list of conditions (all hold)."""
    if isinstance(value, dict):
        conditions, total = _map(value)
        return {"name": _clip(name), "alternatives": [conditions], "more": 0}, total
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        alternatives: list[list[dict[str, Any]]] = []
        total = 0
        for item in value:
            conditions, count = _map(item)
            total += count
            if len(alternatives) < MAX_ALTERNATIVES:
                alternatives.append(conditions)
        return (
            {
                "name": _clip(name),
                "alternatives": alternatives,
                "more": max(0, len(value) - MAX_ALTERNATIVES),
            },
            total,
        )
    # Keywords: plain values searched in the response's text fields.
    words = value if isinstance(value, list) else [value]
    scalars = [w for w in words if w is not None and not isinstance(w, dict | list)]
    keywords = {
        "field": KEYWORDS_FIELD,
        "modifiers": ["contains"],
        "values": [_clip(w) for w in scalars[:MAX_VALUES]],
        "more": max(0, len(scalars) - MAX_VALUES),
    }
    return {"name": _clip(name), "alternatives": [[keywords]], "more": 0}, len(scalars)


def summarise(rule: AtharRule) -> dict[str, Any]:
    """The rule's own content as typed rows: target, identity, selections and counts."""
    selections: list[dict[str, Any]] = []
    conditions = 0
    names = list(rule.selections)
    for name in names:
        row, count = _selection(name, rule.selections[name])
        conditions += count
        if len(selections) < MAX_LISTED_SELECTIONS:
            selections.append(row)
    return {
        "status": _clip(rule.status),
        "confidence": _clip(rule.confidence),
        "identifies": {
            k: _clip(rule.identifies[k]) for k in p.IDENTIFIES_KEYS if k in rule.identifies
        },
        "target": {
            "protocol": _clip(rule.target.protocol),
            "transport": None if rule.target.transport is None else _clip(rule.target.transport),
            "tls": None if rule.target.tls is None else _clip(rule.target.tls),
            "ports": list(rule.target.ports[:16]),
        },
        "condition": _clip(rule.condition),
        "selections": selections,
        "selection_count": len(names),
        "condition_count": conditions,
        "tests": len(rule.tests),
        "tags": [_clip(t) for t in rule.tags[:8]],
    }
