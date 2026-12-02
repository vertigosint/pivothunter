"""Do the live MISP warning lists block an eval world's indicator? (T1.47, ADR-0014).

The council's measure for the list choice (2026-11-28): every seed, expected and stretch value of
the analyst's eval cases (Volt Typhoon's routers, Pikabot's C2s…) stays pivotable. The lists are
read live from GitHub, so this cannot be a fixed offline test any more: `tia noise warninglists
--check-eval` runs it on what the feed serves, and the live test `test_warninglists_live.py` runs
it after a download (`TIA_LIVE_TESTS=1`).
"""

from __future__ import annotations

from pathlib import Path

import yaml

from tia.cases.iocs import detect
from tia.engine.noise.filter import NoiseFilter
from tia.engine.noise.warninglists import WARNINGLIST_CATEGORY


def eval_values(cases_dir: Path) -> list[tuple[str, str, str]]:
    """(case id, entity type or "", value) for every seed, expected and stretch value."""
    out: list[tuple[str, str, str]] = []
    for path in sorted(cases_dir.glob("*.yaml")):
        case = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for seed in case.get("seeds") or []:
            value = seed if isinstance(seed, str) else str(seed.get("value", ""))
            out.append((path.stem, "", value))
        for key in ("expected", "stretch"):
            for item in case.get(key) or []:
                if isinstance(item, dict) and item.get("value"):
                    out.append((path.stem, str(item.get("type", "")), str(item["value"])))
    return out


def blocked_eval_values(noise: NoiseFilter, cases_dir: Path) -> list[tuple[str, str, list[str]]]:
    """(case id, value, blocking lists) for each eval value a warning list would block."""
    out: list[tuple[str, str, list[str]]] = []
    for case, etype, value in eval_values(cases_dir):
        kind = etype or detect(value).type
        entity = {"type": kind, "value": value, "attributes": {}}
        if any(t.category == WARNINGLIST_CATEGORY for t in noise.classify(entity)):
            lists = [h.list for h in noise.warnings(entity) if h.effect == "block"]
            out.append((case, value, lists))
    return out
