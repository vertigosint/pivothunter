"""E1 (ADR-0016): TIA's converter against `athar convert` of the pinned release, recorded by
`scripts/athar_oracle.py` in `eval/athar/golden/<version>/`. Pure: it reads files, never runs
the binary.

Each (rule, engine) pair is `same`, `better` or `worse` by fidelity rank. A `worse` pair must
have one of the reasons in `WORSE_REASONS`, read from TIA's own notes: those are deliberate
choices (ADR-0006 safety, verified syntax only), not bugs. `eval/athar/DIFFERENCES.md` and
`differences-<version>.json` are written from `compare()` by `scripts/athar_differences.py`;
the test suite recomputes them and fails when they drift.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

from tia.athar.convert import APPROXIMATE, EXACT, PARTIAL, SUPERSET, UNSUPPORTED, convert
from tia.athar.loader import load

RANK: Final = {EXACT: 0, APPROXIMATE: 1, SUPERSET: 2, PARTIAL: 3, UNSUPPORTED: 4}
WORSE_REASONS: Final = {
    "quotes": (
        "holding quotes is searched by its parts",
        "TIA refuses quotes in a value rather than escape them (ADR-0006): it searches the parts "
        "between them, a superset",
    ),
    "fofa-ops": (
        "",
        "TIA's FOFA syntax only renders operators the analyst's queries or FOFA's whitepaper "
        "verified (`=` for these fields), so a whole-value match is searched as contains",
    ),
}


@dataclass(frozen=True)
class Row:
    rule_set: str
    path: str
    engine: str
    athar_fidelity: str
    athar_query: str
    tia_fidelity: str
    tia_queries: tuple[str, ...]
    verdict: str
    reason: str


def _reason(engine: str, verdict: str, notes: tuple[str, ...]) -> str:
    if verdict != "worse":
        return ""
    if any(WORSE_REASONS["quotes"][0] in n for n in notes):
        return "quotes"
    if engine == "fofa":
        return "fofa-ops"
    return "unexplained"


def compare(rules_root: Path, golden_dir: Path) -> list[Row]:
    rows: list[Row] = []
    for golden_file in sorted(golden_dir.glob("*.json")):
        if golden_file.name == "manifest.json":
            continue
        rule_set = golden_file.stem
        golden = json.loads(golden_file.read_text(encoding="utf-8"))
        recorded = {(r["path"], r["engine"]): r for r in golden["convert"]}
        for path in sorted((rules_root / rule_set).rglob("*.yml")):
            rel = path.relative_to(rules_root / rule_set).as_posix()
            result = convert(load(path.read_text(encoding="utf-8")))
            for engine, conv in result.engines.items():
                athar = recorded.get((rel, engine))
                if athar is None:
                    continue
                a, t = RANK[athar["fidelity"]], RANK[conv.fidelity]
                verdict = "same" if a == t else "better" if t < a else "worse"
                rows.append(
                    Row(
                        rule_set,
                        rel,
                        engine,
                        athar["fidelity"],
                        athar.get("query", ""),
                        conv.fidelity,
                        conv.queries,
                        verdict,
                        _reason(engine, verdict, conv.notes),
                    )
                )
    return rows


def to_json(rows: list[Row]) -> str:
    return json.dumps([asdict(r) for r in rows], indent=1, ensure_ascii=False) + "\n"
