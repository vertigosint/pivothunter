"""CSV export of a case graph (T2.08): one row per entity and per relationship.

Unlike STIX, CSV keeps every entity type (including the ones with no SCO). Values are typed and
validated; attributes go as a JSON column. Free text inside attributes is exported as-is here —
CSV is for the analyst's own tools, not for re-import into a trust boundary (the STIX export is
the machine-importable one, HUMAN-REVIEW(HR-21/HR-23)).

Every cell goes through `neutralise_cell` (code review F-029): a spreadsheet runs a cell that
starts with a formula character as a formula, and source data (a URL path, a header value, a case
title) can start with one. OWASP's rule: prefix such a cell with a single quote
(https://owasp.org/www-community/attacks/CSV_Injection, checked 2026-11-17).
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

# OWASP CSV injection: = + - @, tab and carriage return. The full-width forms are included
# because some spreadsheets fold them to ASCII before they parse a cell.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠")


def neutralise_cell(value: object) -> str:
    """The cell as text, prefixed with ' when a spreadsheet would read it as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


class SafeCsvWriter:
    """`csv.writer` that neutralises every cell. Use it for every CSV TIA produces."""

    def __init__(self, out: io.StringIO) -> None:
        self._writer = csv.writer(out, lineterminator="\n")

    def writerow(self, row: list[Any]) -> None:
        self._writer.writerow([neutralise_cell(cell) for cell in row])


def export_csv(
    case: dict[str, Any],
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> bytes:
    value_by_id = {e["id"]: e["value"] for e in entities}
    out = io.StringIO()
    writer = SafeCsvWriter(out)
    writer.writerow(["kind", "id", "type", "src", "dst", "value", "attributes"])
    writer.writerow(
        ["case", case["id"], case.get("title") or "", "", "", f"tlp={case.get('tlp')}", ""]
    )
    for e in sorted(entities, key=lambda x: (x["type"], x["value"])):
        writer.writerow(
            [
                "entity",
                e["id"],
                e["type"],
                "",
                "",
                e["value"],
                json.dumps(e.get("attributes") or {}, ensure_ascii=False, sort_keys=True),
            ]
        )
    for r in sorted(relationships, key=lambda x: (x["type"], x["id"])):
        writer.writerow(
            [
                "relationship",
                r["id"],
                r["type"],
                value_by_id.get(r.get("src_entity_id"), ""),
                value_by_id.get(r.get("dst_entity_id"), ""),
                "",
                json.dumps(r.get("attributes") or {}, ensure_ascii=False, sort_keys=True),
            ]
        )
    return out.getvalue().encode("utf-8")
