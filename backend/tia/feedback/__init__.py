"""Analyst feedback loop and reference library (T1.35, ADR-0010).

- `vocab`: the typed verdicts and reasons (analyst-approved list, 2026-11-15).
- `service`: records reviews and feedback items, validated against the case (a rule is matched
  against the code-rendered outcome, never trusted as sent).
- `library`: a good run becomes an **example**, a bad verdict a **correction** (`lessons` rows of
  kind `example` / `correction`, approved at save: the analyst writes them). Values are
  triggers, matched by code; the text the planner reads is built by code plus the analyst's note.
- `corrections`: what code enforces from the feedback (generic traits, wrong rule fields,
  entities the analyst marked unrelated).
"""
