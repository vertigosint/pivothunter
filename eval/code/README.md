# Framework code analysis benchmark

Cases for the code analysis (ADR-0008): a public GitHub repository at a pinned commit in, the
analyst's final hunting rules for that framework as the expected output. Each case measures how
close the automatic rules come. The project's own cases are not published
([why](../README.md)); this folder documents the format.

| Path | What |
|---|---|
| `cases/<id>.yaml` | one case (format below); `review_status: approved` once you checked it |
| `recordings/<id>.json.gz` | one live run: GitHub's answers (file contents only when the licence allows it) and the LLM answers (no prompt) |
| `results/<label>.json` | the scores of one labelled run |
| `gate.yaml` | an optional floor: minimum replayed trait recall per case |

## Case format

| Key | Meaning |
|---|---|
| `repository` | `url`, `commit` (40 hex: a branch would move), `licence` (SPDX id read at the commit) |
| `analyst_files` | the files you pointed at (paths at the commit, line ranges) |
| `expected_traits` | **scored.** Values reachable from the code at the commit: `kind`, `value`, `setting`, and `at` (path and lines where the value is); `match: contains` when your rule uses part of the value |
| `observed_only` | **reported, never scored.** Values your rules hold that the repository cannot give (`dependency`, `not_in_source`, `not_from_code` such as a JARM) |
| `analyst_rules` | your rules verbatim, per tool |

Check every expected value by hand against the repository at `commit` before you approve a case.

**Approved cases are also triage examples.** The production code analysis shows the model, as
typed examples, the paths and traits of the approved cases of *other* frameworks
(`tia/codeanalysis/context.py`), so keep only cases you trust in `cases/`.

## Commands (from `backend/`)

```bash
uv run --extra dev tia eval code list
uv run --extra dev tia eval code run --all                        # replay: free, offline
uv run --extra dev tia eval code run <id> --llm live --record     # paid: GitHub and LLM calls
uv run --extra dev tia eval code compare <label-prefix>
```
