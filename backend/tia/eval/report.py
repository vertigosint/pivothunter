"""Eval results: a JSON file per labelled run (`eval/infra/results/`) and a Markdown table."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tia.eval.runner import EvalResult

# (ANALYST TUNING) How `tia eval compare` reads "v2 >= v1 at budget" (T2.17.g). It only states a
# reading: the analyst decides. A smaller recall than the baseline fails unless within the margin.
MIN_RUNS = 3  # the planner varies from run to run: fewer runs per case prove nothing
RECALL_MARGIN = 0.0
TIER2_SUFFIX = "+tier2"
CONTEXT_SUFFIX = "+ctx6"  # planner context 6 (ADR-0018)
NO_CLUSTERS_SUFFIX = "+ctx6nc"  # context 6 without cluster membership in the digest


def results_document(results: list[EvalResult], *, label: str, llm: str) -> dict[str, Any]:
    return {
        "label": label,
        "llm": llm,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "results": [r.as_dict() for r in results],
    }


def write_results(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8", newline="\n")


def table(results: list[EvalResult]) -> str:
    rows = [
        "| case | status | recall | missed | extra infra | waves | hunts | steps | credits "
        "| assessed | best cluster | LLM $ |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        rows.append(
            f"| {r.case_id} | {r.status} | {r.recall:.2f} | {len(r.missed)} | {len(r.extra)} "
            f"| {r.waves} | {r.hunt_rounds} | {r.steps} | {r.api_credits} | {r.assessments} "
            f"| {r.best_confidence or '-'} | {r.llm_cost_usd:.4f} |"
        )
    return "\n".join(rows)


def setup_name(row: dict[str, Any]) -> str:
    """`v1`, `langgraph` or `langgraph+supervisor`; then `+ctx6` at planner context 6
    (ADR-0018; `+ctx6nc` without cluster membership) and `+tier2` when the run had the second hop
    of the free enrichment (T2.31.a). Result files older than T2.17.g are v1."""
    engine = str(row.get("engine") or "v1")
    setup = f"{engine}+supervisor" if row.get("supervisor") else engine
    if int(row.get("context") or 5) >= 6:
        setup += CONTEXT_SUFFIX if row.get("clusters", True) else NO_CLUSTERS_SUFFIX
    return f"{setup}{TIER2_SUFFIX}" if row.get("tier2") else setup


def baseline_of(setup: str) -> str:
    """What `tia eval compare` reads a setup against, one change at a time: the same setup
    without the second hop for `+tier2`, the same engine at context 5 for `+ctx6` and `+ctx6nc`,
    `v1` for every other."""
    for suffix in (TIER2_SUFFIX, NO_CLUSTERS_SUFFIX, CONTEXT_SUFFIX):
        if setup.endswith(suffix):
            return setup.removesuffix(suffix)
    return "v1"


def _mean(rows: list[dict[str, Any]], key: str) -> float:
    return sum(float(r.get(key) or 0) for r in rows) / len(rows)


def grouped(documents: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """(case, setup) -> the rows of every run, from live documents only: a replay spends nothing
    and repeats the recorded decisions, so it says nothing about a model."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for document in documents:
        if document.get("llm") == "live":
            for row in document.get("results") or []:
                groups.setdefault((row["case_id"], setup_name(row)), []).append(row)
    return groups


def compare_table(
    groups: dict[tuple[str, str], list[dict[str, Any]]], memorised: frozenset[str] = frozenset()
) -> str:
    """One row per case and setup. A case in `memorised` (gate.yaml, code review F-021) is
    marked: a pack holds its answer, so its recall is knowledge retrieval."""
    rows = [
        "| case | setup | runs | recall (min-max) | extra infra | planner steps | credits | hunts "
        "| assessed | best cluster | LLM $ (max) |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (case, setup), runs in sorted(groups.items()):
        recalls = [float(r["recall"]) for r in runs]
        extra = sum(len(r.get("extra") or []) for r in runs) / len(runs)
        levels = sorted({str(r.get("best_confidence") or "-") for r in runs})
        costs = [run_spend(r) for r in runs]
        shown = f"{case} (memorised)" if case in memorised else case
        rows.append(
            f"| {shown} | {setup} | {len(runs)} | {_mean(runs, 'recall'):.2f} "
            f"({min(recalls):.2f}-{max(recalls):.2f}) | {extra:.1f} "
            f"| {_mean(runs, 'steps'):.1f} | {_mean(runs, 'api_credits'):.1f} "
            f"| {_mean(runs, 'hunt_rounds'):.1f} "
            f"| {_mean(runs, 'assessments'):.1f} | {', '.join(levels)} "
            f"| {sum(costs) / len(costs):.4f} ({max(costs):.4f}) |"
        )
    return "\n".join(rows)


def run_spend(row: dict[str, Any]) -> float:
    """What one run cost: its ledger, plus the paid calls no ledger charged (truncated output),
    at their worst case. Files older than that count stay at the ledger alone."""
    return float(row.get("llm_cost_usd") or 0) + float(row.get("uncharged_usd") or 0)


def spending(groups: dict[tuple[str, str], list[dict[str, Any]]]) -> dict[str, float]:
    """Dollars per setup (`run_spend`). Prices marked `verified: false` make it an estimate."""
    spent: dict[str, float] = {}
    for (_, setup), runs in groups.items():
        spent[setup] = spent.get(setup, 0.0) + sum(run_spend(r) for r in runs)
    return spent


def verdict(
    groups: dict[tuple[str, str], list[dict[str, Any]]], candidate: str, baseline: str = "v1"
) -> tuple[bool, list[str]]:
    """Whether `candidate` holds up against `baseline` on every case, and every reason it does
    not. Only cases that both ran count, and a case without enough runs fails: no proof, no pass."""
    problems: list[str] = []
    cases = sorted({case for case, setup in groups if setup == candidate})
    for case in cases:
        new, old = groups[(case, candidate)], groups.get((case, baseline), [])
        if len(new) < MIN_RUNS or len(old) < MIN_RUNS:
            problems.append(f"{case}: {len(new)} and {len(old)} runs, {MIN_RUNS} needed for each")
            continue
        gap = _mean(old, "recall") - _mean(new, "recall")
        if gap > RECALL_MARGIN:
            problems.append(f"{case}: recall {gap:.2f} below {baseline}")
        over = [r for r in new if 0 < float(r.get("budget_usd") or 0) < r["llm_cost_usd"]]
        if over:
            problems.append(f"{case}: {len(over)} run(s) over the case budget")
    if not cases:
        problems.append(f"no live run of {candidate}")
    return not problems, problems


def details(result: EvalResult) -> str:
    lines = [f"{result.case_id}: stop reason: {result.stop_reason or '-'}"]
    for name in ("found", "missed", "stretch_found", "extra", "world_misses"):
        values = getattr(result, name)
        if values:
            lines.append(f"  {name}: {', '.join(values)}")
    if result.replay_drift:
        lines.append(f"  replay drift at calls: {result.replay_drift}")
    return "\n".join(lines)
