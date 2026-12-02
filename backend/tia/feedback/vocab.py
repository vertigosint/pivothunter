"""Typed feedback vocabulary (T1.35). Reasons approved by the analyst in chat, 2026-11-15."""

from __future__ import annotations

from typing import Literal

Verdict = Literal["complete", "partial", "wrong"]
Reason = Literal[
    "generic_trait",
    "wrong_field",
    "too_broad",
    "missed_pivot",
    "useless_pivot",
    "wrong_assessment",
]
RuleRating = Literal["good", "bad"]
EntityLabel = Literal["confirmed", "unrelated"]

REASON_TEXT: dict[str, str] = {
    "generic_trait": (
        "a generic trait (shared by unrelated hosts: a framework, a hoster, a default)"
    ),
    "wrong_field": "the wrong field for this trait",
    "too_broad": "too broad (matches far more than one operator's hosts)",
    "missed_pivot": "a pivot the run should have taken was missed",
    "useless_pivot": "a pivot that brought nothing useful",
    "wrong_assessment": "a wrong assessment of the cluster",
}
VERDICT_TEXT: dict[str, str] = {
    "complete": "found the operator's infrastructure",
    "partial": "found part of the operator's infrastructure",
    "wrong": "went the wrong way",
}
MAX_NOTE_CHARS = 1500
