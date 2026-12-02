"""Case kinds (T1.37, ADR-0012; trends T1.38, ADR-0013): a pivot, framework or trends case.

The analyst picks the kind when the case is created; it never changes afterwards. The kind decides
which inputs the case accepts, so that an indicator can never lead to a read of GitHub and a
framework repository never seeds a pivot:

- ``pivot``: indicators (seeds), manual transforms, playbooks and the agent. No code analysis.
- ``framework``: code analysis of a public repository. No seeds, transforms, playbooks or agent.
- ``trends``: trend snapshots over the validated rules of the framework cases it lists (T2.29).
  Nothing else: no seeds, no code analysis, and no rule or query of its own.

Pivot and framework cases keep their rules (T2.29, ADR-0017: proposed by TIA, validated by the
analyst) and composite queries (free counts, one-page searches), and every kind keeps
assessments, reports, exports and feedback.

The check runs in the services that create the work (`require_kind`), not only in the routes:
the API, the CLI and any later caller get the same refusal.
"""

from __future__ import annotations

import uuid
from enum import StrEnum

from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Case


class CaseKind(StrEnum):
    PIVOT = "pivot"
    FRAMEWORK = "framework"
    TRENDS = "trends"


class CaseAction(StrEnum):
    """The inputs a kind restricts. Anything not listed here is open to both kinds."""

    SEEDS = "seeds"
    TRANSFORM = "transform"
    PLAYBOOK = "playbook"
    AGENT = "agent"
    CODE_ANALYSIS = "code_analysis"
    HUNT = "hunt"  # composite queries
    RULES = "rules"  # case rules: validate, edit, dismiss, import (T2.29)
    TRENDS = "trends"  # framework list and trend snapshots


ALLOWED: dict[CaseKind, frozenset[CaseAction]] = {
    CaseKind.PIVOT: frozenset(
        {
            CaseAction.SEEDS,
            CaseAction.TRANSFORM,
            CaseAction.PLAYBOOK,
            CaseAction.AGENT,
            CaseAction.HUNT,
            CaseAction.RULES,
        }
    ),
    CaseKind.FRAMEWORK: frozenset({CaseAction.CODE_ANALYSIS, CaseAction.HUNT, CaseAction.RULES}),
    CaseKind.TRENDS: frozenset({CaseAction.TRENDS}),
}

_REFUSAL: dict[CaseAction, str] = {
    CaseAction.SEEDS: "Indicators can only be added to a pivot case.",
    CaseAction.TRANSFORM: "Transforms run only in a pivot case.",
    CaseAction.PLAYBOOK: "Playbooks run only in a pivot case.",
    CaseAction.AGENT: "The agent runs only in a pivot case.",
    CaseAction.CODE_ANALYSIS: "A framework repository can only be analysed in a framework case.",
    CaseAction.HUNT: "Queries belong to a pivot or framework case.",
    CaseAction.RULES: "Rules belong to a pivot or framework case.",
    CaseAction.TRENDS: "Trend snapshots run only in a trends case.",
}


class CaseKindError(PermissionError):
    """The case's kind does not accept this action (HTTP 409). The message is fixed text."""


def allows(kind: str, action: CaseAction) -> bool:
    try:
        return action in ALLOWED[CaseKind(kind)]
    except ValueError:
        return False  # an unknown kind accepts nothing


def check_kind(case: Case, action: CaseAction) -> None:
    if not allows(case.kind, action):
        raise CaseKindError(_REFUSAL[action])


async def require_kind(session: AsyncSession, case_id: uuid.UUID, action: CaseAction) -> Case:
    """The case, if its kind accepts `action`. LookupError when missing, CaseKindError when not."""
    case = await session.get(Case, case_id)
    if case is None:
        raise LookupError("case not found")
    check_kind(case, action)
    return case
