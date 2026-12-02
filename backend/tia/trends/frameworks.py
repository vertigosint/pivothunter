"""The framework cases a trends case reads (T1.38, ADR-0013 decision 1).

A trends case lists framework cases; a snapshot reads the Shodan queries of their validated
rules (T2.29, ADR-0017; before, their saved Shodan signatures). The list stays editable;
each snapshot keeps the list it was taken with.

A framework case joins only when its TLP is at most the trends case's: a snapshot never shows a
reader of the trends case anything from a case marked above it. The checks run here, not only in
the routes.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.kinds import CaseAction, CaseKind, require_kind
from tia.db.models import Case, CaseRule, TrendCaseFramework

TLP_ORDER = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
MAX_FRAMEWORKS = 50


class TrendError(ValueError):
    """A trends request the service refuses (HTTP 409/422). The message is fixed text."""


def tlp_rank(tlp: str) -> int:
    return TLP_ORDER.index(tlp) if tlp in TLP_ORDER else len(TLP_ORDER)


async def trends_case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    """The trends case. LookupError when missing, CaseKindError for another kind."""
    return await require_kind(session, case_id, CaseAction.TRENDS)


async def selected_ids(session: AsyncSession, case: Case) -> list[uuid.UUID]:
    rows = await session.scalars(
        select(TrendCaseFramework.framework_case_id)
        .where(TrendCaseFramework.case_id == case.id)
        .order_by(TrendCaseFramework.created_at)
    )
    return list(rows)


async def framework_options(session: AsyncSession, case: Case) -> list[dict[str, Any]]:
    """Every framework case, with its validated rules, whether the trends case lists it and
    whether its TLP lets it join."""
    chosen = set(await selected_ids(session, case))
    counts = dict(
        (
            await session.execute(
                select(CaseRule.case_id, func.count())
                .where(CaseRule.status == "validated")
                .group_by(CaseRule.case_id)
            )
        ).all()
    )
    frameworks = await session.scalars(
        select(Case).where(Case.kind == CaseKind.FRAMEWORK.value).order_by(Case.title)
    )
    ceiling = tlp_rank(case.tlp)
    return [
        {
            "case_id": str(f.id),
            "title": f.title,
            "tlp": f.tlp,
            "tags": list(f.tags or []),
            "rules": int(counts.get(f.id, 0)),
            "selected": f.id in chosen,
            "allowed": tlp_rank(f.tlp) <= ceiling,
        }
        for f in frameworks
    ]


async def set_frameworks(
    session: AsyncSession, case: Case, framework_ids: list[uuid.UUID]
) -> list[uuid.UUID]:
    """Replace the trends case's framework list. Every id must be a framework case at most the
    trends case's TLP."""
    wanted = list(dict.fromkeys(framework_ids))
    if len(wanted) > MAX_FRAMEWORKS:
        raise TrendError(f"A trends case reads at most {MAX_FRAMEWORKS} framework cases.")
    found = (
        {c.id: c for c in await session.scalars(select(Case).where(Case.id.in_(wanted)))}
        if wanted
        else {}
    )
    for fid in wanted:
        framework = found.get(fid)
        if framework is None or framework.kind != CaseKind.FRAMEWORK.value:
            raise TrendError("Only framework cases can join a trends case.")
        if tlp_rank(framework.tlp) > tlp_rank(case.tlp):
            raise TrendError(
                "A framework case marked above this trends case's TLP cannot join it: "
                "raise the trends case's TLP first."
            )
    before = await selected_ids(session, case)
    await session.execute(delete(TrendCaseFramework).where(TrendCaseFramework.case_id == case.id))
    for fid in wanted:
        session.add(TrendCaseFramework(case_id=case.id, framework_case_id=fid))
    await record_audit(
        session,
        category="trends",
        action="frameworks_set",
        case_id=case.id,
        payload={
            "frameworks": len(wanted),
            "added": [str(f) for f in wanted if f not in before],
            "removed": [str(f) for f in before if f not in wanted],
        },
    )
    await session.commit()
    return wanted
