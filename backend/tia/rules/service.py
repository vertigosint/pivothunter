"""The analyst's decisions on a case's rules (T2.29, ADR-0017).

Only these are stored: a proposal validated as is or edited, a rule the analyst brings
(an Athar text), a proposal dismissed. Every write checks the text through `tia.athar`, is
case-scoped, kind-checked (pivot and framework cases only) and audited with the text's SHA-256,
never the text itself.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.kinds import CaseAction, require_kind
from tia.db.models import Case, CaseRule
from tia.rules import counting
from tia.rules import proposals as proposals_mod
from tia.rules.athar import RuleTextError, analyse, canonical, free_counts, title


class RuleError(ValueError):
    """A request the rules service refuses (HTTP 409/422). The message is fixed text."""


class RuleNotFoundError(LookupError):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def rule_out(row: CaseRule) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(row.id),
        "case_id": str(row.case_id),
        "status": row.status,
        "origin": row.origin,
        "proposal_key": row.proposal_key,
        "name": row.name,
        "version": row.version,
        "yaml": row.yaml,
        "proposed_yaml": row.proposed_yaml,
        "edited": bool(row.yaml and row.proposed_yaml and row.yaml != row.proposed_yaml),
        "validated_by": str(row.validated_by) if row.validated_by else None,
        "validated_at": row.validated_at.isoformat() if row.validated_at else None,
        "counts": dict(row.counts or {}),
        "migrated_from": (row.legacy or {}).get("sig_type"),
    }
    if row.yaml:
        try:
            out |= analyse(row.yaml)
        except Exception:  # noqa: BLE001 - a stored rule a newer Athar refuses stays listed
            out["verify"] = {"ok": False, "problems": [], "tests_passed": 0, "tests": 0}
            out["engines"] = {}
            out["untrusted_fields"] = []
    return out


def _rule_key(engines: Any) -> tuple[Any, ...] | None:
    """The duplicate test: every engine's queries, fidelity and uncovered conditions.

    A Shodan conversion is lossy (a JARM or body-hash condition it cannot express lands in
    `uncovered`), so equal Shodan queries alone do not make two rules the same: a stricter
    proposal must stay listed. None when the rule has no query at all."""
    if not isinstance(engines, dict):
        return None
    key: list[tuple[Any, ...]] = []
    for engine in sorted(engines):
        view = engines.get(engine)
        if not isinstance(view, dict):
            continue
        key.append(
            (
                str(engine),
                str(view.get("fidelity")),
                tuple(sorted(str(q) for q in view.get("queries") or [])),
                tuple(sorted(str(u) for u in view.get("uncovered") or [])),
            )
        )
    if not any(queries for _, _, queries, _ in key):
        return None
    return tuple(key)


def dedupe(
    validated: list[dict[str, Any]], proposals: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """The proposals still to list, and how many were hidden as duplicates.

    A proposal whose queries a validated rule already has, on every engine and with the same
    uncovered conditions, is a duplicate (analyst 2026-11-30): it is not listed again; each
    such validated rule names it (`also_proposed`) instead. A validated rule that no longer
    passes the Athar checks hides nothing: its correction must stay offered."""
    by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for rule in validated:
        if not (rule.get("verify") or {}).get("ok"):
            continue
        if (key := _rule_key(rule.get("engines"))) is not None:
            by_key.setdefault(key, []).append(rule)
    listed: list[dict[str, Any]] = []
    hidden = 0
    for p in proposals:
        key = _rule_key(p.get("engines"))
        twins = by_key.get(key, []) if key is not None else []
        if not twins:
            listed.append(p)
            continue
        for twin in twins:
            twin.setdefault("also_proposed", []).append(p["source"])
        hidden += 1
    return listed, hidden


async def _rows(session: AsyncSession, case_id: uuid.UUID) -> list[CaseRule]:
    return list(
        await session.scalars(
            select(CaseRule).where(CaseRule.case_id == case_id).order_by(CaseRule.created_at)
        )
    )


def rate_counts(totals: Any, deps: Any) -> list[dict[str, Any]] | None:
    """What each free Shodan count says about its query (`outcome.rate_breadth`, the same
    thresholds as a run's outcome; indicative). None when there is nothing to rate."""
    from tia.engine.outcome import rate_breadth

    if not isinstance(totals, list) or not totals:
        return None
    try:
        above = int(deps.noise.policy.prevalence.count_above)
    except (AttributeError, TypeError, ValueError):
        return None
    return [rate_breadth(t if isinstance(t, int) else None, above) for t in totals]


async def list_rules(session: AsyncSession, case: Case, deps: Any) -> dict[str, Any]:
    """The rules tab: TIA's open proposals, the validated rules and the dismissed ones."""
    rows = await _rows(session, case.id)
    decided = {r.proposal_key for r in rows if r.proposal_key}
    validated = [rule_out(r) for r in rows if r.status == "validated"]
    every = await proposals_mod.proposals(session, case, deps)
    # T2.32: a validated rule keeps the typed origin of its proposal while TIA still proposes
    # it (the cluster or the analysis may have changed since), and its counts are rated.
    contexts = {p["key"]: p.get("context") for p in every}
    for rule in validated:
        rule["context"] = contexts.get(rule["proposal_key"]) if rule["proposal_key"] else None
        if (breadth := rate_counts(rule["counts"].get("totals"), deps)) is not None:
            rule["counts"]["breadth"] = breadth
    open_proposals = [p for p in every if p["key"] not in decided]
    # T2.25.j: a cluster rule Shodan counts above the prevalence threshold on every query is
    # listed apart with its counts, never proposed (a shared template, not one operator).
    broad = [p for p in open_proposals if p.get("too_broad")]
    proposed, hidden = dedupe(validated, [p for p in open_proposals if not p.get("too_broad")])
    return {
        "proposed": proposed,
        "hidden_duplicates": hidden,
        "too_broad": [
            {
                "key": p["key"],
                "title": p["title"],
                "source": p["source"],
                "counts": p.get("counts"),
                "breadth": rate_counts(p.get("counts"), deps),
            }
            for p in broad
        ],
        "validated": validated,
        # T2.33: where a rule can be counted, and at what cost (the analyst picks; Shodan first).
        "count_engines": await counting.engines_info(session, deps),
        "dismissed": [
            {"id": str(r.id), "name": r.name, "proposal_key": r.proposal_key, "origin": r.origin}
            for r in rows
            if r.status == "dismissed"
        ],
    }


async def get_rule(session: AsyncSession, rule_id: uuid.UUID) -> CaseRule:
    row = await session.get(CaseRule, rule_id)
    if row is None:
        raise RuleNotFoundError(str(rule_id))
    return row


async def _checked_case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    return await require_kind(session, case_id, CaseAction.RULES)


def _text(raw: str) -> str:
    try:
        return canonical(raw)
    except RuleTextError as exc:
        raise RuleError(str(exc)) from None


async def validate(
    session: AsyncSession,
    case_id: uuid.UUID,
    deps: Any,
    *,
    proposal_key: str | None,
    yaml: str | None,
    name: str | None,
    user_id: uuid.UUID | None,
) -> CaseRule:
    """Validate a proposal (as proposed, or with the analyst's edited text), or store a rule
    the analyst brings (`yaml` without `proposal_key`)."""
    case = await _checked_case(session, case_id)
    proposed: dict[str, Any] | None = None
    if proposal_key is not None:
        existing = await session.scalar(
            select(CaseRule).where(
                CaseRule.case_id == case.id, CaseRule.proposal_key == proposal_key
            )
        )
        if existing is not None:
            raise RuleError("This proposal was already decided: edit or withdraw that rule.")
        proposed = proposals_mod.find(
            await proposals_mod.proposals(session, case, deps), proposal_key
        )
        if proposed is None:
            raise RuleError("This proposal no longer exists: reload the rules.")
    elif yaml is None:
        raise RuleError("Give a proposal to validate or the text of a rule.")
    text = _text(yaml if yaml is not None else str(proposed["yaml"]))  # type: ignore[index]
    row = CaseRule(
        case_id=case.id,
        status="validated",
        origin=proposed["origin"] if proposed else "analyst",
        proposal_key=proposal_key,
        name=(name or title(text))[:200],
        proposed_yaml=proposed["yaml"] if proposed else None,
        yaml=text,
        version=1,
        validated_by=user_id,
        validated_at=datetime.now(UTC),
        counts={},
        legacy={},
    )
    session.add(row)
    await session.flush()
    await record_audit(
        session,
        category="rule",
        action="validate",
        case_id=case.id,
        payload={
            "rule_id": str(row.id),
            "origin": row.origin,
            "proposal_key": proposal_key,
            "edited": bool(proposed and text != proposed["yaml"]),
            "sha256": _sha(text),
        },
    )
    await session.commit()
    await session.refresh(row)
    return row


async def update(
    session: AsyncSession,
    rule_id: uuid.UUID,
    *,
    yaml: str | None,
    name: str | None,
    user_id: uuid.UUID | None,
) -> CaseRule:
    """A new version of a validated rule (the analyst's edit)."""
    row = await get_rule(session, rule_id)
    await _checked_case(session, row.case_id)
    if row.status != "validated":
        raise RuleError("Only a validated rule can be edited.")
    changed = False
    if yaml is not None:
        text = _text(yaml)
        if text != row.yaml:
            row.yaml, row.counts, changed = text, {}, True
    if name is not None and name.strip() and name.strip()[:200] != row.name:
        row.name, changed = name.strip()[:200], True
    if not changed:
        return row
    row.version += 1
    row.validated_by, row.validated_at = user_id, datetime.now(UTC)
    await record_audit(
        session,
        category="rule",
        action="edit",
        case_id=row.case_id,
        payload={"rule_id": str(row.id), "version": row.version, "sha256": _sha(row.yaml or "")},
    )
    await session.commit()
    await session.refresh(row)
    return row


async def dismiss(
    session: AsyncSession, case_id: uuid.UUID, deps: Any, *, proposal_key: str
) -> CaseRule:
    """Set a proposal aside: it leaves the proposed list (withdraw it to see it again)."""
    case = await _checked_case(session, case_id)
    proposed = proposals_mod.find(await proposals_mod.proposals(session, case, deps), proposal_key)
    if proposed is None:
        raise RuleError("This proposal no longer exists: reload the rules.")
    row = CaseRule(
        case_id=case.id,
        status="dismissed",
        origin=proposed["origin"],
        proposal_key=proposal_key,
        name=str(proposed["title"])[:200],
        proposed_yaml=proposed["yaml"],
        yaml=None,
        counts={},
        legacy={},
    )
    session.add(row)
    await session.flush()
    await record_audit(
        session,
        category="rule",
        action="dismiss",
        case_id=case.id,
        payload={"rule_id": str(row.id), "proposal_key": proposal_key},
    )
    await session.commit()
    await session.refresh(row)
    return row


async def withdraw(session: AsyncSession, rule_id: uuid.UUID) -> uuid.UUID:
    """Undo a decision: a validated or dismissed proposal is proposed again (if TIA still
    proposes it); a rule the analyst brought is deleted."""
    row = await get_rule(session, rule_id)
    await _checked_case(session, row.case_id)
    case_id = row.case_id
    await record_audit(
        session,
        category="rule",
        action="withdraw",
        case_id=case_id,
        payload={"rule_id": str(row.id), "status": row.status, "origin": row.origin},
    )
    await session.delete(row)
    await session.commit()
    return case_id


async def _paid_counts(
    session: AsyncSession,
    case_id: uuid.UUID,
    text: str,
    engine: str,
    deps: Any,
    *,
    confirmed: bool,
    rule_id: uuid.UUID | None,
) -> dict[str, Any]:
    """A count on an engine other than Shodan (T2.33): asked by the analyst, audited with the
    text's SHA and the requests spent, never the text or a query."""
    try:
        counted = await counting.engine_counts(
            text, engine, deps, case_id=case_id, confirmed=confirmed
        )
    except counting.CountRefusedError as exc:
        raise RuleError(str(exc)) from None
    await record_audit(
        session,
        category="rule",
        action="count",
        case_id=case_id,
        payload={
            "rule_id": str(rule_id) if rule_id else None,
            "engine": engine,
            "requests": counted["requests"],
            "stopped": counted["stopped"] is not None,
            "sha256": _sha(text),
        },
    )
    if counted["stopped"] is not None and all(r["total"] is None for r in counted["rows"]):
        # A quota stopped the count before any total: the audit keeps the attempt, the rule
        # keeps nothing, and the analyst reads the provider's reason (fixed text).
        await session.commit()
        raise RuleError(str(counted["stopped"]))
    return counted


async def preview(
    session: AsyncSession,
    case: Case,
    text: str,
    deps: Any,
    *,
    count: bool,
    engine: str = "shodan",
    confirmed: bool = False,
) -> dict[str, Any]:
    """A text checked and analysed before it is saved, counted on demand: Shodan's free count
    by default, another engine only when the analyst names it (T2.33)."""
    if case.kind not in ("pivot", "framework"):
        raise RuleError("Rules belong to a pivot or framework case.")
    canonical_text = _text(text)
    out = {"yaml": canonical_text, **analyse(canonical_text)}
    if count and engine == "shodan":
        out["counts"] = await free_counts(canonical_text, deps.sources.get("shodan"))
        out["breadth"] = rate_counts(out["counts"], deps)
    elif count:
        out["engine_counts"] = await _paid_counts(
            session, case.id, canonical_text, engine, deps, confirmed=confirmed, rule_id=None
        )
        await session.commit()
    return out


async def count(
    session: AsyncSession,
    rule_id: uuid.UUID,
    deps: Any,
    *,
    engine: str = "shodan",
    confirmed: bool = False,
) -> CaseRule:
    """Counts of a validated rule's queries, kept on the rule: Shodan's free count (no credit)
    by default, another engine only when the analyst names it (T2.33). One engine's count
    never erases another's; a new text erases them all (`update`)."""
    row = await get_rule(session, rule_id)
    if row.status != "validated" or not row.yaml:
        raise RuleError("Only a validated rule is counted.")
    kept = dict(row.counts or {})
    if engine == "shodan":
        totals = await free_counts(row.yaml, deps.sources.get("shodan"))
        if totals is None:
            raise RuleError("Shodan is not configured: no free count.")
        row.counts = {
            **kept,
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "totals": totals,
        }
    else:
        counted = await _paid_counts(
            session, row.case_id, row.yaml, engine, deps, confirmed=confirmed, rule_id=row.id
        )
        row.counts = {**kept, "engines": {**dict(kept.get("engines") or {}), engine: counted}}
    await session.commit()
    await session.refresh(row)
    return row
