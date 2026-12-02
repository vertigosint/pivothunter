"""An Athar text as a case rule: checked, analysed per engine, counted for free (T2.29).

Moved from the T2.25.e `athar_rule` signatures (`tia.infra.signatures`, removed by ADR-0017).
The text is third-party or analyst text: it is loaded, checked and re-written canonically by
`tia.athar`, never put in a prompt; its free-text fields a screener flags are reported by name.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from tia.gateway.sources.shodan.client import ShodanSourceClient

MAX_RULE_CHARS = 65_536


class RuleTextError(ValueError):
    """The text is not a valid Athar rule. The message is safe to show (no rule text)."""


def canonical(text: str) -> str:
    """An Athar rule -> its canonical YAML. Refused when it does not load, has an error
    `athar verify` would report, or does not compile; warnings pass."""
    from tia.athar.evaluate import CompileError, compile_rule
    from tia.athar.loader import AtharError, check, load
    from tia.athar.writer import dump

    if len(text) > MAX_RULE_CHARS:
        raise RuleTextError(f"a rule is at most {MAX_RULE_CHARS} characters")
    try:
        rule = load(text)
        errors = [p.message for p in check(rule) if p.severity == "error"]
        if errors:
            raise RuleTextError(f"not a valid Athar rule: {errors[0]}")
        compile_rule(rule)
        return dump(rule)
    except (AtharError, CompileError) as exc:
        raise RuleTextError(f"not a valid Athar rule: {exc}") from None


def title(text: str) -> str:
    from tia.athar.loader import load

    return str(load(text).title)[:200]


def analyse(text: str) -> dict[str, Any]:
    """`verify` (problems, tests), the free-text fields a screener flags (names only), the
    rule's own content as typed rows (`summary`, T2.32) and the queries per engine with their
    fidelity. No network call."""
    from tia.athar.convert import engine_view
    from tia.athar.evaluate import verify
    from tia.athar.loader import load, untrusted_flags
    from tia.athar.produce import convert_own
    from tia.athar.summary import summarise

    rule = load(text)
    verdict = verify(rule)
    # T2.25.j: an alternative left with only generic conditions is not covered (safer: a case
    # rule's free count never reads 27 M hosts for a dropped hash)
    conversion = convert_own(rule)
    return {
        "verify": {
            "ok": verdict.ok,
            "problems": [{"severity": p.severity, "message": p.message} for p in verdict.problems],
            "tests_passed": sum(t.passed for t in verdict.tests),
            "tests": len(verdict.tests),
        },
        "untrusted_fields": untrusted_flags(rule),
        "summary": summarise(rule),  # T2.32: what the rule matches, typed
        "engines": {engine: engine_view(c) for engine, c in conversion.engines.items()},
    }


def shodan_branches(text: str) -> list[list[list[Any]]]:
    """The rule's Shodan queries as renderer clauses `[field, value, op]`, one per alternative
    (at most `MAX_BRANCHES`): what a free count or a trend snapshot reads."""
    from tia.athar.loader import load
    from tia.athar.produce import convert_own
    from tia.athar.profile import MAX_BRANCHES

    shodan = convert_own(load(text), ["shodan"]).engines["shodan"]
    return [[list(t) for t in branch.clauses] for branch in shodan.branches[:MAX_BRANCHES]]


async def free_counts(text: str, client: Any) -> list[int | None] | None:
    """Shodan's free count (`/shodan/host/count`, no credit) of each Shodan query of the rule,
    to judge its breadth. None without a Shodan key; a failed count is None in its slot."""
    if not isinstance(client, ShodanSourceClient) or not client.enabled:
        return None
    totals: list[int | None] = []
    for clauses in shodan_branches(text):
        try:
            stats = await client.count_stats(clauses, [])
        except Exception:  # noqa: BLE001 - an uncounted query is not a broken rule
            totals.append(None)
            continue
        total = stats.get("total")
        totals.append(total if isinstance(total, int) else None)
    return totals


# Free counts kept per process (T2.25.j), like the run outcome's (`runs_routes`): reading the
# rules tab again must not count again (Shodan answers one request per second). Keyed by the
# converter's clauses, never by text someone wrote.
COUNT_TTL_S = 3600.0
_COUNT_CACHE: dict[str, tuple[float, int | None]] = {}


@dataclass
class CountBudget:
    """How many new (uncached) free counts one read may still make."""

    left: int


async def cached_free_counts(
    text: str, client: Any, budget: CountBudget
) -> list[int | None] | None:
    """`free_counts` through the per-process cache, at most `budget.left` new requests (a query
    left uncounted is None). None without a Shodan key."""
    if not isinstance(client, ShodanSourceClient) or not client.enabled:
        return None
    totals: list[int | None] = []
    for clauses in shodan_branches(text):
        key, now = json.dumps(clauses, sort_keys=True), time.monotonic()
        cached = _COUNT_CACHE.get(key)
        if cached is not None and now - cached[0] < COUNT_TTL_S:
            totals.append(cached[1])
            continue
        if budget.left <= 0:
            totals.append(None)
            continue
        budget.left -= 1
        try:
            stats = await client.count_stats(clauses, [])
        except Exception:  # noqa: BLE001 - an uncounted query is not a broken rule
            totals.append(None)
            continue
        total = stats.get("total")
        total = total if isinstance(total, int) and not isinstance(total, bool) else None
        _COUNT_CACHE[key] = (now, total)
        totals.append(total)
    return totals


def too_broad(totals: list[int | None] | None, above: int | None) -> bool:
    """Every Shodan query of the rule counted, each on more hosts than `above`: a shared
    template, not one operator (`outcome.rate_breadth`'s `too_broad`)."""
    return (
        above is not None
        and bool(totals)
        and all(isinstance(t, int) and t > above for t in totals or [])
    )
