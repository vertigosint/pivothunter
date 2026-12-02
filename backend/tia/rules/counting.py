"""A rule counted on an engine the analyst picks (T2.33; amends ADR-0017, analyst 2026-12-01).

Shodan's `/shodan/host/count` is the only count that costs nothing: it stays the default
(`tia.rules.athar.free_counts`). This module counts a rule on another engine, and only when the
analyst asks for that engine ("optionnel, pas automatique"). Nothing here runs by itself: no
listing, proposal or validation counts on a paid engine.

What one count costs, as each client's module docstring verified it:

- Netlas: `GET /responses_count/`, 1 request of the daily cap, no coin;
- ZoomEye: the one-record probe, 1 request of the daily cap and 1 point when it has a result;
- Modat: one host search, 1 search of the month and up to `MIN_PAGE_SIZE` of the month's
  results (Modat has no count and no smaller page);
- Censys: one search of one hit, 1 credit (no count endpoint).

Guards:

- one request per alternative of the rule (a DNF branch, the typed clauses the converter
  rendered), at most `MAX_BRANCHES`: TIA never sends a joined text it did not render clause by
  clause through the source client;
- an alternative whose render is a `superset` (a part of the rule was dropped: most often
  the second hash of one certificate or favicon, which the engine does not index) is counted
  as an **upper bound** and said so (`upper_bound` on its row); `COUNT_SUPERSET = False`
  refuses those counts instead;
- Modat and Censys need the analyst's confirmation (`confirm_credits`), like a Censys query;
- the provider's live quota, then the daily cap of `EngineDeps.daily_quotas`, are checked
  before the first request; each request is written to `api_calls` before it is sent;
- only the total is read. What a probe or a search returns besides it (hosts, banners) is
  dropped: no entity, no event, nothing to a prompt.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy.ext.asyncio import AsyncSession

from tia.gateway.sources.base import SourceQuotaError
from tia.gateway.sources.censys.client import CensysSourceClient
from tia.gateway.sources.modat.client import MIN_PAGE_SIZE as MODAT_PAGE_SIZE
from tia.gateway.sources.modat.client import ModatSourceClient
from tia.gateway.sources.netlas.client import NetlasSourceClient
from tia.gateway.sources.quota import requests_today, reserve_requests
from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient

# What `api_calls.transform_id` holds for a count asked from the Rules tab.
COUNT_TRANSFORM_ID: Final = "rules.count"
# (ANALYST TUNING, review queue #94) Whether a superset render may be counted. True: counted
# and labelled an upper bound ("at most N"). False: refused before any request. TIA's own
# proposals pair two hashes of one certificate (SHA-256 and SHA-1) or favicon; Shodan, ZoomEye
# and Netlas index one of them, so most proposals are a superset there and `False` would
# leave them uncountable on those engines.
COUNT_SUPERSET: Final = True


@dataclass(frozen=True)
class EngineCost:
    label: str
    unit: str  # what the engine's total counts
    cost: str  # per query, catalog text shown to the analyst
    confirm: bool  # a scarce monthly quota: the analyst confirms each count


# The engines a rule can be counted on, Shodan first (free, the default).
ENGINES: Final[dict[str, EngineCost]] = {
    "shodan": EngineCost("Shodan", "hosts", "free, no credit", False),
    "netlas": EngineCost("Netlas", "responses", "1 request of the daily cap, no coin", False),
    "zoomeye": EngineCost(
        "ZoomEye", "records", "1 request of the daily cap, 1 point when it has a result", False
    ),
    "modat": EngineCost(
        "Modat",
        "hosts",
        f"1 search of the month and up to {MODAT_PAGE_SIZE} of the month's results",
        True,
    ),
    "censys": EngineCost("Censys", "hosts", "1 credit", True),
}
_CLIENTS: Final[dict[str, type]] = {
    "netlas": NetlasSourceClient,
    "zoomeye": ZoomEyeSourceClient,
    "modat": ModatSourceClient,
    "censys": CensysSourceClient,
}


class CountRefusedError(ValueError):
    """A count TIA does not send. The message is fixed text and numbers, safe to show."""


@dataclass(frozen=True)
class CountQuery:
    text: str  # the canonical render, as the engine's view shows it
    clauses: list[list[Any]]
    same_service: bool
    upper_bound: bool  # a superset render: the engine counts at least what the rule matches


def plan(text: str, engine: str) -> list[CountQuery]:
    """The queries a count of this rule sends to `engine`: one per alternative. Refused when
    the rule has no query there, or (`COUNT_SUPERSET` off) when a render is a superset."""
    from tia.athar.convert import SUPERSET, ConvertError, upper_bound
    from tia.athar.loader import load
    from tia.athar.produce import convert_own
    from tia.athar.profile import MAX_BRANCHES

    cost = ENGINES[engine]
    try:
        # the conversion the Rules tab shows (T2.25.j): a generic-only branch is not sent
        conversion = convert_own(load(text), [engine]).engines[engine]
    except ConvertError:
        raise CountRefusedError(f"This rule does not convert to {cost.label}.") from None
    if not conversion.branches:
        raise CountRefusedError(f"This rule has no query on {cost.label}: nothing to count.")
    if not COUNT_SUPERSET and upper_bound(conversion):
        raise CountRefusedError(
            f"The {cost.label} query is a superset of this rule (a condition was dropped, or "
            "may hold on another service of the host): its count would be larger than the "
            "rule's. Not counted."
        )
    return [
        CountQuery(
            branch.text,
            [list(clause) for clause in branch.clauses],
            bool(branch.query is not None and branch.query.same_service),
            branch.fidelity == SUPERSET,
        )
        for branch in conversion.branches[:MAX_BRANCHES]
    ]


async def _check_room(deps: Any, engine: str, n: int) -> None:
    """The provider's live counter, then today's cap: refuse the whole count before any
    request when it cannot be finished."""
    label = ENGINES[engine].label
    status_of = getattr(deps.sources.get(engine), "quota_status", None)
    if status_of is not None:
        status = await status_of()
        if status is not None and status.remaining < n:
            raise CountRefusedError(
                f"{label} {status.window} quota: {status.remaining} left for this key, "
                f"the count needs {n}."
            )
    limit = deps.daily_quotas.get(engine)
    if limit is None:
        return
    async with deps.session_factory() as session:
        used = await requests_today(session, engine)
    if used + n > limit:
        raise CountRefusedError(
            f"{label} daily cap: {used}/{limit} requests used today (UTC), the count needs {n}."
        )


async def _reserve(deps: Any, engine: str, case_id: uuid.UUID, query: str) -> bool:
    """Write the request to `api_calls` before it is sent (one locked check and write, code
    review F-009). False when another job took the day's last request meanwhile."""
    if engine not in deps.daily_quotas:
        return True  # Censys: its client holds the monthly credit budget itself
    ids = await reserve_requests(
        deps.session_factory,
        source=engine,
        n=1,
        limit=deps.daily_quotas[engine],
        case_id=case_id,
        transform_id=COUNT_TRANSFORM_ID,
        query=query,
    )
    return ids is not None


async def _send(client: Any, query: CountQuery) -> int | None:
    """One count on one engine: the total, and nothing else of the answer."""
    if isinstance(client, NetlasSourceClient):
        return await client.count(query.clauses)
    if isinstance(client, ZoomEyeSourceClient):
        _, stats = await client.probe(query.clauses, search=False)
    elif isinstance(client, ModatSourceClient):
        _, stats = await client.search_page(
            query.clauses, page_size=MODAT_PAGE_SIZE, same_service=query.same_service
        )
    elif isinstance(client, CensysSourceClient):
        _, stats = await client.search_page(
            query.clauses, page_size=1, same_service=query.same_service
        )
    else:  # pragma: no cover - `engine_counts` checked the client's type
        return None
    total = stats.get("total")
    return total if isinstance(total, int) and not isinstance(total, bool) else None


async def engine_counts(
    text: str, engine: str, deps: Any, *, case_id: uuid.UUID, confirmed: bool
) -> dict[str, Any]:
    """Count each alternative of the rule on `engine`. A query that fails keeps a null total
    (its request was spent all the same); a quota met on the way stops the count and is named
    in `stopped`."""
    cost = ENGINES.get(engine)
    client_type = _CLIENTS.get(engine)
    if cost is None or client_type is None:
        raise CountRefusedError("This engine has no count from the Rules tab.")
    client = deps.sources.get(engine)
    if not isinstance(client, client_type) or not getattr(client, "enabled", False):
        raise CountRefusedError(f"{cost.label} is not configured (no API key): no count.")
    queries = plan(text, engine)
    n = len(queries)
    if cost.confirm and not confirmed:
        raise CountRefusedError(
            f"Counting on {cost.label} costs {cost.cost} per query ({n} here): confirm it first."
        )
    await _check_room(deps, engine, n)

    rows: list[dict[str, Any]] = []
    stopped: str | None = None
    sent = 0
    spend = getattr(client, "spend", None)
    for query in queries:
        if stopped is None and not await _reserve(deps, engine, case_id, query.text):
            stopped = f"{cost.label} daily cap reached"
        if stopped is not None:
            rows.append({"query": query.text, "total": None, "upper_bound": query.upper_bound})
            continue
        total: int | None
        try:
            total = await _send(client, query)
        except SourceQuotaError as exc:  # the key's quota or budget: fixed text of our clients
            total, stopped = None, str(exc)[:200]
        except Exception:  # noqa: BLE001 - an uncounted query is not a broken rule
            total = None
        # Kept even when it failed: the provider counted the request (the safe side of a cap).
        sent += 1
        if spend is not None:
            spend(1)
        rows.append({"query": query.text, "total": total, "upper_bound": query.upper_bound})
    return {
        "engine": engine,
        "unit": cost.unit,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "rows": rows,
        "requests": sent,
        "stopped": stopped,
    }


async def engines_info(session: AsyncSession, deps: Any) -> list[dict[str, Any]]:
    """The engines the Rules tab can count on: which have a key, what a count costs, what is
    left of today's cap, and which one is the agent's preferred provider (T2.26). The
    preference is shown, never applied: the analyst picks the engine of each count."""
    from tia.app_settings import get_run_defaults

    preferred = (await get_run_defaults(session)).agent.preferred_source
    out: list[dict[str, Any]] = []
    for name, cost in ENGINES.items():
        enabled = bool(deps.source_enabled(name))
        limit = deps.daily_quotas.get(name)
        used = await requests_today(session, name) if enabled and limit is not None else None
        out.append(
            {
                "name": name,
                "label": cost.label,
                "enabled": enabled,
                "free": name == "shodan",
                "unit": cost.unit,
                "cost": cost.cost,
                "confirm": cost.confirm,
                "counts_superset": COUNT_SUPERSET,
                "preferred": name == preferred,
                "daily_limit": limit if enabled else None,
                "used_today": used,
            }
        )
    return out
