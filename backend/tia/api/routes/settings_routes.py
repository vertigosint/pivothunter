"""Settings (T1.27, spec §8.4): sources and keys, LLM routing, run budget defaults, packs.

Keys are never returned: the page shows `set` / `missing` and runs a free account check
(`tia.gateway.sources.accounts`). An admin sets, replaces or removes a key through the
write-only routes of `keys_routes` (T1.36); `tia secrets set <name>` still works on the host.

Reading is open to any signed-in user; changing a default or a model preference takes an admin
account and is audited. Nothing here changes `config/` files, the egress policy or a pack lock.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.api.routes.runs_routes import engine_deps
from tia.api.routes.users_routes import require_admin
from tia.app_settings import (
    RunDefaults,
    clean_routing,
    get_llm_routing,
    get_run_defaults,
    set_llm_routing,
    set_run_defaults,
)
from tia.audit.writer import record_audit
from tia.config.settings import Settings, get_settings
from tia.db.models import ApiCall, SourceCredit, User
from tia.db.session import get_db_session
from tia.engine.runs import EngineDeps
from tia.gateway.sources import accounts
from tia.secrets.store import get_secret_store

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])
Session = Annotated[AsyncSession, Depends(get_db_session)]
Deps = Annotated[EngineDeps, Depends(engine_deps)]
Admin = Annotated[User, Depends(require_admin)]

# A test is free, but nobody needs it more than once every few seconds per source.
TEST_INTERVAL_S = 5.0
_last_test: dict[str, float] = {}


class SourceRow(BaseModel):
    name: str
    label: str
    role: str
    secret: str | None
    key: str  # set | missing | not_needed
    testable: bool
    local: dict[str, Any] | None  # TIA's own counter: {used, limit, window}
    note: str = ""


# name -> (label, role, secret, local counter window, note). Order = display order.
SOURCES: dict[str, tuple[str, str, str | None, str | None, str]] = {
    "shodan": (
        "Shodan",
        "source",
        "shodan",
        "month",
        "Search costs 1 query credit; counts are free.",
    ),
    "censys": ("Censys", "source", "censys", "month", "Every API action costs 1 credit."),
    "urlscan": ("urlscan.io", "source", "urlscan", "day", "Search only, never scan submissions."),
    "virustotal": ("VirusTotal", "source", "virustotal", "day", "Manual pivots only."),
    "ipdb": ("ip-db.com", "source", "ipdb", "day", ""),
    "modat": (
        "Modat Magnify",
        "source",
        "modat",
        "day",
        "Lookups are free; each search spends one of the month's searches.",
    ),
    "netlas": (
        "Netlas",
        "source",
        "netlas",
        "day",
        "Counts first; a search within one page also spends a coin per result.",
    ),
    "zoomeye": (
        "ZoomEye",
        "source",
        "zoomeye",
        "day",
        "Probes with one record first; a record returned costs one point.",
    ),
    "validin": ("Validin", "source", "validin", None, "Optional key."),
    "github": (
        "GitHub",
        "source",
        "github",
        None,
        "Optional key, framework code analysis: 60 requests/hour without, 5,000 with.",
    ),
    "opencti": ("OpenCTI", "source", "opencti", None, "Not connected yet (waits for access)."),
    "rdap": ("RDAP", "source", None, None, "Free, no key."),
    "crtsh": ("crt.sh", "source", None, None, "Free, no key."),
    "ripestat": ("RIPEstat", "source", None, None, "Free, no key."),
    "dns": ("DNS over HTTPS", "source", None, None, "Active transforms only (off by default)."),
    "mistral": ("Mistral", "llm", "mistral", None, ""),
    "anthropic": ("Anthropic", "llm", "anthropic", None, "Optional key."),
}
TESTABLE = {
    "shodan",
    "urlscan",
    "virustotal",
    "modat",
    "netlas",
    "zoomeye",
    "mistral",
    "anthropic",
}


# Monthly credit budgets: counted in credits (`source_credits`, F-009), not in requests.
CREDIT_SOURCES = {"shodan", "censys"}


def _limits(settings: Settings) -> dict[str, int]:
    return {
        "shodan": settings.shodan_monthly_credit_budget,
        "censys": settings.censys_monthly_credit_budget,
        "urlscan": settings.urlscan_daily_search_budget,
        "virustotal": settings.virustotal_daily_limit,
        "ipdb": settings.ipdb_daily_request_budget,
        "modat": settings.modat_daily_search_budget,
        "netlas": settings.netlas_daily_request_budget,
        "zoomeye": settings.zoomeye_daily_request_budget,
    }


async def _used_since(session: AsyncSession, source: str, since: datetime) -> int:
    if source in CREDIT_SOURCES:
        credits = await session.scalar(
            select(func.coalesce(func.sum(SourceCredit.units), 0)).where(
                SourceCredit.source == source, SourceCredit.created_at >= since
            )
        )
        return int(credits or 0)
    used = await session.scalar(
        select(func.count())
        .select_from(ApiCall)
        .where(ApiCall.source == source, ApiCall.created_at >= since)
    )
    return int(used or 0)


def _window_start(window: str) -> datetime:
    now = datetime.now(UTC)
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return day.replace(day=1) if window == "month" else day


async def provider_usage(session: AsyncSession, names: Iterable[str]) -> list[dict[str, Any]]:
    """TIA's own counter for each named source (label, window, used, limit), in `SOURCES`
    order: the agent panel shows it next to the per-run provider budgets (T2.26)."""
    settings = get_settings()
    limits = _limits(settings)
    wanted = set(names)
    out = []
    for name, (label, _role, _secret, window, _note) in SOURCES.items():
        if name not in wanted or window is None:
            continue
        out.append(
            {
                "name": name,
                "label": label,
                "window": window,
                "unit": "credits" if name in CREDIT_SOURCES else "requests",
                "used": await _used_since(session, name, _window_start(window)),
                "limit": limits.get(name),
            }
        )
    return out


async def _source_rows(session: AsyncSession, settings: Settings) -> list[SourceRow]:
    store = get_secret_store()
    now = datetime.now(UTC)
    starts = {
        "day": now.replace(hour=0, minute=0, second=0, microsecond=0),
        "month": now.replace(day=1, hour=0, minute=0, second=0, microsecond=0),
    }
    limits = _limits(settings)
    rows = []
    for name, (label, role, secret, window, note) in SOURCES.items():
        key = "not_needed"
        if secret is not None:
            key = "set" if store.get_secret(secret) else "missing"
        local = None
        if window is not None:
            local = {
                "used": await _used_since(session, name, starts[window]),
                "limit": limits.get(name),
                "window": window,
            }
        rows.append(
            SourceRow(
                name=name,
                label=label,
                role=role,
                secret=secret,
                key=key,
                testable=name in TESTABLE and key == "set",
                local=local,
                note=note,
            )
        )
    return rows


def _llm(deps: EngineDeps, routing: dict[str, str]) -> dict[str, Any]:
    if deps.router is None:
        return {"tasks": [], "models": []}
    catalog = deps.router.catalog
    models = [
        {
            "ref": f"{p}/{m}",
            "verified_price": entry.models[m].verified,
            "input": entry.models[m].input,
            "output": entry.models[m].output,
        }
        for p, entry in catalog.providers.items()
        for m in entry.models
    ]
    tasks = [
        {"task": task, "chain": chain, "preferred": routing.get(task)}
        for task, chain in sorted(catalog.tasks.items())
    ]
    return {"tasks": tasks, "models": models}


def _skills(deps: EngineDeps) -> dict[str, Any]:
    if deps.skills is None:
        return {"packs": [], "errors": [], "enforced": False}
    packs = [
        {**row, "hash": deps.skills.integrity_hash(row["name"]).removeprefix("sha256:")[:12]}
        for row in deps.skills.index()
    ]
    # Only the pack's folder name: paths and loader messages may hold local details.
    errors = [{"pack": path.rsplit("/", 1)[-1]} for path in deps.skills.load_errors]
    return {"packs": packs, "errors": errors, "enforced": deps.skills.require_approval}


@router.get("")
async def read_settings(session: Session, deps: Deps) -> dict[str, Any]:
    settings = get_settings()
    routing = await get_llm_routing(session)
    return {
        "sources": [r.model_dump() for r in await _source_rows(session, settings)],
        "llm": _llm(deps, routing),
        "run_defaults": (await get_run_defaults(session)).model_dump(mode="json"),
        "skills": _skills(deps),
        "engine": {
            "agent_engine": settings.agent_engine,
            "agent_supervisor": settings.agent_supervisor,
            "active_transforms": settings.active_transforms,
        },
    }


@router.get("/run-defaults")
async def read_run_defaults(session: Session) -> dict[str, Any]:
    return (await get_run_defaults(session)).model_dump(mode="json")


@router.put("/run-defaults")
async def write_run_defaults(body: RunDefaults, session: Session, _: Admin) -> dict[str, Any]:
    await set_run_defaults(session, body)
    await record_audit(
        session,
        category="settings",
        action="run_defaults_changed",
        payload=body.model_dump(mode="json"),
    )
    await session.commit()
    return body.model_dump(mode="json")


class RoutingBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preferred: dict[str, str | None]


@router.put("/llm-routing")
async def write_llm_routing(
    body: RoutingBody, session: Session, deps: Deps, _: Admin
) -> dict[str, Any]:
    if deps.router is None:
        raise HTTPException(status_code=409, detail="No LLM router is configured.")
    catalog = deps.router.catalog
    for task, ref in body.preferred.items():
        if task not in catalog.tasks:
            raise HTTPException(status_code=422, detail=f"Unknown task {task!r}.")
        if ref is not None and not catalog.has_model(ref):
            raise HTTPException(status_code=422, detail=f"{ref!r} is not in config/models.yaml.")
    merged = {**await get_llm_routing(session)}
    for task, ref in body.preferred.items():
        if ref is None:
            merged.pop(task, None)
        else:
            merged[task] = ref
    cleaned = clean_routing(merged, catalog.tasks, catalog.model_refs())
    await set_llm_routing(session, cleaned)
    await record_audit(
        session, category="settings", action="llm_routing_changed", payload={"preferred": cleaned}
    )
    await session.commit()
    return _llm(deps, cleaned)


@router.post("/sources/{name}/test")
async def test_source(name: str, session: Session, deps: Deps) -> dict[str, Any]:
    if name not in SOURCES:
        raise HTTPException(status_code=404, detail="Unknown source.")
    secret = SOURCES[name][2]
    if name not in TESTABLE or secret is None:
        return accounts.AccountCheck(
            "unchecked", "No free check is available for this source."
        ).as_dict()
    key = get_secret_store().get_secret(secret)
    if not key:
        return accounts.AccountCheck(
            "rejected", f"No key: set it under Keys, or run `tia secrets set {secret}`."
        ).as_dict()
    now = time.monotonic()
    if now - _last_test.get(name, -TEST_INTERVAL_S) < TEST_INTERVAL_S:
        raise HTTPException(status_code=429, detail="Tested a moment ago; wait a few seconds.")
    _last_test[name] = now
    try:
        result = await _run_check(name, key, deps)
    except ConnectionError as exc:
        result = accounts.AccountCheck("error", f"Could not reach {SOURCES[name][0]} ({exc}).")
    await record_audit(
        session,
        category="settings",
        action="source_tested",
        payload={"source": name, "status": result.status},
    )
    await session.commit()
    return result.as_dict()


async def _run_check(name: str, key: str, deps: EngineDeps) -> accounts.AccountCheck:
    if name == "anthropic":
        return await accounts.check_anthropic(key)
    if name == "virustotal":
        status_of = getattr(deps.sources.get("virustotal"), "quota_status", None)
        status = await status_of() if status_of is not None else None
        if status is None:
            return accounts.AccountCheck("error", "VirusTotal quota could not be read.")
        return accounts.AccountCheck(
            "ok",
            "Key accepted.",
            {
                "remaining": status.remaining,
                "used": status.used,
                "limit": status.allowed,
                "unit": "requests",
                "window": status.window,
            },
        )
    async with httpx.AsyncClient(timeout=accounts.TIMEOUT_S, follow_redirects=False) as http:
        if name == "shodan":
            return await accounts.check_shodan(http, key)
        if name == "urlscan":
            return await accounts.check_urlscan(http, key)
        if name == "modat":
            return await accounts.check_modat(http, key)
        if name == "netlas":
            return await accounts.check_netlas(http, key)
        if name == "zoomeye":
            return await accounts.check_zoomeye(http, key)
        return await accounts.check_mistral(http, key)
