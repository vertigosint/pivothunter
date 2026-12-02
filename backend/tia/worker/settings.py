"""arq worker: executes runs queued by the API (`ArqDispatcher`)."""

from __future__ import annotations

import uuid
from typing import Any

from arq import cron
from arq.connections import RedisSettings

from tia.config.settings import get_settings
from tia.engine.factory import build_engine_deps
from tia.engine.noise.filter import repo_warninglist_feed
from tia.engine.runs import execute_run as run_engine
from tia.engine.runs import recover_orphaned_runs
from tia.gateway.sources.registry import close_source_clients
from tia.logging import configure_logging
from tia.secrets.reload import SecretReloader
from tia.trends.config import default_trends_config
from tia.trends.snapshot import execute_snapshot, recover_orphaned_snapshots


async def ping(ctx: dict[str, Any]) -> str:
    return "pong"


async def execute_run(ctx: dict[str, Any], run_id: str) -> str:
    # A key set, replaced or removed from Settings applies from the next job (T1.36).
    ctx["secret_reloader"].refresh(ctx["deps"], force=True)
    status = await run_engine(uuid.UUID(run_id), ctx["deps"])
    return status.value


async def execute_trend_snapshot(ctx: dict[str, Any], snapshot_id: str) -> str:
    """A trend snapshot across framework cases (T1.38, ADR-0013)."""
    ctx["secret_reloader"].refresh(ctx["deps"], force=True)
    deps = ctx["deps"]
    return await execute_snapshot(
        uuid.UUID(snapshot_id),
        factory=deps.session_factory,
        sources=deps.sources,
        daily_quotas=deps.daily_quotas,
        config=default_trends_config(),
    )


async def refresh_warninglists(ctx: dict[str, Any]) -> str:
    """Check MISP warning lists on GitHub when due (T1.47); a no-op between checks, and the
    previous lists keep serving when GitHub cannot be reached."""
    if not get_settings().warninglists_refresh_hours:
        return "off"
    status = await repo_warninglist_feed().refresh()
    return str(status["state"])


async def startup(ctx: dict[str, Any]) -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_redact_patterns)
    ctx["deps"] = build_engine_deps(settings)
    ctx["secret_reloader"] = SecretReloader()
    ctx["secret_reloader"].prime(ctx["deps"])
    # One worker per stack: anything still `running` now was left by a dead worker.
    await recover_orphaned_runs(ctx["deps"])
    await recover_orphaned_snapshots(ctx["deps"].session_factory)


async def shutdown(ctx: dict[str, Any]) -> None:
    deps = ctx.get("deps")
    if deps is not None:
        await close_source_clients(dict(deps.sources))


class WorkerSettings:
    functions = [ping, execute_run, execute_trend_snapshot]
    # Every 15 minutes the feed asks itself whether a check is due (`warninglists_refresh_hours`);
    # GitHub is called once per period at most, and only lists of a new commit are downloaded.
    cron_jobs = [
        cron(
            refresh_warninglists,
            minute=set(range(0, 60, 15)),
            run_at_startup=True,
            unique=True,
            timeout=300,
        )
    ]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    max_jobs = 4
    # Agent runs wait for the analyst (veto windows, approvals) and for slow LLM calls: a run
    # cut at the timeout pauses with its state (engine `_interrupted`) and can be resumed.
    job_timeout = 3 * 3600
    # Never re-run a run job: a retry would only find it already started.
    max_tries = 1
