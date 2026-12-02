from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress

import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.responses import Response

from tia.api.auth import (
    SECURITY_HEADERS,
    AuthState,
    enforce_csrf,
    enforce_session,
    host_allowed,
    valid_access_token,
)
from tia.api.routes import (
    agent_routes,
    api_routes,
    assessment_routes,
    audit_routes,
    auth_routes,
    cases_routes,
    code_analysis_routes,
    export_routes,
    feedback_routes,
    health,
    keys_routes,
    lesson_routes,
    noise_routes,
    playbook_routes,
    query_routes,
    rules_routes,
    runs_routes,
    settings_routes,
    stubs_routes,
    trends_routes,
    users_routes,
)
from tia.config.settings import Settings, get_settings
from tia.db.session import get_session_factory, init_db
from tia.engine.dispatch import ArqDispatcher, InlineDispatcher
from tia.engine.factory import build_engine_deps
from tia.engine.noise.filter import repo_warninglist_feed
from tia.engine.runs import EngineDeps, execute_run
from tia.logging import configure_logging
from tia.secrets.reload import SecretReloader
from tia.secrets.store import get_secret_store
from tia.trends.config import default_trends_config
from tia.trends.dispatch import ArqSnapshotDispatcher, InlineSnapshotDispatcher
from tia.trends.snapshot import execute_snapshot
from tia.users.store import UserStore

log = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    configure_logging(settings.log_level, settings.log_redact_patterns)
    init_db(settings)
    auth: AuthState = app.state.auth
    n_users = await app.state.user_store.count()
    if n_users:
        # T2.13: local users exist -> the shared token is refused at login.
        print(
            f"\n[TIA] {n_users} local user(s) configured; sign in with username+password"
            " (token login disabled).\n",
            flush=True,
        )
    elif app.state.auth_token_stored:
        # Stable token: never printed, so it does not end up in `docker compose logs`.
        print("\n[TIA] Access token loaded from the secret store (`tia auth token`).\n", flush=True)
    else:
        # Jupyter-style: an ephemeral token is printed to the console only (never logged/served).
        if settings.access_token_source == "secret":
            print(
                "\n[TIA] No stored access token: the one below works until the API restarts"
                " (store a stable one with `docker compose exec api tia auth token`).",
                flush=True,
            )
        print(f"\n[TIA] Access token (paste at login): {auth.access_token}\n", flush=True)
    log.info("startup", app=settings.app_name, auth_mode="users" if n_users else "token")
    refresher = (
        asyncio.create_task(_refresh_warninglists())
        if settings.warninglists_refresh_hours
        else None
    )
    yield
    if refresher is not None:
        refresher.cancel()
        with suppress(asyncio.CancelledError):
            await refresher
    log.info("shutdown")


WARNINGLIST_POLL_S = 15 * 60


async def _refresh_warninglists() -> None:
    """Seed intake and scoring match the live MISP warning lists (T1.47): this process checks
    GitHub when due, or picks up what the worker downloaded into the shared cache."""
    feed = repo_warninglist_feed()
    while True:
        try:
            await feed.refresh()
        except Exception:  # never let the loop die; the feed already reports GitHub failures
            log.exception("warninglists.refresh_loop_failed")
        await asyncio.sleep(WARNINGLIST_POLL_S)


def _auth_state(settings: Settings) -> tuple[AuthState, bool]:
    """Stable token from the secret store when configured, else a fresh ephemeral one."""
    ttl = settings.session_ttl_seconds
    if settings.access_token_source == "secret":
        stored = get_secret_store().get_secret("access_token")
        if stored is not None and valid_access_token(stored):
            return AuthState(access_token=stored, session_ttl_seconds=ttl), True
        if stored is not None:
            log.warning("auth.stored_token_rejected", reason="must be >= 32 url-safe characters")
    return AuthState.generate(session_ttl_seconds=ttl), False


def _wire_engine(app: FastAPI, settings: Settings) -> None:
    """Engine deps are built on first use (they read config/ and the secret store)."""
    cache: dict[str, EngineDeps] = {}
    # Keys set from Settings (T1.36) reach this copy too: re-read at most every 2 s, and at
    # once after a write (`app.state.reload_secrets`).
    reloader = SecretReloader(min_interval_s=2.0)

    def deps() -> EngineDeps:
        if "deps" not in cache:
            cache["deps"] = build_engine_deps(settings)
            reloader.prime(cache["deps"])
        else:
            reloader.refresh(cache["deps"])
        return cache["deps"]

    def reload_secrets() -> None:
        if "deps" in cache:
            reloader.refresh(cache["deps"], force=True)

    app.state.engine_deps = deps
    app.state.reload_secrets = reload_secrets
    if settings.run_dispatch == "inline":
        app.state.run_dispatcher = InlineDispatcher(lambda run_id: execute_run(run_id, deps()))
        app.state.snapshot_dispatcher = InlineSnapshotDispatcher(
            lambda snapshot_id: execute_snapshot(
                snapshot_id,
                factory=deps().session_factory,
                sources=deps().sources,
                daily_quotas=deps().daily_quotas,
                config=default_trends_config(),
            )
        )
    else:
        app.state.run_dispatcher = ArqDispatcher(settings.redis_url)
        app.state.snapshot_dispatcher = ArqSnapshotDispatcher(settings.redis_url)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    init_db(settings)
    # The frontend is served same-origin (Vite / nginx proxy under /api), so no CORS middleware.
    app = FastAPI(
        title=settings.app_name,
        lifespan=lifespan,
        docs_url="/docs" if settings.debug else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.debug else None,
    )
    app.state.settings = settings
    app.state.auth, app.state.auth_token_stored = _auth_state(settings)
    # T2.13: local user accounts (replaces the shared token once one user exists).
    app.state.user_store = UserStore(
        get_session_factory(),
        max_failures=settings.login_max_failures,
        lockout_seconds=settings.user_lockout_seconds,
    )
    _wire_engine(app, settings)

    @app.middleware("http")
    async def security_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response: Response
        if not host_allowed(request.headers.get("host"), settings.allowed_hosts):
            response = JSONResponse(status_code=400, content={"detail": "Invalid Host header"})
        else:
            try:
                enforce_session(request)
                enforce_csrf(request)
            except HTTPException as exc:
                response = JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
            else:
                response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    app.include_router(health.router)
    app.include_router(auth_routes.router)
    app.include_router(api_routes.router)
    app.include_router(keys_routes.router)
    app.include_router(cases_routes.router)
    app.include_router(export_routes.router)
    app.include_router(runs_routes.router)
    app.include_router(query_routes.router)
    app.include_router(rules_routes.router)
    app.include_router(agent_routes.router)
    app.include_router(playbook_routes.router)
    app.include_router(code_analysis_routes.router)
    app.include_router(assessment_routes.router)
    app.include_router(lesson_routes.router)
    app.include_router(feedback_routes.router)
    app.include_router(audit_routes.router)
    app.include_router(noise_routes.router)
    if settings.debug:
        # Contract demos that write audit rows: tests and local debug only, never in a deployed
        # stack, where any signed-in user could forge audit entries (code review F-039).
        app.include_router(stubs_routes.router)
    app.include_router(users_routes.router)
    app.include_router(settings_routes.router)
    app.include_router(trends_routes.router)

    return app
