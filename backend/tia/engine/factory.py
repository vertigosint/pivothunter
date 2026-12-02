"""Build the engine's dependencies from settings, secrets and config/ (worker and API)."""

from __future__ import annotations

from tia.app_settings import routing_preferences
from tia.config.settings import REPO_ROOT, Settings
from tia.db.session import get_session_factory, init_db
from tia.engine.noise.filter import load_noise_filter, repo_warninglist_feed
from tia.engine.runs import EngineDeps
from tia.gateway.sources.github.client import GitHubClient
from tia.gateway.sources.quota import DbCreditStore
from tia.gateway.sources.registry import build_source_clients
from tia.llm.factory import build_router, db_audit_sink
from tia.llm.prompts import PromptLoader
from tia.secrets.store import get_secret_store
from tia.skills.store import FileSkillStore


def build_engine_deps(settings: Settings) -> EngineDeps:
    init_db(settings)
    factory = get_session_factory()
    secrets = get_secret_store()
    checkpointer = None
    if settings.agent_engine == "langgraph":  # imported here: v1 never loads LangGraph
        from tia.engine.agent_graph import postgres_checkpointer

        checkpointer = postgres_checkpointer(settings.database_url, factory)
    return EngineDeps(
        session_factory=factory,
        catalog_dir=REPO_ROOT / "catalog" / "transforms",
        sources=build_source_clients(
            settings,
            secrets,
            # One monthly budget per source for the API, every worker job and restarts (F-009).
            credits=DbCreditStore(factory),
            shodan_credit_budget=settings.shodan_monthly_credit_budget,
            censys_credit_budget=settings.censys_monthly_credit_budget,
        ),
        # One live warning-list feed per process, shared with seed intake and scoring (T1.47).
        noise=load_noise_filter(REPO_ROOT / "config" / "noise", repo_warninglist_feed()),
        # Every planner call is audited (provider, data classes, outcome, cost, prompt hash).
        # The analyst's preferred model per task (Settings UI, T1.27) is tried first.
        router=build_router(
            REPO_ROOT,
            secrets,
            audit=db_audit_sink(factory),
            preferences=routing_preferences(factory),
        ),
        prompts=PromptLoader(REPO_ROOT / "prompts"),
        skills=FileSkillStore(
            settings.skills_dirs,
            max_tokens_per_load=settings.skill_token_budget,
            require_approval=not settings.skills_allow_unreviewed,
        ),
        daily_quotas={
            "virustotal": settings.virustotal_daily_limit,
            "urlscan": settings.urlscan_daily_search_budget,
            "ipdb": settings.ipdb_daily_request_budget,
            "modat": settings.modat_daily_search_budget,
            "netlas": settings.netlas_daily_request_budget,
            "zoomeye": settings.zoomeye_daily_request_budget,
        },
        allow_active=settings.active_transforms,
        token_screening=True,
        agent_engine=settings.agent_engine,
        agent_checkpointer=checkpointer,
        agent_supervisor=settings.agent_supervisor,
        hunt_athar=settings.hunt_athar,
        agent_memory=settings.agent_memory,
        agent_assess=settings.agent_assess,
        agent_census=settings.agent_census,
        assess_reserve_usd=settings.agent_assess_reserve_usd,
        library=settings.agent_library,
        tier2_enrichment=settings.agent_tier2_enrichment,
        stop_guard=settings.agent_stop_guard,
        open_leads=True,
        planner_context=settings.agent_planner_context,
        digest_clusters=settings.agent_digest_clusters,
        assessment_alternative=settings.assessment_alternative,
        decisive_rule=settings.decisive_rule,
        github=GitHubClient(secrets.get_secret("github")),
        repo_qualification=settings.code_repo_qualification,
    )
