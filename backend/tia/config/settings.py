from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/tia/config/settings.py -> repository root (also /app in the API image).
REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Application configuration (env + defaults)."""

    model_config = SettingsConfigDict(
        env_prefix="TIA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PivotHunter"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    database_url: str = Field(
        default="postgresql+asyncpg://tia:tia@127.0.0.1:5432/tia",
        description="Async SQLAlchemy URL",
    )
    redis_url: str = Field(default="redis://127.0.0.1:6379/0")

    # Comma-separated patterns treated as secrets in logs (plus built-in key names)
    log_redact_patterns: str = Field(
        default="",
        description="Extra regex patterns for log redaction",
    )

    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1")
    session_ttl_seconds: int = Field(default=12 * 3600, ge=300, le=7 * 86400)
    # Local user accounts (T2.13): once at least one user exists, token login is refused.
    # `login_max_failures`/`login_window_seconds` drive the app-wide failed-login limiter;
    # `user_lockout_seconds` is the per-account lockout after `login_max_failures` bad passwords.
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_window_seconds: float = Field(default=60.0, gt=0, le=86400)
    user_lockout_seconds: float = Field(default=900.0, gt=0, le=86400)
    # Set true only when served over HTTPS (shared-server mode behind a TLS proxy).
    cookie_secure: bool = False
    # "ephemeral": new token printed at each start (tests, ad-hoc runs).
    # "secret": stable token read from the secret store (`tia auth token`); Docker default.
    access_token_source: Literal["ephemeral", "secret"] = "ephemeral"
    # Where queued runs execute: the arq worker (stack), or inside the API process (tests/dev).
    run_dispatch: Literal["arq", "inline"] = "arq"

    # RIPEstat asks regular users to identify themselves (register above ~1,000 requests/day).
    ripestat_sourceapp: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")

    # Active transforms (`opsec: active`, live DNS) can reach adversary infrastructure. Off by
    # default (analyst decision 2026-10-31); even when on, manual pivots only, never the agent.
    active_transforms: bool = False
    # ADR-0005 (T2.17): the agent engine. `langgraph` is opt-in until the eval says v2 is at
    # least as good as v1 (T2.17.g).
    agent_engine: Literal["v1", "langgraph"] = "v1"
    # ADR-0005 decision 4: an LLM picks among the graph's allowed edges (T2.17.e). `langgraph`
    # only, and off until the eval shows it beats the code router at equal cost (T2.17.g).
    agent_supervisor: bool = False
    # T2.25.f: `hunt_agent@v3` (Athar conditions, engine chosen by code). Off until the analyst
    # decides on the live eval runs (`TIA_HUNT_ATHAR`).
    hunt_athar: bool = False
    # ADR-0005 decision 7: a finished `langgraph` run proposes lessons for the analyst (T2.17.f).
    agent_memory: bool = True
    # A finished v1 agent run assesses its confirmed clusters (moderate or above), on the run's
    # LLM budget, so the run ends with a cited judgment and a complete report (2026-11-11).
    agent_assess: bool = True
    # ADR-0007: free Shodan counts of uncounted shared traits before each planning wave, so the
    # LLM knows how many hosts share each one (0 = off). Free, rate-limited to 1 request/s.
    agent_census: int = Field(default=4, ge=0, le=20)
    # Real case 2026-11-13: planning left $0.03 and one cluster was never assessed. Planning
    # stops while this much (at most half the run's LLM budget) is left for the assessment.
    agent_assess_reserve_usd: float = Field(default=0.10, ge=0, le=2.0)
    # T1.35 (ADR-0010): matching examples and corrections from the analyst's library reach the
    # planner (exact trigger values or trait types, picked by code). Off: runs ignore it.
    agent_library: bool = True
    # T2.31.a: the free enrichment also runs once on the entities the seeds' lookups produced
    # (cap and types in `catalog/playbooks/enrichment.yaml`). Off until the analyst decides on
    # the measured runs (HR-45, decision 4).
    agent_tier2_enrichment: bool = False
    # T2.31.b: when the planner stops while a recommended pivot, a small free count or a seed's
    # free lookup is still open, it is asked once more, with the list, to plan them or to say
    # why not. One planner call at most per run, inside the run's LLM budget.
    agent_stop_guard: bool = True
    # ADR-0018: 6 gives the planner the run journal, its previous hypothesis, and links and
    # cluster membership in the digest (prompts @v6). 5 until the analyst decides on the
    # measured runs (T2.31.f).
    agent_planner_context: int = Field(default=5, ge=5, le=6)
    # ADR-0018 decision 2 (context 6 only): show `cluster=<id>/<size>` in the digest.
    agent_digest_clusters: bool = True
    # T2.31.k: assessments argue the best competing explanation (same hoster, same kit, a
    # default) and what would rule it out. Off until judged on live assessments.
    assessment_alternative: bool = False
    # T2.28: qualify a repository (offensive framework or not) before a code analysis reads it.
    code_repo_qualification: bool = True
    # ADR-0007: force the HR-17 decisive pivot (a private CA's issuer CN) instead of only
    # recommending it to the planner. Off: the planner decides.
    decisive_rule: bool = False
    # Live DNS goes through a public DoH resolver, never from the analyst's IP (OPSEC).
    dns_doh_url: str = Field(default="https://cloudflare-dns.com/dns-query", pattern=r"^https://")
    # VirusTotal public API: 500 requests/day (4/min is enforced by the client). Counted across
    # the API and the worker from the `api_calls` table, per UTC day like VirusTotal does.
    virustotal_daily_limit: int = Field(default=500, ge=0, le=1_000_000)
    # Censys Platform: every API action (lookup, search, extra page) costs 1 credit; Censys Free
    # gets 100 credits/month (docs.censys.com/docs/platform-credits-free-starter, 2026-11-01).
    censys_monthly_credit_budget: int = Field(default=100, ge=0, le=1_000_000)
    # Shodan: a search with a filter costs 1 query credit (counts and host lookups are free, see
    # tia.gateway.sources.shodan.client); a Membership plan gets 100 query credits a month
    # (https://help.shodan.io/the-basics/credit-types-explained). TIA's own cap on top of
    # Shodan's, so one run cannot spend the month (code review F-008). ANALYST TUNING.
    shodan_monthly_credit_budget: int = Field(default=100, ge=0, le=1_000_000)
    # urlscan.io: the analyst's key allows 1,000 searches/day (HR-05). Counted across the API and
    # the worker from the `api_calls` table, per UTC day like urlscan resets its quotas
    # (docs.urlscan.io/pages/api-rate-limits, 2026-11-01). Search only — never scan submissions.
    urlscan_daily_search_budget: int = Field(default=1000, ge=0, le=1_000_000)
    # ip-db.com: a free key gets 1,000 checks/day (10,000 with a verified e-mail), per ACCOUNT and
    # resetting at 00:00 UTC+3 (ip-db.com/en/api-docs, checked 2026-11-03). TIA counts `api_calls`
    # per UTC day as a backstop; the provider's 429 is authoritative. Unlike VirusTotal/urlscan the
    # T2.15 transforms carry no `quota_requests`, so the agent planner may use them (analyst
    # decision 2026-11-03); this cap still applies to every run.
    ipdb_daily_request_budget: int = Field(default=1000, ge=0, le=1_000_000)
    # Modat Magnify: a free key gets 100 searches and 1,000 results a month (live
    # `/search/quotas/v1`, 2026-11-21); host lookups spend nothing. Analyst 2026-11-21: the
    # agent plans searches, capped per UTC day so one run cannot spend the month (about 3 a
    # day over 30 days). Counted from `api_calls`. ANALYST TUNING.
    modat_daily_search_budget: int = Field(default=3, ge=0, le=1_000_000)
    # Netlas: a free key gets 50 requests a day (a count is one, a search another, plus a coin
    # per result out of 2,500 a month; live `/users/profile_data/`, 2026-11-21). Analyst
    # 2026-11-21: the agent counts first and searches within one page; about 10 requests a day
    # stay for the analyst. A pivot is recorded at its worst case (count + search = 2).
    # ANALYST TUNING.
    netlas_daily_request_budget: int = Field(default=40, ge=0, le=1_000_000)
    # ZoomEye (T2.23): no free count, one point per record returned (live 2026-11-28; the
    # analyst's key holds 20,000 points plus 1,000,000 ZoomEye points). Each pivot probes with one
    # record, then searches within the fan-out (up to 100 records); it is recorded at 2 requests.
    # Analyst 2026-11-28: "Auto, daily cap", higher than Shodan's since the allowance is larger.
    # 400 requests = 200 pivots a day, at most about 20,000 points. ANALYST TUNING.
    zoomeye_daily_request_budget: int = Field(default=400, ge=0, le=1_000_000)

    # Expertise packs (spec §8.5): repo pack dir first, so user dirs cannot shadow shipped packs.
    # `skills-local/` holds material imported with `tia skills import` (T2.11.a): git-ignored
    # because it may be employer material (analyst decision 2026-11-04), mounted read-only in
    # the stack. Imports are staged in its `.staging/` subfolder, which the store never loads.
    skills_dirs: tuple[str, ...] = (str(REPO_ROOT / "skills"), str(REPO_ROOT / "skills-local"))
    skills_local_dir: str = str(REPO_ROOT / "skills-local")
    skill_token_budget: int = Field(default=2000, ge=200, le=20000)
    # Code review F-022 (analyst 2026-11-22, option A): the worker and the API serve a pack only
    # when it matches the analyst's lock (`tia skills approve`). True lifts that gate (a pack
    # under review, development); the eval and offline tools never apply it.
    skills_allow_unreviewed: bool = False

    blob_root: str = Field(
        default=".data/blobs",
        description="Directory for content-addressed raw API response blobs",
    )
    # MISP warning lists read live from GitHub (T1.47, ADR-0014): checked every N hours by the
    # API and the worker (0: never automatically, as in tests; `tia noise warninglists --refresh`
    # still works). The cache sits on the data volume both share.
    warninglists_refresh_hours: float = Field(default=6.0, ge=0, le=168)
    warninglist_cache_dir: str = ".data/warninglists"


def get_settings() -> Settings:
    return Settings()
