from typing import TYPE_CHECKING, Any

import typer

if TYPE_CHECKING:
    from tia.secrets.store import SecretStore
    from tia.users.store import UserStore

app = typer.Typer(no_args_is_help=True, help="PivotHunter command line (codename `tia`).")
review_app = typer.Typer(no_args_is_help=True, help="Human review gates (docs/HUMAN_REVIEW.md).")
skills_app = typer.Typer(no_args_is_help=True, help="Expertise packs (spec §8.5).")
secrets_app = typer.Typer(no_args_is_help=True, help="API keys and tokens (spec §8.3).")
app.add_typer(review_app, name="review")
app.add_typer(skills_app, name="skills")
auth_app = typer.Typer(
    no_args_is_help=True,
    help="Login credentials: shared access token (bootstrap) and local user accounts (T2.13).",
)
app.add_typer(secrets_app, name="secrets")
app.add_typer(auth_app, name="auth")
llm_app = typer.Typer(no_args_is_help=True, help="LLM providers (spec §5).")
app.add_typer(llm_app, name="llm")

STORE_HELP = "file = <repo>/secrets/, read by the Docker stack; keyring = OS keychain (native run)."


@app.command()
def version() -> None:
    """Print package version."""
    from tia import __version__

    typer.echo(__version__)


@review_app.command("list")
def review_list(
    fail_on_draft: bool = typer.Option(
        False, "--fail-on-draft", help="Exit 1 if anything is still draft (release gate)."
    ),
) -> None:
    """List reviewable files still in `review_status: draft`."""
    from tia.config.settings import REPO_ROOT
    from tia.skills.review import find_review_items

    items = find_review_items(REPO_ROOT)
    for item in items:
        typer.echo(f"{item.hr or '-':7} {item.path}")
    typer.echo(f"{len(items)} draft item(s).")
    if fail_on_draft and items:
        raise typer.Exit(code=1)


@skills_app.command("list")
def skills_list() -> None:
    """List loaded packs with review status, integrity hash and load errors."""
    from tia.config.settings import get_settings
    from tia.skills.store import FileSkillStore

    settings = get_settings()
    store = FileSkillStore(settings.skills_dirs, max_tokens_per_load=settings.skill_token_budget)
    for pack in store.index():
        typer.echo(
            f"{pack['name']:24} {pack['review_status']:10} {pack['approval']:10} "
            f"{store.integrity_hash(pack['name'])}"
        )
    for location, error in store.load_errors.items():
        typer.echo(f"REJECTED {location}: {error}", err=True)
    from pathlib import Path

    from tia.skills.importers.local import list_staged

    for pack_name, reference in list_staged(Path(settings.skills_local_dir)):
        typer.echo(f"STAGED   {pack_name}/{reference} (review, then `tia skills activate`)")


@skills_app.command("import")
def skills_import(
    files: list[str] = typer.Argument(..., help="Text files: .md, .markdown, .txt, .yaml, .yml."),
    pack: str = typer.Option(..., "--pack", help="Pack the files become references of."),
    show_diff: bool = typer.Option(True, help="Print the diff against a live reference."),
) -> None:
    """Stage your own material as pack references (T2.11.a). Nothing is active until
    `tia skills activate`: review the report and the staged files first."""
    from pathlib import Path

    from tia.config.settings import get_settings
    from tia.skills.importers.local import ImportError_, stage_import

    settings = get_settings()
    local_root = Path(settings.skills_local_dir)
    try:
        staged = stage_import(
            [Path(f) for f in files],
            pack=pack,
            local_root=local_root,
            live_roots=[Path(r) for r in settings.skills_dirs],
            max_tokens=settings.skill_token_budget,
        )
    except ImportError_ as exc:
        raise typer.BadParameter(str(exc)) from None
    for item in staged:
        typer.echo(
            f"{item.source_name} -> {item.path} ({item.sections} sections, ~{item.tokens} tokens)"
        )
        if item.dropped_front_matter:
            typer.echo("  front matter of the source dropped (an import is always a draft)")
        for finding in item.findings:
            typer.echo(f"  FLAG {finding}")
        if item.replaces:
            typer.echo(f"  replaces {item.replaces}")
            if show_diff and item.diff:
                typer.echo(item.diff)
    flagged = sum(len(i.findings) for i in staged)
    typer.echo(
        f"{len(staged)} file(s) staged for {pack}, {flagged} finding(s). Review the staged files, "
        f"then: uv run tia skills activate {pack}"
    )


@skills_app.command("activate")
def skills_activate(
    pack: str,
    accept_flags: bool = typer.Option(
        False, "--accept-flags", help="Activate although the scan flagged content you have read."
    ),
    repo: bool = typer.Option(
        False, "--repo", help="Into an existing repo pack (your own public notes only)."
    ),
    description: str | None = typer.Option(None, help="One-line description of a new pack."),
) -> None:
    """ANALYST ONLY: move staged references into their pack (agents must never run this)."""
    from pathlib import Path

    from tia.config.settings import REPO_ROOT, get_settings
    from tia.skills.importers.local import ImportError_, activate

    settings = get_settings()
    try:
        moved = activate(
            pack,
            local_root=Path(settings.skills_local_dir),
            repo_root=REPO_ROOT / "skills",
            max_tokens=settings.skill_token_budget,
            accept_flags=accept_flags,
            into_repo=repo,
            description=description,
        )
    except ImportError_ as exc:
        raise typer.BadParameter(str(exc)) from None
    for path in moved:
        typer.echo(f"activated {path}")
    typer.echo(f"Pack {pack} changed: approve it with `uv run tia skills approve {pack}`.")


@skills_app.command("distill")
def skills_distill(
    references: list[str] | None = typer.Argument(
        None, help="analyst-notes references to distill (see `--list`)."
    ),
    all_references: bool = typer.Option(False, "--all", help="Every analyst-notes reference."),
    list_only: bool = typer.Option(False, "--list", help="List the references and stop."),
    budget: float = typer.Option(0.30, min=0.01, max=2.0, help="LLM budget in USD, all calls."),
    dry_run: bool = typer.Option(False, help="Show what would be sent; send nothing."),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Propose pack rules, transforms and playbook steps from your notes (T2.11.b).

    Sends skills/analyst-notes/ (never skills-local/) to Mistral, one call per reference, and
    writes a draft proposals file under proposals/skill-distill/. Nothing is ever applied."""
    import asyncio
    from datetime import UTC, datetime

    from tia.config.settings import REPO_ROOT, get_settings
    from tia.llm.errors import LLMError
    from tia.llm.factory import build_router
    from tia.llm.prompts import PromptLoader
    from tia.llm.router import CostLedger
    from tia.skills.distill import (
        SOURCE_PACK,
        ReferenceResult,
        build_context,
        distill_reference,
        note_text,
        render_proposals,
        write_proposals,
    )
    from tia.skills.store import FileSkillStore, estimate_tokens

    settings = get_settings()
    # The repo root only: imported material (skills-local/) is never sent to an LLM.
    skills = FileSkillStore([REPO_ROOT / "skills"], max_tokens_per_load=settings.skill_token_budget)
    available = skills.references(SOURCE_PACK)
    if list_only:
        for name in available:
            typer.echo(name)
        return
    chosen = available if all_references else list(dict.fromkeys(references or []))
    if not chosen:
        raise typer.BadParameter("name the references to distill, or pass --all (see --list)")
    unknown = [r for r in chosen if r not in available]
    if unknown:
        raise typer.BadParameter(f"unknown references: {', '.join(unknown)}")
    ctx = build_context(REPO_ROOT, skills)
    prompt = PromptLoader(REPO_ROOT / "prompts").load("skill_distill")
    if dry_run:
        for name in chosen:
            text, ids, _ = note_text(skills, name)
            typer.echo(f"{name}: {len(ids)} sections, ~{estimate_tokens(text)} tokens of notes")
        typer.echo(
            f"{len(chosen)} call(s) of task skill_distill ({prompt.ref}, class "
            f"analyst_methodology); rule targets: {', '.join(ctx.target_packs)}; "
            f"budget ${budget:.2f}. Nothing sent (dry run)."
        )
        return

    router = build_router(REPO_ROOT, _secret_store(store))
    ledger = CostLedger(budget_usd=budget)

    async def run() -> list[ReferenceResult]:
        results = []
        for name in chosen:
            try:
                result = await distill_reference(
                    router, prompt, store=skills, reference=name, ctx=ctx, ledger=ledger
                )
            except LLMError as exc:
                typer.echo(f"{name}: stopped ({exc})", err=True)
                break
            typer.echo(
                f"{name}: {len(result.accepted)} proposal(s), {len(result.rejected)} rejected"
                + (f" ({result.error})" if result.error else "")
            )
            results.append(result)
        return results

    results = asyncio.run(run())
    if not results:
        raise typer.Exit(code=1)
    now = datetime.now(UTC)
    path = write_proposals(
        REPO_ROOT / "proposals" / "skill-distill",
        render_proposals(results, prompt=prompt, generated_at=now, spent_usd=ledger.spent_usd),
        now,
    )
    typer.echo(f"Wrote {path} (LLM spend ${ledger.spent_usd:.4f} / ${budget:.2f}). Review it.")


@skills_app.command("verify")
def skills_verify() -> None:
    """Exit 1 if a pack is rejected, unapproved, or changed since the analyst approved it."""
    from tia.config.settings import get_settings
    from tia.skills.store import FileSkillStore

    settings = get_settings()
    store = FileSkillStore(settings.skills_dirs, max_tokens_per_load=settings.skill_token_budget)
    problems = [p for p in store.index() if p["approval"] != "approved"]
    for pack in problems:
        typer.echo(f"{pack['name']}: {pack['approval']}")
    for location, error in store.load_errors.items():
        typer.echo(f"REJECTED {location}: {error}", err=True)
    if problems or store.load_errors:
        raise typer.Exit(code=1)
    typer.echo("All packs match their approved hash.")


@skills_app.command("approve")
def skills_approve(pack: str) -> None:
    """ANALYST ONLY: record a pack's current hash as reviewed (agents must never run this)."""
    from tia.config.settings import get_settings
    from tia.skills.store import FileSkillStore

    settings = get_settings()
    store = FileSkillStore(settings.skills_dirs, max_tokens_per_load=settings.skill_token_budget)
    typer.echo(f"Approved {pack} at {store.approve(pack)}")


@skills_app.command("sync")
def skills_sync(
    source: str = typer.Argument(..., help="Upstream to import. Supported: pivot-atlas, athar."),
    ref: str | None = typer.Option(None, help="Pin a full commit SHA (default: upstream HEAD)."),
) -> None:
    """Import an upstream pack locally. The result must be reviewed, then `tia skills approve`."""
    from pathlib import Path

    from tia.config.settings import get_settings
    from tia.skills.importers import athar_rules, pivot_atlas

    root = Path(get_settings().skills_dirs[0])
    if source == athar_rules.SOURCE_NAME:
        # T2.25.f: generated from TIA's pinned Athar profile and converter; no network
        if ref is not None:
            raise typer.BadParameter("athar is pinned in tia/athar/profile.py; no --ref")
        changed = athar_rules.sync(root)
        if not changed:
            typer.echo(f"{athar_rules.PACK_NAME} is up to date; nothing changed.")
            return
        typer.echo(f"{athar_rules.PACK_NAME} rebuilt; {len(changed)} file(s) changed:")
        for path in changed:
            typer.echo(f"  {path}")
        typer.echo(f"Review the diff, then run: uv run tia skills approve {athar_rules.PACK_NAME}")
        return
    if source != pivot_atlas.PACK_NAME:
        raise typer.BadParameter(f"unknown source {source!r}; supported: pivot-atlas, athar")
    commit, changed = pivot_atlas.sync(root, ref=ref)
    if not changed:
        typer.echo(f"pivot-atlas already at {commit}; nothing changed.")
        return
    typer.echo(f"pivot-atlas synced to {commit}; {len(changed)} file(s) changed:")
    for path in changed:
        typer.echo(f"  {path}")
    typer.echo("Review the diff, then run: uv run tia skills approve pivot-atlas")


def _provider_options(
    max_tokens: int | None, reasoning_effort: str | None, timeout_s: float | None
) -> dict[str, Any]:
    """What the router passes a provider factory (tia.llm.router), for the eval's live factories.
    `timeout_s` is set for tasks with their own call timeout (`cluster_assessment`, commit
    c894a01): a factory without it failed every live assessment with a TypeError (T2.23.c)."""
    extra: dict[str, Any] = {"max_tokens": max_tokens} if max_tokens else {}
    if reasoning_effort:
        extra["reasoning_effort"] = reasoning_effort
    if timeout_s:
        extra["timeout_s"] = timeout_s
    return extra


def _secret_store(store: str) -> "SecretStore":
    import os

    from tia.config.settings import REPO_ROOT
    from tia.secrets.store import SecretError, get_secret_store

    try:
        # Inside the containers the keys are mounted at TIA_SECRETS_DIR, not <repo>/secrets.
        secrets_dir = os.environ.get("TIA_SECRETS_DIR") or str(REPO_ROOT / "secrets")
        return get_secret_store(store, secrets_dir=secrets_dir)
    except SecretError as exc:
        raise typer.BadParameter(str(exc)) from None


@secrets_app.command("list")
def secrets_list(store: str = typer.Option("file", help=STORE_HELP)) -> None:
    """Show which secrets are set. Values are never printed."""
    from tia.secrets.store import KNOWN_SECRETS

    backend = _secret_store(store)
    for name, description in KNOWN_SECRETS.items():
        state = "set" if backend.get_secret(name) else "-"
        typer.echo(f"{name:16} {state:4} {description}")


@secrets_app.command("set")
def secrets_set(
    name: str = typer.Argument(..., help="Secret name, see `tia secrets list`."),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Store a secret. The value is read from a hidden prompt, never from the command line."""
    from tia.secrets.store import SecretError, clean_value, validate_name

    try:
        validate_name(name)
        value = clean_value(typer.prompt(f"{name} (input hidden)", hide_input=True))
    except SecretError as exc:
        raise typer.BadParameter(str(exc)) from None
    backend = _secret_store(store)
    backend.set_secret(name, value)
    typer.echo(f"Stored {name} in the {store} store. Restart the stack to load it.")


@secrets_app.command("delete")
def secrets_delete(
    name: str = typer.Argument(..., help="Secret name."),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Remove a secret."""
    from tia.secrets.store import SecretError, validate_name

    try:
        validate_name(name)
    except SecretError as exc:
        raise typer.BadParameter(str(exc)) from None
    backend = _secret_store(store)
    backend.delete_secret(name)
    typer.echo(f"Deleted {name} from the {store} store.")


@auth_app.command("token")
def auth_token(store: str = typer.Option("file", help=STORE_HELP)) -> None:
    """Print the login token, creating it on first use. Same token until `tia auth rotate`."""
    from tia.api.auth import new_access_token, valid_access_token

    backend = _secret_store(store)
    token = backend.get_secret("access_token")
    if token is None or not valid_access_token(token):
        token = new_access_token()
        backend.set_secret("access_token", token)
        typer.echo("Created a new login token. Restart the API once to load it:", err=True)
        typer.echo("  docker compose up -d --force-recreate api", err=True)
    typer.echo(token)


@auth_app.command("rotate")
def auth_rotate(store: str = typer.Option("file", help=STORE_HELP)) -> None:
    """Replace the login token (e.g. after it leaked). Open sessions end at the API restart."""
    from tia.api.auth import new_access_token

    token = new_access_token()
    _secret_store(store).set_secret("access_token", token)
    typer.echo(
        "Token rotated. Restart the API: docker compose up -d --force-recreate api", err=True
    )
    typer.echo(token)


# --- local user accounts (T2.13) ----------------------------------------------------------


def _user_store() -> "UserStore":
    from tia.config.settings import Settings
    from tia.db.session import get_session_factory, init_db
    from tia.users.store import UserStore

    settings = Settings()
    init_db(settings)
    return UserStore(
        get_session_factory(),
        max_failures=settings.login_max_failures,
        lockout_seconds=settings.user_lockout_seconds,
    )


async def _cli_audit(action: str, payload: dict[str, object]) -> None:
    """Append-only audit row for a CLI account action (no request context: user_id None)."""
    from tia.audit.writer import record_audit
    from tia.db.session import get_session_factory

    async with get_session_factory()() as session:
        await record_audit(session, category="auth", action=action, payload=payload)
        await session.commit()


def _prompt_new_password() -> str:
    password: str = typer.prompt("Password (input hidden)", hide_input=True)
    repeat: str = typer.prompt("Repeat password (input hidden)", hide_input=True)
    if repeat != password:
        raise typer.BadParameter("passwords do not match")
    return password


@auth_app.command("list")
def auth_list() -> None:
    """List local user accounts. Hashes and TOTP secrets are never printed."""
    import asyncio

    async def run() -> None:
        store = _user_store()
        for user in await store.list():
            locked = " locked" if user.locked_until else ""
            typer.echo(
                f"{user.username:20} disabled={user.disabled!s:5} totp={user.totp_enabled!s:5}"
                f" failed={user.failed_logins}{locked} last_login={user.last_login_at or '-'}"
            )

    asyncio.run(run())


@auth_app.command("create-user")
def auth_create_user(username: str = typer.Argument(..., help="Login name (1-64 chars).")) -> None:
    """Create a local user (Argon2id hash). Once one user exists, token login is refused."""
    import asyncio

    from tia.users.store import DuplicateUserError, UsernameError

    password = _prompt_new_password()

    async def run() -> None:
        store = _user_store()
        try:
            user = await store.create(username, password)
        except (UsernameError, DuplicateUserError) as exc:
            raise typer.BadParameter(str(exc)) from None
        await _cli_audit("user_created", {"username": user.username, "by": "cli"})
        typer.echo(
            f"Created user {user.username!r}. Token login is refused from now on "
            "(no restart needed — only the console banner refreshes on restart)."
        )

    asyncio.run(run())


@auth_app.command("passwd")
def auth_passwd(username: str = typer.Argument(..., help="Account to change.")) -> None:
    """Change a user's password (CLI is a trusted local context: no old password required)."""
    import asyncio

    from tia.users.passwords import PasswordPolicyError
    from tia.users.store import UsernameError

    password = _prompt_new_password()

    async def run() -> None:
        store = _user_store()
        try:
            await store.set_password(username, password)
        except (UsernameError, PasswordPolicyError) as exc:
            raise typer.BadParameter(str(exc)) from None
        await _cli_audit("password_changed", {"username": username, "by": "cli"})
        typer.echo(f"Password changed for {username!r}.")

    asyncio.run(run())


@auth_app.command("reset")
def auth_reset(username: str = typer.Argument(..., help="Account to reset.")) -> None:
    """Set a fresh random password and print it ONCE (then it is gone from everywhere)."""
    import asyncio
    import secrets as pysecrets

    from tia.users.store import UsernameError

    new_password = pysecrets.token_urlsafe(24)

    async def run() -> None:
        store = _user_store()
        try:
            await store.set_password(username, new_password)
        except UsernameError as exc:
            raise typer.BadParameter(str(exc)) from None
        await _cli_audit("password_reset", {"username": username, "by": "cli"})

    asyncio.run(run())
    typer.echo("New password (shown once):", err=True)
    typer.echo(new_password)


@auth_app.command("totp")
def auth_totp(
    action: str = typer.Argument(..., help="'enable' or 'disable'."),
    username: str = typer.Argument(..., help="Account."),
) -> None:
    """Enable/disable the optional TOTP second factor (RFC 6238)."""
    import asyncio

    from tia.users.store import UsernameError
    from tia.users.totp import otpauth_url

    if action not in ("enable", "disable"):
        raise typer.BadParameter("action must be 'enable' or 'disable'")

    async def run() -> tuple[str, str | None]:
        store = _user_store()
        try:
            user, secret = await store.set_totp(username, enable=(action == "enable"))
        except UsernameError as exc:
            raise typer.BadParameter(str(exc)) from None
        await _cli_audit(f"totp_{action}d", {"username": username, "by": "cli"})
        return username, secret if action == "enable" else None

    username, secret = asyncio.run(run())
    if secret is not None:
        typer.echo("Scan this in your authenticator app (shown once):", err=True)
        typer.echo(otpauth_url(username, secret))
        typer.echo(f"secret: {secret}")
    else:
        typer.echo(f"TOTP disabled for {username!r}.")


# Output ceiling of `tia llm ping` (the ceiling `tia llm route` uses). Live 2026-12-01: at 256
# and its default effort, Mistral Large 4 spent the whole ceiling reasoning and the ping failed
# ("output truncated") on a working account; at `low` the same answer took 213 tokens.
PING_MAX_TOKENS = 1024


@llm_app.command("ping")
def llm_ping(
    ref: str = typer.Argument(
        ..., help="provider/model from config/models.yaml, or a provider name."
    ),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Send one tiny structured request (a few hundred tokens) and print usage and cost.

    A reasoning model counts its thinking as output, so the ping reasons at the lowest effort
    config/models.yaml sets for the model and leaves room for it (`PING_MAX_TOKENS`)."""
    import asyncio

    from tia.config.settings import REPO_ROOT
    from tia.contracts.llm import LLMRequest
    from tia.llm.core import load_catalog
    from tia.llm.errors import LLMError
    from tia.llm.factory import build_provider

    catalog = load_catalog(REPO_ROOT / "config" / "models.yaml")
    if "/" not in ref:  # provider only: cheapest model of the generic chain
        ref = next((r for r in catalog.tasks.get("generic", []) if r.startswith(f"{ref}/")), ref)
    schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}, "model_family": {"type": "string"}},
        "required": ["ok", "model_family"],
        "additionalProperties": False,
    }
    request = LLMRequest(
        messages=[
            {"role": "user", "content": "Health check. Reply with ok=true and your model family."}
        ],
        response_schema=schema,
        budget_usd=0.05,
    )
    try:
        provider = build_provider(
            catalog,
            ref,
            _secret_store(store),
            max_tokens=PING_MAX_TOKENS,
            reasoning_effort=catalog.lowest_effort(ref),
        )
        response = asyncio.run(provider.complete(request))
    except LLMError as exc:
        typer.echo(f"FAIL {ref}: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(f"OK {ref}: {response.parsed} usage={response.usage} cost=${response.cost_usd:.6f}")


@llm_app.command("route")
def llm_route(
    task: str = typer.Argument("generic", help="Task name from config/models.yaml `tasks`."),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Run the health-check prompt through the router: egress policy, fallback chain, cost."""
    import asyncio

    from tia.config.settings import REPO_ROOT
    from tia.contracts.llm import LLMRequest
    from tia.llm.egress import DataClass
    from tia.llm.errors import LLMError
    from tia.llm.factory import build_router
    from tia.llm.prompts import PromptLoader
    from tia.llm.router import CostLedger

    prompt = PromptLoader(REPO_ROOT / "prompts").load("health_check")
    schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}, "model_family": {"type": "string"}},
        "required": ["ok", "model_family"],
        "additionalProperties": False,
    }
    router = build_router(REPO_ROOT, _secret_store(store), max_tokens=1024)
    ledger = CostLedger(budget_usd=0.05)
    request = LLMRequest(
        messages=[{"role": "user", "content": prompt.render()}], response_schema=schema
    )
    try:
        routed = asyncio.run(
            router.complete(
                task, request, data_classes={DataClass.PUBLIC_OSINT}, ledger=ledger, prompt=prompt
            )
        )
    except LLMError as exc:
        typer.echo(f"FAIL {task}: {exc}", err=True)
        raise typer.Exit(code=1) from None
    for attempt in routed.attempts:
        typer.echo(f"  {attempt['ref']:40} {attempt['outcome']}")
    typer.echo(
        f"OK {task} via {routed.served_by} ({prompt.ref}): {routed.response.parsed} "
        f"run spend ${ledger.spent_usd:.6f} / ${ledger.budget_usd:.2f}"
    )


transform_app = typer.Typer(no_args_is_help=True, help="Transform catalog (spec §6.3).")
app.add_typer(transform_app, name="transform")


@transform_app.command("list")
def transform_list(store: str = typer.Option("file", help=STORE_HELP)) -> None:
    """List catalog transforms with their cost and whether their source is configured."""
    from tia.config.settings import REPO_ROOT, get_settings
    from tia.engine.transforms.runtime import build_transforms
    from tia.gateway.sources.registry import build_source_clients

    sources = build_source_clients(get_settings(), _secret_store(store))
    allow_active = get_settings().active_transforms
    for t in build_transforms(
        REPO_ROOT / "catalog" / "transforms", sources, allow_active=allow_active
    ).values():
        state = "ready" if t.available else "no-key"
        credits = t.spec.cost.api_credits
        typer.echo(
            f"{t.id:34} {t.input_type:18} {credits} cr  {state:7} {t.spec.pivot_strength_prior}"
        )


@transform_app.command("run")
def transform_run(
    transform_id: str = typer.Argument(..., help="Catalog id, e.g. crtsh.domain_to_certs"),
    value: str = typer.Argument(..., help="Input entity value"),
    attr: list[str] | None = typer.Option(
        None, help="Known input attribute key=value (e.g. sha1=...)."
    ),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Run one transform by hand (passive; Shodan searches only within the fan-out threshold)."""
    import asyncio
    from collections import Counter

    from tia.config.settings import REPO_ROOT, get_settings
    from tia.engine.noise.filter import load_noise_filter, repo_warninglist_feed
    from tia.engine.pivot import execute_pivot
    from tia.engine.transforms.runtime import TransformError, build_transforms
    from tia.gateway.sources.registry import build_source_clients, close_source_clients

    known = dict(a.split("=", 1) for a in attr or [] if "=" in a)

    async def lookup(_: str) -> dict[str, str]:
        return known

    async def main() -> None:
        from tia.db.session import get_session_factory, init_db
        from tia.gateway.sources.quota import DbCreditStore

        # Paid credits count against the same monthly budget as the stack (F-009): a Shodan
        # search or a Censys call needs the database; free transforms never touch it.
        init_db(get_settings())
        credits = DbCreditStore(get_session_factory())
        sources = build_source_clients(get_settings(), _secret_store(store), credits=credits)
        try:
            transforms = build_transforms(
                REPO_ROOT / "catalog" / "transforms",
                sources,
                lookup,
                allow_active=get_settings().active_transforms,
            )
            t = transforms.get(transform_id)
            if t is None:
                raise typer.BadParameter(f"unknown transform {transform_id!r}")
            noise = load_noise_filter(REPO_ROOT / "config" / "noise", repo_warninglist_feed())
            entity = {"type": t.input_type, "value": value, "attributes": dict(known)}
            outcome = await execute_pivot(t, entity, "cli", noise)
            out = outcome.output
        finally:
            await close_source_clients(sources)
        sizes = f"{len(out.entities)} entities, {len(out.relationships)} relationships"
        typer.echo(f"{transform_id}({value}): {sizes}")
        if outcome.skipped:
            typer.echo(f"  SKIPPED: {outcome.skipped_reason}")
        if outcome.aggregated_types:
            typer.echo(f"  aggregated (fan-out > threshold): {list(outcome.aggregated_types)}")
        noisy = [
            f"{e['value']} ({n['category']})"
            for e in out.entities
            for n in e["attributes"].get("noise", [])
        ]
        if noisy:
            typer.echo(f"  noise tags: {noisy[:10]}")
        typer.echo(f"  entities: {dict(Counter(e['type'] for e in out.entities))}")
        rel_counts = dict(Counter(r["type"] for r in out.relationships))
        typer.echo(f"  relationships: {rel_counts}")
        for e in out.entities:
            if e["value"] == value and e["attributes"].get("pivot_stats"):
                typer.echo(f"  pivot: {e['attributes']['pivot_stats']}")
            if e["type"] == "x509_certificate" and e["attributes"].get("sha1"):
                typer.echo(f"  cert {e['value'][:24]}... sha1={e['attributes']['sha1']}")

    try:
        asyncio.run(main())
    except (TransformError, ValueError) as exc:
        typer.echo(f"FAIL {transform_id}: {exc}", err=True)
        raise typer.Exit(code=1) from None


playbook_app = typer.Typer(no_args_is_help=True, help="Playbooks (T2.06, spec §6.4, HR-09).")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("list")
def playbook_list(store: str = typer.Option("file", help=STORE_HELP)) -> None:
    """List the deterministic playbooks with their steps, costs and source availability."""
    from tia.config.settings import REPO_ROOT, get_settings
    from tia.engine.playbook import load_playbooks
    from tia.engine.transforms.catalog import load_transform_specs
    from tia.gateway.sources.registry import build_source_clients

    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    playbooks = load_playbooks(REPO_ROOT / "catalog" / "playbooks", specs)
    sources = build_source_clients(get_settings(), _secret_store(store))
    enabled = {name for name, client in sources.items() if client.enabled}
    for pb in playbooks.values():
        typer.echo(f"{pb.id} — {pb.title}")
        typer.echo(f"  {pb.description}")
        for step in pb.steps:
            spec = specs[step.transform]
            cost = (
                f"{spec.cost.api_credits} cr"
                if spec.cost.api_credits
                else (f"{spec.cost.quota_requests} quota" if spec.cost.quota_requests else "free")
            )
            state = "ready" if spec.source in enabled else "no-key"
            when = (
                f" (when {step.when.source_enabled})"
                if step.when and step.when.source_enabled
                else ""
            )
            typer.echo(f"  {step.transform:34} {spec.input.value:18} {cost:9} {state}{when}")


noise_app = typer.Typer(no_args_is_help=True, help="Noise lists (T1.13, HR-08).")
app.add_typer(noise_app, name="noise")


@noise_app.command("sync")
def noise_sync(
    public_ca: bool = typer.Option(
        True,
        help="Also rebuild config/noise/public_ca.yaml from the CCADB (a few large downloads).",
    ),
    ranges: bool = typer.Option(True, help="Rebuild config/noise/ranges/ (CDN / cloud ranges)."),
) -> None:
    """Download the published CDN / cloud IP ranges into config/noise/ranges/ and the public CA
    names into config/noise/public_ca.yaml (review the diff). No case value is ever sent. The MISP
    warning lists are read live: see `tia noise warninglists`."""
    import asyncio

    from tia.config.settings import REPO_ROOT
    from tia.engine.noise.sync import sync_public_cas, sync_ranges

    noise_dir = REPO_ROOT / "config" / "noise"
    if ranges:
        counts = asyncio.run(sync_ranges(noise_dir / "ranges"))
        for provider, n in counts.items():
            typer.echo(f"{provider:18} {n:6} prefixes")
    if public_ca:
        cas = asyncio.run(sync_public_cas(noise_dir / "public_ca.yaml"))
        typer.echo(f"{'public CAs (CCADB)':18} {cas['cns']:6} CNs, {cas['orgs']} organisations")
    typer.echo("Review with `git diff config/noise`, then commit.")


@noise_app.command("check")
def noise_check(entity_type: str, value: str) -> None:
    """Show the noise tags TIA would put on one entity (with the live MISP warning lists)."""
    import asyncio

    from tia.engine.noise.filter import repo_noise_filter, repo_warninglist_feed

    status = asyncio.run(repo_warninglist_feed().refresh())
    typer.echo(f"MISP warning lists: {status['state']}, commit {status['commit'] or '-'}")
    noise = repo_noise_filter()
    entity = {"type": entity_type, "value": value, "attributes": {}}
    tags = noise.classify(entity)
    typer.echo(
        f"{entity_type}:{value} -> "
        + (", ".join(f"{t.category} ({t.provider})" for t in tags) or "no noise tag")
    )
    for hit in noise.warnings(entity):
        typer.echo(f"  MISP warning list {hit.list} ({hit.effect}): {hit.name}")


@noise_app.command("warninglists")
def noise_warninglists(
    refresh: bool = typer.Option(False, help="Check GitHub now, even if a check is not due."),
    check_eval: bool = typer.Option(
        False, help="Fail if a list would block a seed or expected host of an eval case."
    ),
) -> None:
    """The MISP warning lists read live from GitHub (T1.47): commit, last check, entries."""
    import asyncio

    from tia.config.settings import REPO_ROOT
    from tia.engine.noise.filter import repo_noise_filter, repo_warninglist_feed

    feed = repo_warninglist_feed()
    status = asyncio.run(feed.refresh(force=refresh))
    typer.echo(
        f"{status['repository']}@{status['ref']}: {status['state']}, "
        f"commit {status['commit'] or '-'}, checked {status['checked_at'] or 'never'}"
    )
    if status["error"]:
        typer.echo(f"  last error: {status['error']}")
    for row in status["lists"]:
        typer.echo(f"  {row['list']:38} {row['effect']:5} {row['entries']:7} entries")
    for slug in status["missing_lists"]:
        typer.echo(f"  {slug:38} not loaded")
    for slug, gone in status["missing_pins"].items():
        typer.echo(f"  {slug}: pinned entries no longer on the list (they block nothing): {gone}")
    if check_eval:
        from tia.eval.warninglists import blocked_eval_values

        blocked = blocked_eval_values(repo_noise_filter(), REPO_ROOT / "eval" / "infra" / "cases")
        for case, value, lists in blocked:
            typer.echo(f"  BLOCKED eval value {case}: {value} by {lists}")
        if blocked or status["state"] == "unavailable":
            raise typer.Exit(1)
        typer.echo("  no eval seed or expected host is blocked")


eval_app = typer.Typer(no_args_is_help=True, help="Benchmark cases (T1.28, eval/infra/).")
app.add_typer(eval_app, name="eval")


@eval_app.command("list")
def eval_list() -> None:
    """List the benchmark cases, their review status and whether a recording exists."""
    from tia.config.settings import REPO_ROOT
    from tia.eval.case import load_cases
    from tia.eval.llm import recording_path

    root = REPO_ROOT / "eval" / "infra"
    for case in load_cases(root / "cases"):
        recorded = recording_path(root, case.id, "v1", False).exists()
        typer.echo(
            f"{case.id:28} {case.review_status:8} expected={len(case.expected):2} "
            f"stretch={len(case.stretch):2} recording={'yes' if recorded else 'no '}  {case.title}"
        )


@eval_app.command("run")
def eval_run(
    cases: list[str] | None = typer.Argument(None, help="case ids (see `tia eval list`)."),
    all_cases: bool = typer.Option(False, "--all", help="Every case."),
    llm: str = typer.Option(
        "replay", help="replay = the recorded planner answers (free); live = real LLM calls (paid)."
    ),
    record: bool = typer.Option(
        False, help="live only: save the planner answers as the case's recording."
    ),
    label: str = typer.Option("", help="Save results to eval/infra/results/<label>.json."),
    engine: str = typer.Option("v1", help="Agent engine: v1 or langgraph."),
    supervisor: bool = typer.Option(False, help="langgraph only: the LLM supervisor on."),
    tier2: bool = typer.Option(
        False,
        "--tier2",
        help="live only: the second hop of the free enrichment on (T2.31.a); never recorded.",
    ),
    context: int = typer.Option(
        5,
        "--context",
        help="live only: the planner context (ADR-0018): 5 as recorded, or 6 (run journal, "
        "previous hypothesis, links and clusters in the digest); never recorded.",
    ),
    no_clusters: bool = typer.Option(
        False, "--no-clusters", help="with --context 6: no cluster membership in the digest."
    ),
    hunt_athar: bool = typer.Option(
        False,
        help="langgraph, live only: hunt_agent@v3 (Athar conditions, engine chosen by code); "
        "never recorded until the analyst adopts it.",
    ),
    max_spend: float = typer.Option(
        0.0,
        help="live only: a case starts only if its whole budget still fits in this many dollars "
        "(0 = no limit beyond the case budgets).",
    ),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Run benchmark cases in their frozen world and score them (recall, extra, cost).

    Live runs spend at most each case's `budget.max_llm_cost_usd` on the planner; source calls
    never leave the machine (the world answers them). Each engine has its own recordings."""
    import asyncio
    import hashlib

    from tia.config.settings import REPO_ROOT, get_settings
    from tia.contracts.llm import LLMRequest
    from tia.eval.case import load_cases
    from tia.eval.llm import Recorder, Recording, Replayer, recording_path
    from tia.eval.report import details, results_document, run_spend, table, write_results
    from tia.eval.runner import ENGINES, EvalResult, run_case
    from tia.eval.world import dumps
    from tia.llm.core import Message, Tool, estimate_tokens, load_catalog
    from tia.llm.factory import build_provider

    if llm not in ("replay", "live"):
        raise typer.BadParameter("--llm is replay or live")
    if record and llm != "live":
        raise typer.BadParameter("--record needs --llm live")
    if label and not label.replace("-", "").replace("_", "").isalnum():
        raise typer.BadParameter("label: letters, digits, - and _ only")
    if engine not in ENGINES:
        raise typer.BadParameter(f"--engine is one of {', '.join(ENGINES)}")
    if supervisor and engine == "v1":
        raise typer.BadParameter("--supervisor needs --engine langgraph")
    if tier2 and (llm != "live" or record):
        # The recordings CI replays are the default setup's: wave 0 changes the first digest.
        raise typer.BadParameter("--tier2 needs --llm live, without --record")
    if context not in (5, 6):
        raise typer.BadParameter("--context is 5 or 6")
    if context == 6 and (llm != "live" or record):
        # Same reason: the recordings hold the context-5 prompts until T2.31.f decides.
        raise typer.BadParameter("--context 6 needs --llm live, without --record")
    if no_clusters and context != 6:
        raise typer.BadParameter("--no-clusters needs --context 6")
    if hunt_athar and (engine == "v1" or llm != "live" or record):
        # its answers have another schema: a v2 recording cannot replay them, and a v3 one
        # must not replace the v2 recordings CI replays (T2.25.f)
        raise typer.BadParameter("--hunt-athar needs --engine langgraph --llm live, no --record")
    if max_spend < 0 or (max_spend and llm != "live"):
        raise typer.BadParameter("--max-spend is a positive amount, for --llm live")
    root = REPO_ROOT / "eval" / "infra"
    if llm == "live" and label and (root / "results" / f"{label}.json").exists():
        raise typer.BadParameter(f"{label} exists: a paid result is never overwritten")
    available = {c.id: c for c in load_cases(root / "cases")}
    chosen = list(available) if all_cases else list(dict.fromkeys(cases or []))
    if not chosen:
        raise typer.BadParameter("name the cases to run, or pass --all (see `tia eval list`)")
    unknown = [c for c in chosen if c not in available]
    if unknown:
        raise typer.BadParameter(f"unknown cases: {', '.join(unknown)}")
    settings = get_settings()
    if llm == "live":
        worst = sum(available[c].budget.max_llm_cost_usd for c in chosen)
        typer.echo(f"Live planner calls: at most ${worst:.2f} in all ({len(chosen)} case(s)).")
        secrets = _secret_store(store)
        catalog = load_catalog(REPO_ROOT / "config" / "models.yaml")

    def worst_case(ref: str, max_tokens: int | None, req: LLMRequest) -> float:
        provider, _, model = ref.partition("/")
        tokens = estimate_tokens(
            [Message.model_validate(m) for m in req.messages],
            [Tool.model_validate(t) for t in req.tools or []],
        )
        ceiling = max_tokens or catalog.max_tokens.get(req.task_type, 4096)
        return catalog.price(provider, model).worst_case(tokens, ceiling)

    async def run() -> list[EvalResult]:
        results: list[EvalResult] = []
        for case_id in chosen:
            case = available[case_id]
            spent = sum(run_spend(r.as_dict()) for r in results)
            if max_spend and spent + case.budget.max_llm_cost_usd > max_spend:
                typer.echo(
                    f"Stopped before {case_id}: ${spent:.2f} spent, its budget "
                    f"${case.budget.max_llm_cost_usd:.2f} would pass --max-spend ${max_spend:.2f}"
                )
                break
            world_sha = hashlib.sha256(dumps(case.world).encode("utf-8")).hexdigest()
            path = recording_path(root, case_id, engine, supervisor)
            if llm == "live":
                recording = Recording(
                    case_id=case_id, world_sha256=world_sha, engine=engine, supervisor=supervisor
                )

                def factory(
                    ref: str,
                    max_tokens: int | None = None,
                    reasoning_effort: str | None = None,
                    timeout_s: float | None = None,
                    *,
                    sink: Recording = recording,
                ) -> Recorder:
                    extra = _provider_options(max_tokens, reasoning_effort, timeout_s)
                    return Recorder(
                        build_provider(catalog, ref, secrets, **extra),
                        ref,
                        sink,
                        unbilled=lambda req: worst_case(ref, max_tokens, req),
                    )

                result = await run_case(
                    case,
                    repo_root=REPO_ROOT,
                    provider_factory=factory,
                    skill_token_budget=settings.skill_token_budget,
                    engine_name=engine,
                    supervisor=supervisor,
                    tier2=tier2,
                    context=context,
                    clusters=not no_clusters,
                    hunt_athar=hunt_athar,
                )
                result.uncharged_calls = recording.uncharged_calls
                result.uncharged_usd = round(recording.uncharged_usd, 6)
                if record:
                    recording.save(path)
            else:
                if not path.exists():
                    typer.echo(f"{case_id}: no recording (run it once with --llm live --record)")
                    continue
                saved = Recording.load(path)
                if saved.world_sha256 != world_sha:
                    typer.echo(f"{case_id}: the world changed since the recording", err=True)
                replayer = Replayer(saved)
                result = await run_case(
                    case,
                    repo_root=REPO_ROOT,
                    provider_factory=replayer.factory(),
                    skill_token_budget=settings.skill_token_budget,
                    engine_name=engine,
                    supervisor=supervisor,
                )
                result.replay_drift = replayer.drift
            results.append(result)
            typer.echo(details(result))
        return results

    results = asyncio.run(run())
    if not results:
        raise typer.Exit(code=1)
    typer.echo("\n" + table(results))
    if llm == "live":
        total = sum(run_spend(r.as_dict()) for r in results)
        uncharged = sum(r.uncharged_calls for r in results)
        typer.echo(f"Spent ${total:.4f}, including {uncharged} uncharged call(s) at worst case.")
    if label:
        out = root / "results" / f"{label}.json"
        write_results(out, results_document(results, label=label, llm=llm))
        typer.echo(f"Wrote {out}")


@eval_app.command("compare")
def eval_compare(
    prefix: str = typer.Argument(..., help="Reads eval/infra/results/<prefix>*.json."),
) -> None:
    """Compare the engines over labelled live runs: scores, spending and a reading of the rule.

    Free: it only reads result files. The reading is not a decision, the analyst decides."""
    import json

    from tia.config.settings import REPO_ROOT
    from tia.eval.report import baseline_of, compare_table, grouped, spending, verdict

    if not prefix.replace("-", "").replace("_", "").isalnum():
        raise typer.BadParameter("prefix: letters, digits, - and _ only")
    paths = sorted((REPO_ROOT / "eval" / "infra" / "results").glob(f"{prefix}*.json"))
    groups = grouped([json.loads(p.read_text(encoding="utf-8")) for p in paths])
    if not groups:
        typer.echo(f"No live results under {prefix}*")
        raise typer.Exit(code=1)
    import yaml

    gate = yaml.safe_load((REPO_ROOT / "eval" / "infra" / "gate.yaml").read_text(encoding="utf-8"))
    typer.echo(compare_table(groups, frozenset(gate.get("memorised") or {})))
    typer.echo("(memorised: a pack holds the case's answer; recall there is retrieval, F-021)")
    spent = spending(groups)
    typer.echo(f"\nSpent ${sum(spent.values()):.2f} in all, as charged to the run ledgers:")
    for setup, usd in sorted(spent.items()):
        typer.echo(f"  {setup}: ${usd:.2f}")
    for setup in sorted(set(spent) - {"v1"}):
        baseline = baseline_of(setup)  # `+tier2`, `+ctx6`: against the same engine without it
        passed, problems = verdict(groups, setup, baseline)
        typer.echo(f"\n{setup} against {baseline}: {'holds' if passed else 'does not hold'}")
        for problem in problems:
            typer.echo(f"  - {problem}")


code_eval_app = typer.Typer(
    no_args_is_help=True, help="Framework code analysis cases (T1.34, eval/code/)."
)
eval_app.add_typer(code_eval_app, name="code")


@code_eval_app.command("list")
def code_eval_list() -> None:
    """The code-analysis cases: status, licence and whether a recording exists."""
    from tia.config.settings import REPO_ROOT
    from tia.eval.code import code_recording_path, load_code_cases

    root = REPO_ROOT / "eval" / "code"
    for case in load_code_cases(root / "cases"):
        recorded = code_recording_path(root, case.id).exists()
        typer.echo(
            f"{case.id:<12} {case.review_status:<9} {case.repository.licence:<14} "
            f"{'recorded' if recorded else 'no recording':<13} {case.title}"
        )


@code_eval_app.command("run")
def code_eval_run(
    cases: list[str] | None = typer.Argument(None, help="case ids (see `tia eval code list`)."),
    all_cases: bool = typer.Option(False, "--all", help="Every case."),
    llm: str = typer.Option(
        "replay", help="replay = the recorded answers (free, offline); live = real calls (paid)."
    ),
    record: bool = typer.Option(False, help="live only: save the answers as the recording."),
    label: str = typer.Option("", help="Save results to eval/code/results/<label>.json."),
    max_files: int = typer.Option(40, help="Files read per analysis (the run's own cap)."),
    max_llm_usd: float = typer.Option(0.50, help="LLM budget per analysis, in dollars."),
    store: str = typer.Option("file", help=STORE_HELP),
) -> None:
    """Run the framework code-analysis cases through the production `code_analysis` run and
    score them against the analyst's rules (trait recall, rule coverage, extra values, cost).

    Live runs call GitHub (the `github` key if set, else 60 requests an hour) and the LLM, at
    most `--max-llm-usd` per case. Replays are free and offline."""
    import asyncio
    import json

    import httpx

    from tia.codeanalysis.service import CodeAnalysisBudget
    from tia.config.settings import REPO_ROOT
    from tia.eval.code import (
        CodeEvalResult,
        CodeRecording,
        RecordingTransport,
        code_recording_path,
        details,
        load_code_cases,
        replay_case,
        results_document,
        run_code_case,
        table,
    )
    from tia.eval.llm import Recorder, Recording
    from tia.llm.core import load_catalog
    from tia.llm.factory import build_provider

    if llm not in ("replay", "live"):
        raise typer.BadParameter("--llm is replay or live")
    if record and llm != "live":
        raise typer.BadParameter("--record needs --llm live")
    if label and not label.replace("-", "").replace("_", "").isalnum():
        raise typer.BadParameter("label: letters, digits, - and _ only")
    root = REPO_ROOT / "eval" / "code"
    if llm == "live" and label and (root / "results" / f"{label}.json").exists():
        raise typer.BadParameter(f"{label} exists: a paid result is never overwritten")
    available = {c.id: c for c in load_code_cases(root / "cases")}
    chosen = list(available) if all_cases else list(dict.fromkeys(cases or []))
    if not chosen:
        raise typer.BadParameter("name the cases to run, or pass --all (see `tia eval code list`)")
    unknown = [c for c in chosen if c not in available]
    if unknown:
        raise typer.BadParameter(f"unknown cases: {', '.join(unknown)}")
    budget = CodeAnalysisBudget(max_files=max_files, max_llm_cost_usd=max_llm_usd)
    token: str | None = None
    if llm == "live":
        secrets = _secret_store(store)
        catalog = load_catalog(REPO_ROOT / "config" / "models.yaml")
        token = secrets.get_secret("github")
        typer.echo(
            f"Live: at most ${max_llm_usd * len(chosen):.2f} of LLM in all; GitHub "
            f"{'with' if token else 'without'} a key."
        )

    async def run() -> list[CodeEvalResult]:
        results: list[CodeEvalResult] = []
        for case_id in chosen:
            case = available[case_id]
            path = code_recording_path(root, case_id)
            if llm == "live":
                llm_rec = Recording(
                    case_id=case_id, world_sha256=case.repository.commit, engine="code"
                )

                def factory(
                    ref: str,
                    max_tokens: int | None = None,
                    reasoning_effort: str | None = None,
                    timeout_s: float | None = None,
                    *,
                    sink: Recording = llm_rec,
                ) -> Recorder:
                    extra = _provider_options(max_tokens, reasoning_effort, timeout_s)
                    return Recorder(build_provider(catalog, ref, secrets, **extra), ref, sink)

                transport = RecordingTransport(
                    httpx.AsyncHTTPTransport(), keep_blobs=case.recordable
                )
                result = await run_code_case(
                    case,
                    repo_root=REPO_ROOT,
                    provider_factory=factory,
                    transport=transport,
                    token=token,
                    budget=budget,
                )
                result.github_requests = transport.requests
                if record:
                    CodeRecording(
                        case_id=case_id,
                        commit=case.repository.commit,
                        licence=case.repository.licence,
                        replayable=case.recordable,
                        github=transport.responses,
                        llm=llm_rec,
                    ).save(path)
                    typer.echo(f"Recorded {path.name} (replayable: {case.recordable})")
            else:
                if not path.exists():
                    typer.echo(f"{case_id}: no recording (run it once with --llm live --record)")
                    continue
                saved = CodeRecording.load(path)
                if not saved.replayable:
                    typer.echo(f"{case_id}: its licence keeps the files out of the recording")
                    continue
                if saved.commit != case.repository.commit:
                    typer.echo(f"{case_id}: the commit changed since the recording", err=True)
                result = await replay_case(case, saved, repo_root=REPO_ROOT, budget=budget)
            results.append(result)
            typer.echo(details(result))
        return results

    results = asyncio.run(run())
    if not results:
        raise typer.Exit(code=1)
    typer.echo("\n" + table(results))
    if llm == "live":
        typer.echo(f"Spent ${sum(r.llm_cost_usd for r in results):.4f} of LLM.")
    if label:
        out = root / "results" / f"{label}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        doc = results_document(results, label=label, llm=llm)
        out.write_text(
            json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        typer.echo(f"Wrote {out}")


@code_eval_app.command("compare")
def code_eval_compare(
    prefix: str = typer.Argument(..., help="Reads eval/code/results/<prefix>*.json."),
) -> None:
    """Mean scores per case over labelled runs (free: it only reads result files)."""
    import json

    from tia.config.settings import REPO_ROOT
    from tia.eval.code import compare_table

    if not prefix.replace("-", "").replace("_", "").isalnum():
        raise typer.BadParameter("prefix: letters, digits, - and _ only")
    paths = sorted((REPO_ROOT / "eval" / "code" / "results").glob(f"{prefix}*.json"))
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    if not docs:
        typer.echo(f"No results under {prefix}*")
        raise typer.Exit(code=1)
    typer.echo(compare_table(docs))
