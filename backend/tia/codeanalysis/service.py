"""The `code_analysis` run (T1.32.e2, ADR-0008 decision 6).

Request side (API): validate the URL and the ref, then queue a run and its `code_analyses` row.
Execution side (worker): pin the ref → list the tree → select files → read them (by tree SHA,
integrity-checked) → extract traits → store. Rules are computed on read (`rules.build_rules`).

Events follow the frozen contract (`RunEventType`) and carry counts, kinds, file indexes, sizes
and SHAs only, **never a path or a trait value** (both are third-party text). The repository
name and ref are the analyst's input, validated by `parse_repo_url` before the run exists.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.cases.kinds import CaseAction, require_kind
from tia.codeanalysis import extraction as extraction_mod
from tia.codeanalysis import qualification as qualification_mod
from tia.codeanalysis import triage as triage_mod
from tia.codeanalysis.context import (
    eval_examples,
    lesson_examples,
    propose_code_lessons,
    usable,
)
from tia.codeanalysis.extraction import CODE_KINDS, LLM_KINDS, decode_text, extract
from tia.codeanalysis.icons import declared_icons
from tia.codeanalysis.qualification import Qualification, qualify_repository, readme_entry
from tia.codeanalysis.rules import default_generic
from tia.codeanalysis.scorer import MAX_FILES
from tia.codeanalysis.triage import SelectedFile, select_files
from tia.contracts.events import RunEventType
from tia.db.models import CodeAnalysis, Run
from tia.gateway.sources.github.client import (
    GitHubClient,
    GitHubError,
    GitHubRateLimitError,
    RepoFacts,
    TreeEntry,
)
from tia.gateway.sources.github.repo import RepoRef, RepoRefError, canonical_ref, parse_repo_url
from tia.llm.prompts import PromptError
from tia.llm.router import CostLedger

if TYPE_CHECKING:
    from tia.engine.runs import EngineDeps, EventLog

logger = logging.getLogger(__name__)

MODE = "code_analysis"
MAX_PATH_STORED = 200
# Requests before the blobs: repository facts, ref → commit, commit → tree, tree.
SETUP_REQUESTS = 4


class CodeAnalysisRequestError(ValueError):
    """The request cannot start an analysis (bad URL or ref, unknown case)."""


class CodeAnalysisBudget(BaseModel):
    """(ANALYST TUNING) ADR-0008 decision 2; HUMAN-REVIEW(HR-41)."""

    model_config = ConfigDict(extra="forbid")

    max_llm_cost_usd: float = Field(default=0.50, ge=0.0, le=2.0)  # HR-41: USD 0.50
    max_files: int = Field(default=MAX_FILES, ge=1, le=MAX_FILES)


async def create_code_analysis_run(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    url: str,
    ref: str | None,
    budget: CodeAnalysisBudget,
    force: bool = False,
) -> Run:
    # T1.37: a repository is read only for a framework case, so an indicator never leads to GitHub.
    await require_kind(session, case_id, CaseAction.CODE_ANALYSIS)
    try:
        repo = parse_repo_url(url, ref)
    except RepoRefError as exc:
        raise CodeAnalysisRequestError(str(exc)) from None
    run = Run(
        case_id=case_id,
        workflow="infra",
        mode=MODE,
        budget=budget.model_dump(),
        status="queued",
        checkpoints={
            "transform_id": MODE,
            "owner": repo.owner,
            "repo": repo.repo,
            "ref": repo.ref,
            # T2.28: the analyst chose to analyse even a repository judged not offensive.
            "force": force,
        },
    )
    session.add(run)
    await session.flush()
    session.add(
        CodeAnalysis(
            run_id=run.id,
            case_id=case_id,
            owner=repo.owner,
            repo=repo.repo,
            ref=repo.ref,
            files=[],
            traits=[],
            flags={},
        )
    )
    await record_audit(
        session,
        category="run",
        action="create",
        case_id=case_id,
        payload={
            "run_id": str(run.id),
            "mode": MODE,
            "repository": repo.full_name,
            "ref": repo.ref,
            "budget": budget.model_dump(),
            "force": force,
        },
    )
    await session.commit()
    await session.refresh(run)
    return run


def _file_row(index: int, selected: SelectedFile) -> dict[str, Any]:
    entry = selected.entry
    return {
        "index": index,
        "path": entry.path[:MAX_PATH_STORED],
        "size": entry.size,
        "blob_sha": entry.sha,
        "kind": selected.kind,
        "read_by": selected.read_by,
        "selected_by": selected.selected_by,
        "read": False,
    }


async def _store(deps: EngineDeps, run_id: uuid.UUID, **values: Any) -> None:
    async with deps.session_factory() as session:
        row = await session.scalar(select(CodeAnalysis).where(CodeAnalysis.run_id == run_id))
        if row is None:
            raise LookupError("code analysis row missing for this run")
        for key, value in values.items():
            setattr(row, key, value)
        await session.commit()


async def _examples(deps: EngineDeps, repo: RepoRef) -> list[Any]:
    """Approved examples of earlier frameworks for the triage (never this repository)."""
    found = eval_examples()
    if not found:
        # The image ships `eval/code/cases` (T1.32.i; test_code_review_fixes holds the COPY). In
        # the public tree it holds no case until the analyst approves one: that is not an error.
        logger.info(
            "code analysis: no approved framework case in eval/code/cases; the triage uses "
            "approved code_path lessons only"
        )
    async with deps.session_factory() as session:
        found += await lesson_examples(session)
    return usable(found, repo, set(LLM_KINDS) | set(CODE_KINDS) | {"default_port"})


async def _propose_lessons(
    deps: EngineDeps,
    repo: RepoRef,
    commit_sha: str,
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    traits: list[Any],
    contents: list[tuple[SelectedFile, bytes]],
) -> int:
    """Draft `code_path` lessons for the files that gave a distinctive trait (code only): the
    values and the first cited lines, so the admin approves exactly what the triage will see."""
    generic = default_generic()
    found: dict[str, list[tuple[str, str]]] = {}
    cited: dict[str, tuple[int, int]] = {}
    for trait in traits:
        if generic.is_generic(trait):
            continue
        found.setdefault(trait.path, []).append((trait.kind, trait.value))
        if trait.line_start and trait.path not in cited:
            cited[trait.path] = (trait.line_start, trait.line_end or trait.line_start)
    if not found:
        return 0
    excerpts: dict[str, str] = {}
    for selected, data in contents:
        span = cited.get(selected.entry.path)
        lines = decode_text(data) if span else None
        if span and lines:
            first, last = span
            excerpts[selected.entry.path] = "\n".join(lines[first - 1 : last])
    async with deps.session_factory() as session:
        written = await propose_code_lessons(
            session,
            repo=repo,
            commit_sha=commit_sha,
            run_id=run_id,
            case_id=case_id,
            found=found,
            excerpts=excerpts,
        )
        await session.commit()
    return written


_CATEGORY_TEXT = {
    "offensive_framework": "an offensive framework",
    "offensive_tool": "an offensive tool with no server to expose",
    "not_offensive": "not an offensive framework",
    "unclear": "unclear",
}


async def _qualify(
    deps: EngineDeps,
    repo: RepoRef,
    facts: RepoFacts,
    entries: Sequence[TreeEntry],
    ledger: CostLedger,
    *,
    force: bool,
) -> Qualification:
    """T2.28: the repository qualification, or an `off` one when it is disabled or has no
    model. A README that cannot be read is left out; it never fails the run."""
    if not deps.repo_qualification or deps.router is None or deps.prompts is None:
        return Qualification(forced=force)
    try:
        prompt = deps.prompts.load(qualification_mod.TASK)
    except PromptError:
        return Qualification(forced=force)
    readme: str | None = None
    entry = readme_entry(entries)
    if entry is not None and deps.github is not None:
        try:
            deps.github.ensure_budget(1)
            lines = decode_text(await deps.github.blob(repo, entry))
            readme = "\n".join(lines) if lines is not None else None
        except GitHubRateLimitError:
            raise
        except GitHubError:
            readme = None
    return await qualify_repository(
        repo,
        facts,
        readme,
        entries,
        router=deps.router,
        prompt=prompt,
        ledger=ledger,
        force=force,
    )


def _qualification_event(q: Qualification) -> dict[str, Any]:
    """Typed values only: the category and the signals come from fixed enums."""
    signals = ", ".join(q.signals) or "no signal"
    if q.decided_by == "failed":
        message = "Repository qualification failed; analysing it as a framework"
    elif q.stops:
        message = f"Repository judged not an offensive framework ({signals}): no file read, no rule"
    else:
        forced = " (analysed anyway at the analyst's request)" if q.forced else ""
        label = _CATEGORY_TEXT.get(q.category, q.category)
        message = f"Repository judged {label} ({signals}){forced}"
    return {
        "mode": MODE,
        "category": q.category,
        "signals": q.signals,
        "decided_by": q.decided_by,
        "forced": q.forced,
        "stops": q.stops,
        "withheld": q.withheld,
        "message": message,
    }


async def run_code_analysis(
    run_id: uuid.UUID,
    case_id: uuid.UUID,
    checkpoints: dict[str, Any],
    raw_budget: dict[str, Any],
    deps: EngineDeps,
    events: EventLog,
    should_stop: Callable[[], Awaitable[bool]],
) -> dict[str, Any]:
    client: GitHubClient | None = deps.github
    if client is None:
        raise RuntimeError("the GitHub client is not configured in this process")
    budget = CodeAnalysisBudget.model_validate(raw_budget)
    try:
        repo = RepoRef(
            owner=str(checkpoints["owner"]),
            repo=str(checkpoints["repo"]),
            ref=canonical_ref(checkpoints["ref"]) if checkpoints.get("ref") else None,
        )
    except (KeyError, RepoRefError) as exc:
        raise RuntimeError("the run does not name a valid repository") from exc
    ledger = CostLedger(budget.max_llm_cost_usd)

    await events.emit(
        RunEventType.WAVE_STARTED,
        {
            "wave": 1,
            "mode": MODE,
            "repository": repo.full_name,
            "message": f"Reading the file tree of {repo.full_name} (no content)",
        },
    )
    facts = await client.repo_facts(repo)
    if facts.private:
        raise RuntimeError("only public repositories are analysed")
    commit = await client.pin(repo, repo.ref or facts.default_branch)
    tree = await client.tree(repo, commit.tree_sha)
    await _store(deps, run_id, commit_sha=commit.sha, tree_truncated=tree.truncated)
    tree_note = " (GitHub truncated the list)" if tree.truncated else ""
    await events.emit(
        RunEventType.WAVE_STARTED,
        {
            "wave": 2,
            "mode": MODE,
            "commit": commit.sha,
            "files": len(tree.entries),
            "skipped": tree.skipped,
            "truncated": tree.truncated,
            "message": f"Commit {commit.sha[:12]}: {len(tree.entries)} files listed{tree_note}; "
            "selecting the files to read",
        },
    )

    prompts = deps.prompts
    triage_prompt = extraction_prompt = None
    if deps.router is not None and prompts is not None:
        try:
            triage_prompt = prompts.load(triage_mod.TASK)
            extraction_prompt = prompts.load(extraction_mod.TASK)
        except PromptError:
            triage_prompt = extraction_prompt = None

    # T2.28: is it an offensive framework at all? Asked before any file is read.
    qualification = await _qualify(
        deps, repo, facts, tree.entries, ledger, force=checkpoints.get("force") is True
    )
    if qualification.decided_by != "off":
        await events.emit(RunEventType.HYPOTHESIS_UPDATED, _qualification_event(qualification))
    if qualification.stops:
        await _store(
            deps,
            run_id,
            files=[],
            traits=[],
            flags={
                "qualification": qualification.as_dict(),
                "not_analysed": True,
                "llm_cost_usd": ledger.spent_usd,
                "github_authenticated": client.authenticated,
                "prompts": [qualification.prompt_ref] if qualification.prompt_ref else [],
            },
        )
        await events.emit(
            RunEventType.BUDGET_UPDATE,
            {
                "llm_cost_usd": ledger.spent_usd,
                "llm_budget_usd": budget.max_llm_cost_usd,
                "message": f"LLM ${ledger.spent_usd:.4f} / ${budget.max_llm_cost_usd:.2f}; "
                "no file read",
            },
        )
        return {
            "code_analysis": True,
            "not_analysed": True,
            "qualification": qualification.category,
            "files_read": 0,
            "traits": 0,
            "llm_cost_usd": ledger.spent_usd,
        }
    examples = await _examples(deps, repo)
    selection = await select_files(
        repo,
        tree.entries,
        router=deps.router,
        prompt=triage_prompt,
        ledger=ledger,
        max_files=budget.max_files,
        examples=examples,
    )
    files = [_file_row(i, f) for i, f in enumerate(selection.files)]
    flagged = sum(selection.excluded.get(k, 0) for k in ("suspect_path", "non_ascii_path"))
    if flagged:
        await events.emit(
            RunEventType.INJECTION_FLAGGED,
            {
                "fields": ["path"],
                "count": flagged,
                "message": f"{flagged} file path(s) left out: they look like instructions "
                "or use characters the screener cannot check",
            },
        )
    by = "the scorer (model unavailable or answer refused)" if selection.fallback else "the model"
    await events.emit(
        RunEventType.WAVE_STARTED,
        {
            "wave": 3,
            "mode": MODE,
            "selected": len(files),
            "candidates": selection.candidates,
            "fallback": selection.fallback,
            "message": f"{len(files)} file(s) selected by {by} from {selection.candidates} "
            "candidates; reading them",
        },
    )

    client.ensure_budget(len(selection.files))
    contents: list[tuple[SelectedFile, bytes]] = []
    failed = 0
    stopped = False
    for i, selected in enumerate(selection.files):
        if await should_stop():
            stopped = True
            break
        await events.emit(
            RunEventType.PIVOT_EXECUTING,
            {
                "file": i,
                "blob_sha": selected.entry.sha,
                "size": selected.entry.size,
                "read_by": selected.read_by,
                "message": f"Reading file #{i + 1} of {len(files)} "
                f"({max(1, round(selected.entry.size / 1024))} KB, {selected.kind})",
            },
        )
        try:
            data = await client.blob(repo, selected.entry)
        except GitHubRateLimitError:
            raise
        except GitHubError as exc:
            failed += 1
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {"file": i, "reason": str(exc)[:120], "message": f"File #{i + 1} skipped: {exc}"},
            )
            continue
        files[i]["read"] = True
        contents.append((selected, data))

    # Icons the pages read declare (`<link rel="icon">`), read and hashed by code (T1.32.i).
    icons = (
        []
        if stopped
        else declared_icons(contents, tree.entries, {f.entry.path for f in selection.files})
    )
    if icons:
        client.ensure_budget(len(icons))
    for selected in icons:
        i = len(files)
        files.append(_file_row(i, selected))
        await events.emit(
            RunEventType.PIVOT_EXECUTING,
            {
                "file": i,
                "blob_sha": selected.entry.sha,
                "size": selected.entry.size,
                "read_by": selected.read_by,
                "message": f"Reading file #{i + 1}: an icon a page declares "
                f"({max(1, round(selected.entry.size / 1024))} KB)",
            },
        )
        try:
            data = await client.blob(repo, selected.entry)
        except GitHubRateLimitError:
            raise
        except GitHubError as exc:
            failed += 1
            await events.emit(
                RunEventType.PIVOT_SKIPPED,
                {"file": i, "reason": str(exc)[:120], "message": f"File #{i + 1} skipped: {exc}"},
            )
            continue
        files[i]["read"] = True
        contents.append((selected, data))

    result = await extract(
        repo, contents, router=deps.router, prompt=extraction_prompt, ledger=ledger
    )
    suspects = {k: v for k, v in result.dropped.items() if k.startswith("suspect:")}
    if suspects:
        await events.emit(
            RunEventType.INJECTION_FLAGGED,
            {
                "fields": sorted(k.split(":", 1)[1] for k in suspects),
                "count": sum(suspects.values()),
                "message": f"{sum(suspects.values())} value(s) dropped: they look like "
                "instructions (reported by kind only)",
            },
        )
    traits = [asdict(t) for t in result.traits]
    prompt_refs = [p for p in (selection.prompt_ref, result.prompt_ref) if p]
    flags = {
        "tree_skipped": tree.skipped,
        "excluded": selection.excluded,
        "dropped": result.dropped,
        "relabelled": result.relabelled,
        "derived": result.derived,
        "declared_icons": len(icons),
        "triage_fallback": selection.fallback,
        "failed_windows": result.failed_windows,
        "extraction_calls": result.calls,
        "files_failed": failed,
        "stopped": stopped,
        "prompts": prompt_refs,
        "triage_examples": len(examples),
        "llm_cost_usd": ledger.spent_usd,
        "github_authenticated": client.authenticated,
    }
    if qualification.decided_by != "off":
        flags["qualification"] = qualification.as_dict()
        if qualification.prompt_ref:
            flags["prompts"] = [qualification.prompt_ref, *prompt_refs]
    await _store(deps, run_id, files=files, traits=traits, flags=flags)
    if not stopped:
        flags["lessons_proposed"] = await _propose_lessons(
            deps, repo, commit.sha, run_id, case_id, result.traits, contents
        )
        await _store(deps, run_id, flags=flags)
    await events.emit(
        RunEventType.BUDGET_UPDATE,
        {
            "llm_cost_usd": ledger.spent_usd,
            "llm_budget_usd": budget.max_llm_cost_usd,
            "github_requests": SETUP_REQUESTS + len(contents) + failed,
            "message": f"LLM ${ledger.spent_usd:.4f} / ${budget.max_llm_cost_usd:.2f}; "
            f"GitHub requests: {SETUP_REQUESTS + len(contents) + failed}",
        },
    )
    summary: dict[str, Any] = {
        "code_analysis": True,
        "files_read": result.files_read,
        "traits": len(traits),
        "llm_cost_usd": ledger.spent_usd,
    }
    if stopped:
        summary["stopped"] = True
    return summary
