"""Framework code analysis eval (T1.34, HR-42): the analyst's cases, scored on the real run.

A case (`eval/code/cases/<id>.yaml`) gives a public GitHub repository pinned to a commit and the
analyst's final hunting rules; `expected_traits` lists the values of those rules that the code at
that commit can give (checked by hand when the case was written). Each run is the **production**
`code_analysis` run (`tia.codeanalysis.service` through `execute_run`), on an in-memory SQLite
database, so the eval measures exactly what the analyst gets.

Two modes, like T1.28:

- **live** (paid, manual): real GitHub and LLM calls. `--record` keeps what is needed to replay:
  the LLM answers (`tia.eval.llm.Recording`: answers and prompt hashes, never a prompt) and the
  GitHub answers. Blob answers (the files' content) are kept only when the case's licence allows
  redistribution (analyst decision 2026-11-13, `RECORDABLE_LICENCES`); otherwise the recording
  says it cannot replay and the case runs live only. Request headers (the `Authorization` key)
  are never recorded; of the response headers, only the content type and the rate-limit counters.
- **replay** (free, offline, CI): the recorded answers through a mock transport and the
  `Replayer`. A changed prompt is reported as drift; an unrecorded request fails the run.

Scores (pure, `score`): trait recall over `expected_traits`; for each analyst rule of a tool TIA
renders, whether one generated rule of that tool covers its expected values (full, partial, none;
`unreachable` when the rule only uses values the repository cannot give); the generated values
none of the analyst's rules use; files read, LLM cost and GitHub requests.
"""

from __future__ import annotations

import base64
import gzip
import json
import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import tia.db.models  # noqa: F401  (register every table before create_all)
from tia.codeanalysis.extraction import CODE_KINDS, LLM_KINDS
from tia.codeanalysis.rules import TOOLS, build_rules
from tia.codeanalysis.service import CodeAnalysisBudget, create_code_analysis_run
from tia.contracts.llm import LLMProvider
from tia.db.base import Base
from tia.db.models import Case, CodeAnalysis
from tia.engine.noise.filter import load_noise_filter
from tia.engine.runs import EngineDeps, RunStatus, execute_run
from tia.eval.llm import Recording
from tia.gateway.sources.github.client import GitHubClient
from tia.llm.core import load_catalog
from tia.llm.egress import load_egress_policy
from tia.llm.prompts import PromptLoader
from tia.llm.router import LLMRouter

# Tools TIA now generates rules for, whose analyst rules in the approved cases stay references:
# the Modat ones are written with `same_service(...)`, outside TIA's MQL subset (T2.21), and
# the cases mark them "not scored". HUMAN-REVIEW(HR-42): the analyst decides when to score them.
REFERENCE_TOOLS = frozenset({"modat"})  # T2.22: no Netlas rule in the cases yet

# Licences that allow keeping the files read in a (private) recording: SPDX ids, as written in
# the case after reading the repository's LICENSE at its commit. (ANALYST TUNING) HR-42.
RECORDABLE_LICENCES = frozenset(
    {
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "MPL-2.0",
        "GPL-2.0",
        "GPL-3.0",
        "AGPL-3.0",
        "LGPL-2.1",
        "LGPL-3.0",
        "Unlicense",
    }
)
TRAIT_KINDS = frozenset(LLM_KINDS) | frozenset(CODE_KINDS)
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_KEPT_HEADERS = ("content-type", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset")
_BLOB_PATH_RE = re.compile(r"/git/blobs/[0-9a-f]{40}$")
# Kinds whose value a generated clause may carry inside a longer text (`"Server: nginx"`).
_HEADER_KINDS = frozenset({"http_server_header", "http_header"})


# --- the case ---------------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class At(_Strict):
    path: str = Field(min_length=1, max_length=300)
    lines: str | None = None


class Repository(_Strict):
    url: str
    commit: str
    licence: str

    @field_validator("commit")
    @classmethod
    def _commit(cls, value: str) -> str:
        if not _SHA_RE.match(value):
            raise ValueError("commit must be a 40-character lowercase SHA (a branch would move)")
        return value


class ExpectedTrait(_Strict):
    kind: str
    value: str = Field(min_length=1)
    name: str | None = None
    analyst_value: str | None = None
    match: Literal["exact", "contains"] = "exact"
    setting: Literal["hardcoded", "configurable_default", "operator_example"] | None = None
    generic: bool = False
    source: Literal["llm", "code"] | None = None
    supported: bool = True
    at: list[At] = Field(default_factory=list)

    @field_validator("kind")
    @classmethod
    def _kind(cls, value: str) -> str:
        if value not in TRAIT_KINDS:
            raise ValueError(f"unknown trait kind {value!r}")
        return value

    @property
    def shown(self) -> str:
        """The value the analyst's rules use."""
        return self.analyst_value if self.match == "contains" and self.analyst_value else self.value


class ObservedOnly(_Strict):
    kind: str
    value: str
    name: str | None = None
    reason: Literal["dependency", "not_in_source", "not_from_code"]


class CodeCase(_Strict):
    id: str
    title: str
    review_status: Literal["draft", "approved"]
    hr: str
    provided_by: str
    repository: Repository
    analyst_files: list[At] = Field(default_factory=list)
    expected_traits: list[ExpectedTrait] = Field(min_length=1)
    observed_only: list[ObservedOnly] = Field(default_factory=list)
    analyst_rules: dict[str, list[str]]

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _ID_RE.match(value):
            raise ValueError("id: lowercase letters, digits and dashes")
        return value

    @property
    def recordable(self) -> bool:
        return self.repository.licence in RECORDABLE_LICENCES


def load_code_cases(directory: Path) -> list[CodeCase]:
    """Every case, strictly validated (a bad case fails loudly, it is never skipped)."""
    cases = []
    for path in sorted(directory.glob("*.yaml")):
        case = CodeCase.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        if case.id != path.stem:
            raise ValueError(f"{path.name}: id {case.id!r} must match the file name")
        cases.append(case)
    return cases


# --- recording and replay of GitHub -----------------------------------------------------------


class RecordedResponse(_Strict):
    method: str
    url: str
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str


class CodeRecording(_Strict):
    case_id: str
    commit: str
    licence: str
    replayable: bool
    github: list[RecordedResponse] = Field(default_factory=list)
    llm: Recording

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        path.write_bytes(gzip.compress(text.encode("utf-8"), mtime=0))

    @classmethod
    def load(cls, path: Path) -> CodeRecording:
        return cls.model_validate_json(gzip.decompress(path.read_bytes()).decode("utf-8"))


def code_recording_path(root: Path, case_id: str) -> Path:
    return root / "recordings" / f"{case_id}.json.gz"


class RecordingTransport(httpx.AsyncBaseTransport):
    """Passes every request to the real transport and keeps the answers. Blob answers are kept
    only when `keep_blobs` (the case's licence allows it). Request headers are never kept."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, keep_blobs: bool) -> None:
        self._inner, self._keep_blobs = inner, keep_blobs
        self.responses: list[RecordedResponse] = []
        self.blobs_dropped = 0
        self.requests = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        response = await self._inner.handle_async_request(request)
        body = await response.aread()
        if _BLOB_PATH_RE.search(request.url.path) and not self._keep_blobs:
            self.blobs_dropped += 1
        else:
            self.responses.append(
                RecordedResponse(
                    method=request.method,
                    url=str(request.url),
                    status=response.status_code,
                    headers={
                        k: response.headers[k] for k in _KEPT_HEADERS if k in response.headers
                    },
                    body_b64=base64.b64encode(body).decode("ascii"),
                )
            )
        # `aread` decoded the body: hand it on without the encoding headers it no longer has.
        headers = [
            (k, v)
            for k, v in response.headers.multi_items()
            if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")
        ]
        return httpx.Response(response.status_code, headers=headers, content=body, request=request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class ReplayTransport(httpx.AsyncBaseTransport):
    """Serves recorded answers by method and URL, in recorded order. Anything not recorded is a
    404 with no body, so the run fails the way a missing file would, never silently."""

    def __init__(self, responses: Sequence[RecordedResponse]) -> None:
        self._queues: dict[tuple[str, str], list[RecordedResponse]] = {}
        for item in responses:
            self._queues.setdefault((item.method, item.url), []).append(item)
        self.requests = 0
        self.missing: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        queue = self._queues.get((request.method, str(request.url)))
        if not queue:
            self.missing.append(request.url.path)
            return httpx.Response(404, request=request)
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        return httpx.Response(
            item.status,
            headers=item.headers,
            content=base64.b64decode(item.body_b64),
            request=request,
        )


# --- scoring -----------------------------------------------------------------------------------


def _token_re(value: str) -> re.Pattern[str]:
    """`value` as a whole token: not inside a longer word (`Mythic` is not in `mythic-react`)."""
    return re.compile(rf"(?<![\w-]){re.escape(value.lower())}(?![\w-])")


# Each trait kind belongs to a family of fields; an analyst rule needs a value only through a
# field of its family, and a generated clause covers it only from a trait of that family (the
# title "Mythic" is not covered by the certificate's "Mythic"). The keywords name the family in
# the analyst's own syntax (Shodan, Censys Platform and Search).
FAMILY = {
    "html_title": "title",
    "http_body_string": "body",
    "http_body_sha256": "body_hash",
    "default_port": "port",
    "uri_path": "path",
    "favicon_mmh3": "favicon",
    "favicon_sha256": "favicon",
    "cert_sha1": "cert",
    "cert_sha256": "cert",
    "http_server_header": "header",
    "http_header": "header",
    **{k: "tls" for k in ("tls_subject_cn", "tls_subject_o", "tls_subject_ou", "tls_issuer_cn",
                          "tls_issuer_o")},
}  # fmt: skip
FAMILY_WORDS = {
    "title": ("title",),
    "body": ("html", "body"),
    "body_hash": ("body_hash", "html_hash"),
    "port": ("port",),
    "path": ("path", "url"),
    "favicon": ("favicon", "icon_hash"),
    "cert": ("fingerprint", "thumbprint"),
    "header": ("server", "header"),
    "tls": ("ssl", "tls", "cert"),
}


def _covers(expected: ExpectedTrait, clause_value: str) -> bool:
    clause = clause_value.lower()
    shown = expected.shown.lower()
    if expected.match == "contains" or expected.kind in _HEADER_KINDS:
        return _token_re(shown).search(clause) is not None
    return clause == shown or clause == expected.value.lower()


def _clause_values(clauses: Sequence[dict[str, Any]]) -> list[str]:
    """Every value of a rule's clauses; a set clause (`op: in`) gives each of its values."""
    out: list[str] = []
    for clause in clauses:
        if clause.get("values") is not None:
            out += [str(v) for v in clause["values"]]
        else:
            out.append(str(clause["value"]))
    return out


def _clause_families(
    rule: dict[str, Any], traits: Sequence[dict[str, Any]]
) -> list[tuple[str, str, str | None]]:
    """(family, value, role) of each clause value: the family from the trait the clause came
    from, the role from the clause's field (`ssl.cert.issuer.cn` is the issuer's; full text
    matches either)."""
    out: list[tuple[str, str, str | None]] = []
    uses = rule.get("uses") or []
    for index, clause in zip(uses, rule["clauses"], strict=False):
        kind = str(traits[index]["kind"]) if 0 <= index < len(traits) else ""
        family = FAMILY.get(kind, "")
        for value in _clause_values([clause]):
            out.append((family, value, _role(str(clause.get("field", "")))))
    return out


def _role(name: str) -> str | None:
    """The certificate role a trait kind or a field names: a subject value does not stand for
    an issuer's (T1.32.i, PentAGI: `ssl.cert.subject.cn:"PentAGI CA"` counted 0 where
    `issuer.cn` counted 238). None for a field that names no role (full text, Shodan `ssl`)."""
    if "issuer" in name:
        return "issuer"
    if "subject" in name:
        return "subject"
    return None


def _matches(expected: ExpectedTrait, family: str, value: str, role: str | None) -> bool:
    return (
        family == FAMILY.get(expected.kind)
        and (role is None or role == _role(expected.kind))
        and _covers(expected, value)
    )


def _needed(text: str, scored: Sequence[ExpectedTrait]) -> list[ExpectedTrait]:
    """The expected traits an analyst rule uses: its value as a whole token, and a field of the
    trait's family named in the rule."""
    low = text.lower()
    out: list[ExpectedTrait] = []
    seen: set[tuple[str, str]] = set()
    for e in scored:
        family = FAMILY.get(e.kind, "")
        key = (family, e.shown.lower())
        if key in seen or not _token_re(e.shown).search(low):
            continue
        if not any(word in low for word in FAMILY_WORDS.get(family, ())):
            continue
        seen.add(key)
        out.append(e)
    return out


def _found(expected: ExpectedTrait, traits: Sequence[dict[str, Any]]) -> bool:
    for trait in traits:
        if trait["kind"] != expected.kind:
            continue
        value = str(trait["value"]).lower()
        if expected.match == "contains" and expected.analyst_value:
            if expected.analyst_value.lower() in value:
                return True
        elif value == expected.value.lower():
            return True
    return False


def score(
    case: CodeCase, traits: Sequence[dict[str, Any]], rules: Sequence[dict[str, Any]]
) -> dict[str, Any]:
    """The case's scores from the kept traits and the generated rules (pure). `rules[*].uses`
    index `traits`, as `build_rules` gives them."""
    expected = case.expected_traits
    found = [_found(e, traits) for e in expected]
    scored = [e for e in expected if e.setting != "operator_example"]
    by_tool: dict[str, list[dict[str, Any]]] = {}
    for rule in rules:
        if rule.get("query"):
            by_tool.setdefault(rule["tool"], []).append(rule)
    rule_scores: list[dict[str, Any]] = []
    for tool, texts in sorted(case.analyst_rules.items()):
        for text in texts:
            if tool not in TOOLS or tool in REFERENCE_TOOLS:
                rule_scores.append({"tool": tool, "rule": text, "status": "reference"})
                continue
            needed = _needed(text, scored)
            if not needed:
                rule_scores.append({"tool": tool, "rule": text, "status": "unreachable"})
                continue
            best: tuple[int, str | None] = (0, None)
            for generated in by_tool.get(tool, []):
                pairs = _clause_families(generated, traits)
                covered = sum(
                    any(_matches(e, fam, v, role) for fam, v, role in pairs) for e in needed
                )
                if covered > best[0]:
                    best = (covered, generated["query"])
            status = "full" if best[0] == len(needed) else "partial" if best[0] else "none"
            rule_scores.append(
                {
                    "tool": tool,
                    "rule": text,
                    "needed": sorted(f"{FAMILY.get(e.kind)}:{e.shown}" for e in needed),
                    "covered": best[0],
                    "status": status,
                    "best": best[1],
                }
            )
    extra = sorted(
        {
            value
            for rule in rules
            if rule.get("query")
            for value in _clause_values(rule["clauses"])
            if not any(_covers(e, value) for e in expected)
        }
    )
    reachable = [r for r in rule_scores if r["status"] in ("full", "partial", "none")]
    return {
        "trait_recall": round(sum(found) / len(expected), 3),
        "traits": [
            {"kind": e.kind, "value": e.shown, "found": f}
            for e, f in zip(expected, found, strict=True)
        ],
        "rules": rule_scores,
        "rules_full": sum(r["status"] == "full" for r in reachable),
        "rules_scored": len(reachable),
        "extra_values": extra,
    }


# --- the run -----------------------------------------------------------------------------------


@dataclass
class CodeEvalResult:
    case_id: str
    status: str
    scores: dict[str, Any]
    files_read: int = 0
    llm_cost_usd: float = 0.0
    github_requests: int = 0
    replay_drift: list[int] = field(default_factory=list)
    replay_missing: list[str] = field(default_factory=list)
    flags: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "status": self.status,
            **self.scores,
            "files_read": self.files_read,
            "llm_cost_usd": round(self.llm_cost_usd, 6),
            "github_requests": self.github_requests,
            "replay_drift": len(self.replay_drift),
            "replay_missing": len(self.replay_missing),
            "dropped": self.flags.get("dropped", {}),
            "triage_examples": self.flags.get("triage_examples", 0),
        }


async def _noop_audit(_event: dict[str, Any]) -> None:
    return None


async def run_code_case(
    case: CodeCase,
    *,
    repo_root: Path,
    provider_factory: Callable[..., LLMProvider],
    transport: httpx.AsyncBaseTransport,
    token: str | None = None,
    budget: CodeAnalysisBudget | None = None,
    replay: bool = False,
) -> CodeEvalResult:
    """One production `code_analysis` run on `case`, scored. `transport` carries GitHub."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with httpx.AsyncClient(transport=transport) as http:
            github = (
                GitHubClient(token, http=http, min_interval_seconds=0.0, retry_base_delay=0.0)
                if replay
                else GitHubClient(token, http=http)
            )
            deps = EngineDeps(
                session_factory=factory,
                catalog_dir=repo_root / "catalog" / "transforms",
                sources={},
                noise=load_noise_filter(repo_root / "config" / "noise"),
                router=LLMRouter(
                    load_catalog(repo_root / "config" / "models.yaml"),
                    load_egress_policy(repo_root / "config" / "egress_policy.yaml"),
                    provider_factory,
                    _noop_audit,
                ),
                prompts=PromptLoader(repo_root / "prompts"),
                github=github,
            )
            async with factory() as session:
                row = Case(
                    id=uuid.uuid4(), title=f"eval {case.id}", tlp="CLEAR", tags=[], kind="framework"
                )
                session.add(row)
                await session.flush()
                run = await create_code_analysis_run(
                    session,
                    case_id=row.id,
                    url=case.repository.url,
                    ref=case.repository.commit,
                    budget=budget or CodeAnalysisBudget(),
                )
                await session.commit()
                run_id = run.id
            status = await execute_run(run_id, deps)
            async with factory() as session:
                analysis = await session.scalar(
                    select(CodeAnalysis).where(CodeAnalysis.run_id == run_id)
                )
        traits = list(analysis.traits or []) if analysis else []
        flags = dict(analysis.flags or {}) if analysis else {}
        rules = build_rules(_as_traits(traits), framework=_framework(case))["rules"]
        files_read = sum(1 for f in (analysis.files or []) if f.get("read")) if analysis else 0
        scores = score(case, traits, rules)
        scores["athar"] = athar_scores(case, traits)  # T2.25.d, E2: the Athar path in shadow
        return CodeEvalResult(
            case_id=case.id,
            status=status.value if isinstance(status, RunStatus) else str(status),
            scores=scores,
            files_read=files_read,
            llm_cost_usd=float(flags.get("llm_cost_usd", 0.0)),
            flags=flags,
        )
    finally:
        await engine.dispose()


async def replay_case(
    case: CodeCase,
    recording: CodeRecording,
    *,
    repo_root: Path,
    budget: CodeAnalysisBudget | None = None,
) -> CodeEvalResult:
    """The case run offline on its recording: GitHub answers and LLM answers, no network."""
    from tia.eval.llm import Replayer

    if not recording.replayable:
        raise ValueError(f"{case.id}: its licence keeps the files out of the recording")
    replayer = Replayer(recording.llm)
    transport = ReplayTransport(recording.github)
    result = await run_code_case(
        case,
        repo_root=repo_root,
        provider_factory=replayer.factory(),
        transport=transport,
        budget=budget,
        replay=True,
    )
    result.github_requests = transport.requests
    result.replay_drift = replayer.drift
    result.replay_missing = transport.missing
    return result


def athar_scores(case: CodeCase, traits: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """E2 (ADR-0016): the same traits through the Athar path (one family rule and its variants,
    built by code, converted per engine by TIA), scored like today's rules. Shadow only: a
    failure here is reported and never changes the case's own scores."""
    from datetime import UTC, datetime

    from tia.athar.evaluate import verify
    from tia.athar.produce import engine_rules, framework_rules

    try:
        produced = framework_rules(
            _as_traits(traits),
            framework=_framework(case),
            repository=case.repository.url,
            commit=case.repository.commit,
            tlp="clear",
            date=datetime.now(UTC).date().isoformat(),
        )
        rules = engine_rules(produced)
    except Exception as exc:  # shadow: never break the eval
        return {"error": type(exc).__name__, "rules_full": 0, "rules_scored": 0}
    scored = score(case, traits, rules)
    return {
        "public_reference": _public_reference(produced),
        "athar_rules": len(produced),
        "verified": sum(verify(p.rule).ok for p in produced),
        "rules_full": scored["rules_full"],
        "rules_scored": scored["rules_scored"],
        "rules": [
            {k: r.get(k) for k in ("tool", "rule", "status", "best")} for r in scored["rules"]
        ],
    }


def _public_reference(produced: Sequence[Any]) -> dict[str, Any]:
    """E5 (ADR-0016), reported, **never scored**: the conditions TIA's rules share with the
    public Athar rules of the same family (`eval/athar/rules/upstream-*`). Those rules were
    written from the same public repositories as the cases, so agreement shows convergence,
    not correctness; they are never fed to the pipeline."""
    from tia.athar.loader import load
    from tia.athar.profile import ATHAR_VERSION
    from tia.config.settings import REPO_ROOT

    def conditions(rule: Any) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for selection in rule.selections.values():
            for item in selection if isinstance(selection, list) else [selection]:
                if not isinstance(item, dict):
                    continue
                for key, value in item.items():
                    if key == "probe":
                        continue
                    for v in value if isinstance(value, list) else [value]:
                        out.add((key.split("|", 1)[0], str(v).lower()))
        return out

    if not produced:
        return {}
    family = produced[0].rule.identifies.get("family")
    root = REPO_ROOT / "eval" / "athar" / "rules" / f"upstream-{ATHAR_VERSION}"
    public: set[tuple[str, str]] = set()
    rules = 0
    for path in sorted(root.rglob("*.yml")):
        rule = load(path.read_text(encoding="utf-8"))
        if rule.identifies.get("family") == family:
            rules += 1
            public |= conditions(rule)
    ours: set[tuple[str, str]] = set()
    for item in produced:
        ours |= conditions(item.rule)
    return {
        "family": family,
        "public_rules": rules,
        "shared": len(ours & public),
        "tia_only": len(ours - public),
        "public_only": len(public - ours),
    }


def _framework(case: CodeCase) -> str:
    parts = case.repository.url.rstrip("/").split("/")
    return f"{parts[-2]}/{parts[-1]}"


def _as_traits(rows: Sequence[dict[str, Any]]) -> list[Any]:
    from tia.codeanalysis.extraction import Trait

    known = set(Trait.__dataclass_fields__)
    return [Trait(**{k: v for k, v in row.items() if k in known}) for row in rows]


def results_document(results: Sequence[CodeEvalResult], *, label: str, llm: str) -> dict[str, Any]:
    return {"label": label, "llm": llm, "results": [r.as_dict() for r in results]}


def table(results: Sequence[CodeEvalResult]) -> str:
    lines = [
        "case        status     recall  rules full  athar full  files  LLM $    GitHub  drift",
        "----------  ---------  ------  ----------  ----------  -----  -------  ------  -----",
    ]
    for r in results:
        s = r.scores
        a = s.get("athar") or {}
        lines.append(
            f"{r.case_id:<10}  {r.status:<9}  {s['trait_recall']:>6.2f}  "
            f"{s['rules_full']:>4}/{s['rules_scored']:<5}  "
            f"{a.get('rules_full', 0):>4}/{a.get('rules_scored', 0):<5}  {r.files_read:>5}  "
            f"{r.llm_cost_usd:>7.4f}  {r.github_requests:>6}  {len(r.replay_drift):>5}"
        )
    return "\n".join(lines)


def details(result: CodeEvalResult) -> str:
    s = result.scores
    out = [f"\n== {result.case_id}: {result.status}, trait recall {s['trait_recall']:.2f}"]
    for t in s["traits"]:
        out.append(f"  {'found ' if t['found'] else 'MISSED'} {t['kind']:<20} {t['value'][:70]}")
    for r in s["rules"]:
        best = f"  <- {r['best']}" if r.get("best") else ""
        out.append(f"  rule {r['tool']:<8} {r['status']:<11} {r['rule'][:80]}{best[:120]}")
    if s["extra_values"]:
        out.append(f"  values no analyst rule uses: {len(s['extra_values'])}")
    athar = s.get("athar") or {}
    if athar:
        out.append(
            f"  athar: {athar.get('athar_rules', 0)} rule(s), {athar.get('verified', 0)} pass "
            f"verify, analyst rules full "
            f"{athar.get('rules_full', 0)}/{athar.get('rules_scored', 0)}"
            + (f" (error {athar['error']})" if athar.get("error") else "")
        )
        ref = athar.get("public_reference") or {}
        if ref.get("public_rules"):
            out.append(
                f"  public Athar rules ({ref['family']}, reported only): {ref['public_rules']} "
                f"rule(s), {ref['shared']} condition(s) shared, {ref['tia_only']} TIA only, "
                f"{ref['public_only']} public only"
            )
    if result.replay_missing:
        out.append(f"  replay: {len(result.replay_missing)} request(s) not recorded")
    return "\n".join(out)


def compare_table(docs: Sequence[dict[str, Any]]) -> str:
    """Per case: runs, mean trait recall, mean share of analyst rules fully covered, mean cost."""
    by_case: dict[str, list[dict[str, Any]]] = {}
    for doc in docs:
        for result in doc.get("results", []):
            by_case.setdefault(str(result["case_id"]), []).append(result)
    lines = [
        "case        runs  recall  rules full  LLM $",
        "----------  ----  ------  ----------  ------",
    ]
    for case_id, runs in sorted(by_case.items()):
        recall = sum(float(r["trait_recall"]) for r in runs) / len(runs)
        full = sum(r["rules_full"] / r["rules_scored"] if r["rules_scored"] else 0.0 for r in runs)
        cost = sum(float(r["llm_cost_usd"]) for r in runs) / len(runs)
        share = full / len(runs)
        lines.append(f"{case_id:<10}  {len(runs):>4}  {recall:>6.2f}  {share:>10.0%}  {cost:>6.4f}")
    return "\n".join(lines)
