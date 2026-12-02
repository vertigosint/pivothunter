# PivotHunter — rules for contributors and coding agents

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first, then the architecture decisions in
[`docs/adr/`](docs/adr/) and the threat model in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
These rules bind every change, whether a human or a coding agent writes it. The code base still
uses its codename `tia` (Python package, CLI, `TIA_*` settings).

## Working rules

1. **Verify, don't guess.** Every third-party endpoint, field, scope, query syntax and quota is
   checked against the provider's official documentation and a live call, and cited with its
   date in the module docstring or an ADR. Anything unverified is marked `TODO(verify): <link>`.
2. **No regressions.** Run the full checks below before opening a pull request. Never delete or
   weaken a test to make it pass; explain in the pull request when a test changes and why.
3. **Contracts are frozen** (`backend/tia/contracts/`, ADR-0002). Changing one needs an ADR.
4. **Security first.** When in doubt, choose the safer design and write the trade-off down.
5. **Untrusted data never steers the planner.** Text from a source reaches the LLM planner only
   through the token gate (ADR-0006, `tia.trust.tokens`): short screened tokens as quoted values
   inside the spotlighted DATA block, longer text withheld (pivot by reference only), injection
   suspects never. No query is ever built by concatenation, and no third-party or LLM text is
   ever rendered as HTML.
6. **No secrets** in code, fixtures, logs, prompts or commits. Keys live in `secrets/` (Docker)
   or the OS keychain; code reads them only through `tia.secrets.store.get_secret_store()`, and a
   new key name goes into `KNOWN_SECRETS`.
7. **Small, reviewable changes** with Conventional Commits; docs, ADRs and the threat model move
   with the code.
8. **Passive by default.** A pivot reads third-party data only. Anything that can reach adversary
   infrastructure (live DNS) is `opsec: active`: off unless `TIA_ACTIVE_TRANSFORMS=true`,
   analyst-only, never in the enrichment playbook, never offered to the planner.
9. **Spend nothing by accident.** Paid or quota sources count first (free probe), search within
   one page, respect the daily and monthly caps, and record every request.
10. **Professional product.** Clear errors, empty and loading states, accessible UI (WCAG 2.2 AA,
    keyboard), consistent naming.

## Checks (all green before a pull request; CI runs the same)

| Area | Command |
|---|---|
| Backend | `cd backend && uv sync --extra dev` then `uv run --extra dev pytest`, `uv run --extra dev ruff check .`, `uv run --extra dev ruff format --check .`, `uv run --extra dev mypy --strict tia`, `uv run --extra dev bandit -q -r tia -ll` |
| Frontend | `cd frontend && corepack pnpm install` then `corepack pnpm format:check`, `corepack pnpm lint`, `corepack pnpm build` (pnpm is pinned in `package.json`; never add a `package-lock.json`) |
| Stack | `docker compose up -d --build --wait`, then `TIA_SMOKE_USER=… TIA_SMOKE_PASSWORD=… uv run --no-project --with playwright python scripts/smoke/smoke.py` (local Chrome, free: no run, no credit, no LLM call) |
| Secrets | `docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:v8.30.1 git /repo --redact` |

## Conventions by area

**Graph vocabulary.** Entity and relationship types come only from
`backend/tia/graph/vocabulary.py`; never invent a type string. A new normaliser gets a case in
`tests/test_vocabulary.py`.

**Source clients** (`backend/tia/gateway/sources/<name>/client.py` + `normalise.py`; follow
`crtsh/` and `ripestat/`):
- validate the input with `tia.trust.facts` validators before any network call; pass parameters
  to httpx, never concatenate; endpoints come from an allowlist;
- stream responses under a byte cap; retry transient failures only (transport, 429, 5xx) with
  `with_retry(..., retry_on=is_transient_http_error)`; cache through `BaseSourceClient`;
- only validated values become entity values. Free text from a source goes under
  `attributes["untrusted"]`, clipped and screened (`is_injection_suspect`,
  `tia.trust.tokens.is_suspect`); a short server-chosen value may become a pivot token only
  through `tia.gateway.sources.pivot_tokens`;
- fixtures are a verbatim subset of a real response under `backend/tests/fixtures/`, plus
  hostile-input tests (injection strings, homoglyphs, oversized values, malformed rows).

**LLM providers** (`backend/tia/llm/`). Adapters implement the frozen `LLMProvider` contract.
Models, prices and fallback chains live in `config/models.yaml`; prompts in
`prompts/<task>/vN.md` (never inline, never edited once released: add a version). Every call goes
through `LLMRouter.complete(task, request, data_classes=..., ledger=...)`, declares the data
classes it carries (egress policy, `config/egress_policy.yaml`) and is charged to one cost
ledger. Structured output is validated with jsonschema and repaired at most twice. Provider
errors map to `tia.llm.errors` and never contain keys, prompts or model output.

**Transforms** (`catalog/transforms/*.yaml` + handlers). A transform is a strict YAML spec bound
to a source handler; handlers only build a `SourceQuery`. Every pivot runs through
`tia.engine.pivot.execute_pivot` (noise block, tags, fan-out aggregation). Every new transform
gets a row in `catalog/COVERAGE.md` (a test enforces it). Who the planner may use is the spec's
`planner` policy (`auto`, `approval`, `never`).

**Composite queries** (`tia/engine/query.py`, ADR-0006). Native syntax is parsed into typed
clauses, validated field by field and re-rendered: the string sent to a source is always the
canonical render. A new field needs a validator and a fuzz case in `tests/test_query.py`.

**Runs.** Status changes only through `transition()`; every step emits a `RunEvent` with
validated values, counts and plain-language messages, never raw source text; a run always ends
with `run_completed`. Graph writes go through `tia.graph.store.merge_output`.

**Scoring** (`tia/scoring/`). Link strength, credibility, clusters and confidence are pure
functions of typed graph facts and of `config/sources.yaml` + `config/scoring.yaml`, labelled as
indicative signals. LLM output never sets or changes a computed score.

**Assessments and reports.** The LLM judges a cluster from a numbered evidence pack (`E:n`);
`tia/assessment/validator.py` rejects any uncited claim or any indicator absent from the
evidence. Reports render in Jinja2's `ImmutableSandboxedEnvironment` with `StrictUndefined`, and
every third-party or LLM string passes through `md`, `defang` or `prose`.

**Athar rules** (`tia/athar/`, ADR-0016, ADR-0017). Rules are written by code, never by an LLM;
the converter lowers each condition through the source client's validators and names what an
engine cannot express. The tool proposes rules and counts them; it never runs a hunt by itself.

**Framework code analysis** (`tia/codeanalysis/`, ADR-0008). GitHub REST only, ref pinned to a
commit, nothing cloned, written to disk or executed; both LLM calls are quarantined (no tools,
no case data, enum or indexed answers); a trait is kept only when its value is verbatim at its
cited lines.

**Expertise packs.** Loaded only through `tia.skills.store.FileSkillStore`; a pack is served
only when it matches its lock (`skills/skills.lock.json`, `tia skills approve <pack>`). Imported
material lives in git-ignored `skills-local/` and is never committed.

**Benchmarks.** The eval engine (`tia/eval/`, `tia eval`) runs the real agent against a frozen
world. The project's own benchmark cases are kept private to avoid contaminating models and
packs; build yours from your own notes (`eval/infra/README.md`).
