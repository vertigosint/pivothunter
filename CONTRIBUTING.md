# Contributing to PivotHunter

Thanks for helping. PivotHunter is a security tool that reads attacker-controlled data and drives an
LLM agent, so the bar is correctness and safety first, features second.

## Before you start

- **Bugs:** open an issue with the steps, what you expected and what happened. Never paste a
  real case's indicators, a key or a report you are not allowed to share; reproduce with
  documentation values (RFC 5737 / 3849 addresses, `example.com`) when you can.
- **Vulnerabilities:** never in a public issue; follow [`SECURITY.md`](SECURITY.md).
- **Features:** open an issue first for anything that adds a source, changes what the planner
  reads, changes a scoring rule or touches the trust boundary. Those need an
  [ADR](docs/adr/) before code.

## Development setup

```bash
# backend (Python 3.12, uv)
cd backend && uv sync --extra dev
uv run --extra dev pytest
# frontend (Node 24, pnpm through corepack)
cd frontend && corepack pnpm install && corepack pnpm dev    # http://127.0.0.1:5173, proxies /api
# local Postgres and Redis for the backend outside Docker
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis
```

## The rules every change follows

[`AGENTS.md`](AGENTS.md) holds the binding rules (also read by coding agents). The short
version:

1. **Verify, don't guess.** Cite the official documentation and a live check, with its date, for
   every endpoint, field, query syntax and quota; mark anything unverified `TODO(verify)`.
2. **Untrusted text stays data.** Source text goes under `attributes["untrusted"]`, screened and
   clipped; it reaches a prompt only through the token gate and is never rendered as HTML.
   Queries are typed clauses, never concatenated strings.
3. **No secrets** in code, fixtures, logs or prompts; fixtures are verbatim subsets of real
   responses with documentation values, plus hostile-input tests.
4. **Passive by default and budget-aware:** count before search, respect caps, record every
   paid call; anything that can reach adversary infrastructure is `opsec: active`.
5. **No regressions:** never delete or weaken a test to make it pass.

## Checks (CI runs the same)

```bash
cd backend
uv run --extra dev pytest
uv run --extra dev ruff check . && uv run --extra dev ruff format --check .
uv run --extra dev mypy --strict tia
uv run --extra dev bandit -q -r tia -ll
cd ../frontend
corepack pnpm format:check && corepack pnpm lint && corepack pnpm build
```

## Pull requests

- One topic per pull request, with [Conventional Commits](https://www.conventionalcommits.org)
  (`feat(sources): …`, `fix(engine): …`).
- Say what changed for the analyst, how you tested it (and whether a paid call was made), and
  which docs, ADRs or threat-model lines moved with it.
- A new transform gets a row in `catalog/COVERAGE.md`; a new prompt is a new version file
  (`prompts/<task>/vN.md`), never an edit of a released one; a change to a pack needs its lock
  updated (`uv run tia skills approve <pack>`) in the same pull request.
- Agent changes (prompts, digest, planner rules) come with the benchmark you ran them on and its
  numbers over several live runs, not one ([`eval/README.md`](eval/README.md)).

By contributing you agree that your contribution is licensed under the Apache License 2.0, and
you follow the [code of conduct](CODE_OF_CONDUCT.md).
