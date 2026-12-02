# ADR-0001: TIA architecture and Phase 0 implementation plan

- **Status:** proposed — HUMAN-REVIEW(HR-01) — **accepted 2026-10-29**
- **Date:** 2026-10-29
- **Deciders:** analyst (HR-01), coding agents

## Context

TIA is a local-first threat intelligence platform with two workflows: passive infrastructure hunting (Workflow A) and CrowdStrike NG-SIEM hunting (Workflow B). The product spec is `CODING_AGENT_PROMPT.md` (kept in the maintainers' repository). This ADR records how we implement Phase 0 (M0) and lists interface contracts to freeze under HR-02.

## Decision

### Deployment modes

TIA is **local-first** (quick to spin up on demand) and **server-capable** (always-on shared instance). Same Compose stack and images; behaviour is selected by configuration, not a forked codebase.

| Mode | Goal | Default in v0.1–v1.0 build | Port binding |
|------|------|----------------------------|--------------|
| **Local (analyst workstation)** | Ad-hoc hunts, maximum privacy on laptop | **Yes** — matches product spec default | `127.0.0.1` only |
| **Shared server** | Always-available UI/API for a team (VPN or internal network) | Supported in architecture; hardened profile in **M11 / post-v1** unless prioritised earlier | Internal NIC or loopback + reverse proxy; **not** open to the public Internet without a follow-up ADR |

**Local topology (default):**

- **Docker Compose**: `api`, `worker` (arq), `web`, `postgres`, `redis`, plus Phase 3 sidecars `safe-fetcher` and `doc-parser`.
- Published ports bind to **`127.0.0.1` only**.
- **CLI** (`tia`) shares the backend package and talks to the same API or runs headless jobs via the worker queue.

**Shared-server topology (agreed in principle; implement when you prioritise it):**

- Same services on a host VM or internal Kubernetes (Compose first; K8s only via future ADR if needed).
- **TLS** at a reverse proxy (nginx, Traefik, or org standard); app still avoids terminating TLS inside Python unless required.
- **Secrets**: Docker secrets / platform secret store (not OS keychain on the server); per-analyst keys may still be stored per-user once real accounts exist.
- **Auth**: v1 Jupyter-style token is **local-only**. Shared server requires a follow-up milestone: named users or SSO, MFA per org policy, rate limits, and audit of who ran which hunt (spec non-goal for v1 accounts — server mode triggers that work).
- **Network**: place behind corporate VPN or zero-trust access; optional IP allowlists; no exposure of Postgres/Redis ports outside the host.
- **Falcon / MCP**: falcon-mcp may run on the server (service account) or remain on analyst workstations with the server orchestrating jobs — tenant policy decides; document in runbooks.

Configuration sketch (no code dependency yet): `TIA_DEPLOYMENT=local|server`, `TIA_BIND_HOST`, `TIA_ALLOWED_HOSTS`, `TIA_PUBLIC_URL` for CSRF/cookies behind proxy.

### Process boundaries

| Service | Responsibility |
|---------|----------------|
| FastAPI `api` | REST + SSE, auth, case CRUD, orchestration entrypoints |
| arq `worker` | Long-running infra/hunt runs, resumable checkpoints |
| React `web` | Cases, graph, hunt workspace, settings |
| Postgres | Relational graph (entity/relationship), runs, audit, settings metadata |
| Redis | Job queue + response cache |
| Local blob volume | Content-addressed raw API responses (sha256 paths) |

We **do not** introduce Neo4j in v1; graph is entity/relationship tables unless a future ADR overrides.

### Backend layout

```
backend/tia/
  api/           # routers, deps, auth middleware
  cases/         # domain models + services (Phase 1+)
  audit/         # append-only audit writer
  config/        # settings loader, paths to repo config/
  llm/           # providers, router, egress (stubs → M2)
  trust/         # quarantine, digest, injection (stubs → M1)
  gateway/       # source clients, MCP, normalisers (stubs → M3)
  infra/         # transforms, engine (stubs → M4)
  hunt/          # intake, CQL (stubs → M7–M9)
  exporters/     # STIX, reports (stubs → M6/M10)
  contracts/     # Protocols + shared types (frozen at HR-02)
  db/            # SQLAlchemy models, session, Alembic
  logging/       # structured logging + secret redaction filter
  cli/           # Typer entry `tia`
```

Repo-root `config/`, `catalog/`, `prompts/`, `skills/`, `templates/` are loaded read-only at runtime (integrity hashing in M3b).

### Frontend layout

```
frontend/src/
  api/           # typed client + auth token exchange
  app/           # shell, routing
  cases/         # list/detail (Phase 1)
  graph/         # Cytoscape (Phase 1)
  hunt/          # Phase 3
  settings/      # keys, models, egress (Phase 1)
```

Stack: Vite, React 18, TypeScript, TanStack Query, Tailwind, shadcn/ui, DOMPurify for rendered markdown.

### Auth (v1)

- **Access token** → never served over HTTP (amended 2026-10-29: a public `GET /auth/token` route was removed because any local process could read it). Amended 2026-10-30: in Docker the token is **stable**, stored in `secrets/access_token` (created/rotated with `tia auth token|rotate`, ≥32 url-safe chars enforced), read from the read-only secrets mount and **no longer printed** to the logs. Ad-hoc/native runs keep the ephemeral console-printed token. Named local accounts are planned (T2.13).
- Exchange for HttpOnly `SameSite=Strict` session cookie; server-side expiry (`TIA_SESSION_TTL_SECONDS`, default 12 h), bounded session store, `POST /auth/logout` revokes.
- Failed logins rate-limited (5 per 60 s, global: single-user app).
- CSRF double-submit cookie for mutating requests, compared in constant time.
- **Host** allowlist: `localhost`, `127.0.0.1`; fails closed on a missing or malformed Host header.
- Frontend calls the API **same-origin** under `/api` (Vite proxy in dev, nginx in Docker): no CORS middleware.
- OpenAPI docs only when `TIA_DEBUG=true`, and behind the session.
- Security headers (CSP incl. `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`) on every response, errors included.

No user accounts/MFA in v1.

### LLM layer (Phase 0 → M2)

- Thin owned adapters (`anthropic`, `mistralai`); no LiteLLM without ADR.
- `config/models.yaml`, `config/egress_policy.yaml` — egress enforced in code with block-on-violation.
- Prompts only from `prompts/<task>/vN.md`.

### Tool gateway

All external REST and MCP responses: **client → normaliser → trust boundary → storage**. MCP is transport only.

### CI (T0.07)

GitHub Actions workflow: ruff, mypy strict, pytest, eslint, tsc, Semgrep, Bandit, pip-audit, pnpm audit, gitleaks, Trivy (when images exist), Syft SBOM. Actions pinned by SHA.

Pre-commit mirrors lint/typecheck locally.

## Contract list (detail in ADR-0002 at T0.11)

| Contract | Purpose |
|----------|---------|
| `LLMProvider` | Provider-agnostic completion + usage/cost |
| `SourceClient` | OSINT source fetch + quota/cache hooks |
| `Transform` | Catalog transform execution |
| `QueryRenderer` | Composite query → source-specific escaped string |
| `CompositeQuery` | Structured clauses, no raw string concat from LLM |
| `TypedFact` / `UntrustedText` / `StrRef` | Trust boundary types |
| `RunEvent` | SSE run stream (all event types §6.4.1) |
| `SkillStore` | consult_skill / search_skill |
| `Exporter` | STIX, reports, OpenCTI |
| `HuntExecutor` | NG-SIEM execution (MCP stub in M0) |

## Disagreements / clarifications vs spec

None at Phase 0. Any future deviation requires an ADR that explicitly contradicts the spec and user approval.

## Open verification items (Phase 0 spikes → ADR-0003)

- Shodan credit costs per endpoint — T0.14
- Validin API coverage — T0.14
- Claude/Mistral model IDs and structured output — T0.14
- falcon-mcp tool names — T3.01 (not blocking M0)

## Consequences

- Single Python package `tia` keeps CLI and API in sync for local CLI, local Compose, and server Compose.
- Strict mypy and contract modules make Phase 1 parallel work (M1/M2/M3) safe after HR-02.
- **Local** default keeps the quick-win threat surface small; analysts must still protect access tokens on shared laptops.
- **Server** mode adds operational wins (always on, shared cases) but requires TLS, network placement, and stronger auth before production use — tracked explicitly so we do not “accidentally” ship a token-on-the-internet deployment.

## Approval

Analyst approves via **HR-01** in `docs/HUMAN_REVIEW.md` before treating this ADR as accepted.
