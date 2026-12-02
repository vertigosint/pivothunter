# ADR-0005: Agent harness v2 on LangGraph, with specialist agents (T2.17)

- **Status:** accepted: the analyst approved it on 2026-11-04 ("Je valide", review queue #23 /
  **HR-24**). The eval baseline (T1.28) comes first, so v2 has a score to beat.
- **Date:** 2026-11-04
- **Analyst decisions (2026-11-04):** orchestration on LangGraph; one specialist agent per
  investigation step; a supervisor combined with a deterministic pipeline (decision 4);
  benchmark cases from the analyst's challenge notes (Mythic C2, Octopus C2, Volt Typhoon KV
  botnet, Lazarus/APT43 Kimsuky); specialists may read the raw analyst notes (decision 8).

## Context

An agent is a model plus a harness. The harness has five parts: tools, the loop, the context the
model sees, memory, and guardrails plus measurement. A review of TIA's harness on 2026-11-04 found:

| Part | Today | Gap |
|---|---|---|
| Tools | ~40 typed passive transforms, composite queries, quotas, noise filter | none blocking |
| Guardrails | spotlighted DATA, egress policy, cost ledger, veto/approval, deterministic scoring | none blocking |
| Persistence | `runs` state machine, checkpoints, pause/resume, SSE event log | none blocking |
| Loop | one structured LLM call per wave (`plan_wave`), plan-and-execute | the model cannot look anything up before it decides |
| Context | `infra-pivoting` + `source-shodan` SKILL.md bodies injected whole | the detailed references, the analyst notes and Pivot Atlas never reach the planner |
| Memory | in-run `AgentState`, the case graph, `_done_pairs` | nothing carries across cases |
| Measurement | none | no way to tell whether a change helps (T1.28 never started) |

The gaps are in the loop, context, memory and measurement. They are not in the tools or the
guardrails, and this ADR must keep those intact.

## Decisions

1. **Measure first.** Before the new engine exists, T1.28 builds `eval/infra/` and records a
   baseline for the current agent. Two kinds of cases come from the analyst's notes (HR-16: the
   analyst confirms the expected infrastructure):
   - *pivot cases* (seed IOC → expected infrastructure, scored by recall and precision):
     Lazarus/APT43 Kimsuky (`makeauth.biz`), Volt Typhoon KV botnet;
   - *hunt cases* (a fingerprint brief → a signature, scored by how many known servers it
     matches against how many it matches overall): Mythic C2 and Octopus C2, with RedGuard as an
     option.

   Infrastructure from 2023–2024 has rotated, so live sources no longer return the ground truth.
   CI therefore replays **recorded** source responses (offline mode). Live mode is a manual
   command and is reported separately.

2. **Orchestration on LangGraph, used as a library.**
   - Packages: `langgraph` (1.x; 1.2.19 on PyPI on 2026-11-04, `requires_python>=3.10`) and
     `langgraph-checkpoint-postgres` (3.2.0, 2026-10-14), pinned in `uv.lock`.
   - No LangGraph Platform/Server and no LangSmith: tracing is forced off
     (`LANGSMITH_TRACING=false`), so no telemetry leaves the stack.
     TODO(verify): https://docs.langchain.com/oss/python/langgraph/overview: the exact variable
     names and defaults. The T2.17.a spike checks them.
   - **No LangChain chat models.** Every LLM call still goes through
     `LLMRouter.complete(task, …, data_classes=…, ledger=…)`, so the egress policy, cost ledger,
     schema validation and prompt files stay exactly as they are. Graph nodes are our own async
     functions.
   - Supply chain: `langgraph` pulls in `langchain-core` (`>=1.4.7,<2`), `langgraph-checkpoint`,
     `langgraph-prebuilt` and `langgraph-sdk` as transitive dependencies. They are accepted,
     locked and covered by the existing dependency audit. We do not import `langgraph-prebuilt`
     agents, because our tool loop must enforce our own limits (decision 6).

3. **Specialist agents, one per step.** Each specialist has a short prompt (`prompts/<task>/vN.md`),
   its own read-only tools and its own skill index:

   | Node | Kind | Job |
   |---|---|---|
   | `enrich` | deterministic (existing playbook) | first-hop enrichment of the seeds, no LLM |
   | `pivot_agent` | LLM + tool loop | read the case, consult skills and notes, propose the next pivots with a hypothesis |
   | `execute` | deterministic | run approved pivots through `execute_pivot` (noise, quotas, approval gates unchanged) |
   | `hunt_agent` | LLM + tool loop | turn a confirmed cluster's fingerprints into `CompositeQuery` signatures, count-first, refine |
   | `assess` | LLM (existing T1.22) | cluster narratives with `E:n` citations, checked by `validator.py` |
   | `memory` | LLM, proposals only | propose "lessons" at the end of a run; the analyst approves them (decision 7) |

   Specialists never execute a pivot, write to the graph or change a score. They only propose
   typed actions, which the deterministic nodes carry out.

4. **Coordination: a deterministic graph, with an optional supervisor *inside* it.**
   - The graph's edges are fixed in code. It allows only `enrich → pivot ⇄ execute → hunt →
     assess → memory`, plus `hunt → pivot` (a signature found new servers) and `→ end`. Budgets,
     approvals and stop requests are checked on every edge, whatever chooses the next step.
   - Where an edge has several allowed targets, a router picks one. The default router is
     code: rules over typed state (pending approvals, new entities in the last wave, credits
     left, wave count).
   - **Optional supervisor** (`TIA_AGENT_SUPERVISOR=true`, off by default): an LLM router that
     picks one of the *allowed* targets. It sees typed state only (counts, coverage, budget
     left, never source text) and answers an enum schema. It cannot add an edge, skip an
     approval or raise a budget.
   - Both are combined like this: the code sets the rails, and the supervisor only chooses
     between allowed tracks. It is switched on by default only if the eval shows it beats the
     code router at equal cost (T2.17.g).

5. **Persistence and human-in-the-loop.**
   - LangGraph's Postgres checkpointer stores the graph state in its own schema (`langgraph`) of
     the same database, through `psycopg` (already a dev dependency, now a runtime one, next to
     `asyncpg` for SQLAlchemy).
   - The `runs` table stays the source of truth for run status. Every status change still goes
     through `transition()`, and every step still emits a `RunEvent`. **The API, SSE and UI
     contracts do not change.**
   - Approval gates become `interrupt()` calls. The existing steering endpoints still append
     `run_steering` rows (audit), then resume the graph with a `Command`. A pause becomes an
     interrupt, and a resume becomes a re-invoke with the run's thread id.
   - `recover_orphaned_runs` keeps its rule: no run is left in `running`.

6. **Tool loop with progressive disclosure.**
   - Read-only tools only: `search_skill` and `consult_skill` (already in `tia/skills/tools.py`),
     `entity_details` and `graph_neighbours` (typed fields only, no `untrusted` text),
     `transform_catalog` (what can run on a type, with its policy and cost).
   - Every tool result is spotlighted as DATA, like the digest today.
   - Bounds per turn: `max_tool_calls` (default 8), a worst-case budget check before each LLM
     call, and a hard stop that falls back to "no plan this wave".
   - Each core prompt stays short (target under 60 lines): protocol plus an index of the
     available knowledge. The pivot reflexes live in skills and are read when the artefact type
     shows up.

7. **Memory across cases ("lessons").**
   - At the end of a run, the `memory` node proposes short lessons, such as "this pivot was noise
     for X" or "this reflex found the cluster". They are written as drafts, never used until the
     analyst approves them. This is the same human gate as the skills: an agent never approves.
   - Approved lessons are served through `search_skill` like a pack, so they follow the same
     trust rules.
   - No raw source text, IOC or case data goes into a lesson. The validator rejects IPv4
     addresses, hashes and anything flagged by the injection detector, like `distill`.

8. **Analyst notes stay Mistral-only.** A turn in which `consult_skill` returned
   `analyst-notes` content declares the `analyst_methodology` data class, so the router
   restricts that call to Mistral (decision of 2026-11-04). A turn that consulted only other
   packs keeps the task's normal chain. Analyst decision 2026-11-04: specialists may read the
   raw notes (the alternative was distilled packs only).

9. **Strangler migration.**
   - The v2 engine runs behind `TIA_AGENT_ENGINE=langgraph`, with the current engine kept as the
     default.
   - The default switches only when the eval shows v2 at least matches v1 on every case at a cost
     within the budget (T2.17.g).
   - v1 is then removed in its own commit.

## Alternatives considered

- **Keep the in-house engine and add the loop, context and memory to it.** This is cheaper, adds
  no dependency, and closes the same gaps. It was set aside by the analyst, who prefers a
  standard orchestration layer now that several specialists are planned; a graph of nodes is
  easier to read and extend than hand-written control flow.
- **A free LLM supervisor** (no fixed edges). Rejected: injected data could steer the
  investigation, cost is unpredictable, and it is harder to test.
- **LangGraph prebuilt ReAct agents / LangChain models.** Rejected: they bypass `LLMRouter`, and
  with it the egress policy and the cost ledger.

## Consequences

- New runtime dependencies (decision 2), recorded in the threat model's supply-chain section.
- The threat model gains three rows: the tool loop (bounded, read-only), the supervisor (typed
  state only, enum output) and the lessons (analyst-gated).
- Two engines coexist until T2.17.g, so the tests cover both.
- `docs/STATE.md` and `AGENTS.md` (Runs section) are updated when v2 becomes the default.

## Spike results (T2.17.a, 2026-11-05, Mistral Vibe)

Timeboxed spike, run against a throwaway `postgres:16-alpine` on 127.0.0.1:5433 (script kept in
the session scratchpad, not committed; the repo keeps `tests/test_agent_harness.py`, which
re-runs the Postgres case when `TIA_SPIKE_POSTGRES_DSN` is set). Facts, all verified live:

1. **Versions (PyPI JSON, 2026-11-05):** `langgraph` 1.2.20, `langgraph-checkpoint-postgres`
   3.2.0, transitive `langgraph-checkpoint` 4.3.1, `langgraph-prebuilt` 1.1.1, `langgraph-sdk`
   0.4.13, `langchain-core` 1.7.6. All MIT. Added to `pyproject.toml` (`langgraph>=1.2.20`,
   `langgraph-checkpoint-postgres>=3.2.0`) and locked in `uv.lock`.
2. **Own schema:** `AsyncPostgresSaver` 3.2.0 has no `schema_name` parameter; its `setup()`
   creates unqualified tables (`checkpoints`, `checkpoint_blobs`, `checkpoint_writes`,
   `checkpoint_migrations`), so the own schema is set with the connection's search path:
   `postgresql://…?options=-csearch_path%3Dlanggraph` after `CREATE SCHEMA langgraph`.
   Verified: `information_schema.tables` shows the four tables in `langgraph` only, none in
   `public`. The app's tables stay in `public`, untouched.
3. **Durability:** after a full reconnect (`aget_tuple` on a new saver), the thread's checkpoint
   is readable with the final channel values — pause/resume state is durable. `alist` returns
   the thread's checkpoints (5 in the spike).
4. **interrupt()/Command mapping (decision 5):** a node calling
   `interrupt({"question": …})` pauses the run with `__interrupt__` in the result;
   `await app.ainvoke(Command(resume=True), cfg)` resumes and completes (`step: executed`);
   `Command(resume=False)` maps to a veto (`step: vetoed`). This maps 1:1 onto the steering
   endpoints: `approve` → `Command(resume=<payload>)`, `veto` → `Command(resume=False)`,
   `pause` → stop streaming and keep the checkpoint, `resume` → re-invoke with the run's
   thread id.
5. **LangSmith tracing provably off:** `langsmith` 0.14.17 is installed only because
   `langchain-core` requires it (`pip show langsmith` → Required-by: langchain-core); being
   installed does not enable tracing. Tracing activates only when
   `LANGCHAIN_TRACING_V2`/`LANGSMITH_TRACING_V2` (or `…_TRACING`) equals `"true"`
   (`langsmith/utils.py::tracing_is_enabled`, `langchain_core/tracers/context.py`); the
   `langgraph` package itself contains no tracing env var. Spike proof: with no
   `LANGCHAIN_*`/`LANGSMITH_*` var set, `tracing_is_enabled()` is `False`, and a full graph run
   under a `socket.connect` guard attempted **no** outbound connection. Belt and braces: the
   stack pins `LANGCHAIN_TRACING_V2=false` and `LANGSMITH_TRACING=false` in
   `docker-compose.yml`'s `backend-env`.
6. **Dependency audit (licenses from package metadata, 2026-11-05):** new runtime packages —
   `langgraph` 1.2.20 (MIT), `langgraph-checkpoint-postgres` 3.2.0 (MIT), `langgraph-checkpoint`
   4.3.1 (MIT), `langgraph-prebuilt` 1.1.1 (MIT), `langgraph-sdk` 0.4.13 (MIT), `langchain-core`
   1.7.6 (MIT), `langsmith` 0.14.17 (MIT, runtime-only via langchain-core, unused when tracing is
   off), `psycopg` 3.3.6 + `psycopg-pool` 3.3.3 (LGPL-3.0-only; already a dev dependency as
   `psycopg[binary]`), `orjson` 3.13.0 (MPL-2.0/Apache-2.0/MIT), `ormsgpack` 1.13.0 (Apache-2.0),
   `xxhash` 4.0.2 (BSD-2), plus already-present `pydantic`, `httpx`, `websockets`, `tenacity`,
   `requests`. No GPL, no AGPL, no network-facing server component (no LangGraph
   Platform/Server — `langgraph-sdk`'s websockets client is never instantiated by us).
   `uv run --extra dev pip-audit` is part of CI (T0.07).
7. **Platform note (host dev on Windows only):** psycopg's async API refuses the default
   ProactorEventLoop on Windows and needs a `SelectorEventLoop` — the test module sets
   `WindowsSelectorEventLoopPolicy` on win32. The stack runs in Linux containers (epoll), so
   this never applies in production.

Conclusion: decision 2's assumptions hold; T2.17.b can build the read-only tools and the bounded
loop on `langgraph` 1.2.20 with the Postgres checkpointer in schema `langgraph`, tracing off.
Open TODO(verify) from decision 2 is closed: the tracing variables are
`LANGCHAIN_TRACING_V2` / `LANGSMITH_TRACING_V2` (docs:
https://docs.langchain.com/oss/python/langgraph/overview, https://langchain-ai.github.io/langsmith/), default off.

## T2.17.b implementation notes (2026-11-05, Mistral Vibe)

Decision 6 landed as `backend/tia/engine/agent_tools.py`:

- **Tools** (`AGENT_TOOLS`, sent as `LLMRequest.tools`): `consult_skill` / `search_skill`
  (reused from `tia/skills/tools.py`, T1.15) plus `entity_details`, `graph_neighbours`,
  `transform_catalog`. Arguments are strict Pydantic models (`extra="forbid"`), validated
  before anything touches the DB, the store or the catalog; unknown tools and bad arguments
  come back as error text, never exceptions.
- **Read-only and typed:** executors only query. `entity_details` / `graph_neighbours` strip
  `attributes["untrusted"]` (and edge attributes) — the LLM sees type, value, tags, stats,
  sources, never free text a scanned server chose. `transform_catalog` never lists
  `opsec: active` transforms and reports `available`, cost and `planner_policy` per transform.
- **Bounded loop** (`run_tool_loop`): every LLM call goes through
  `router.complete(task, …, data_classes=…, ledger=…)`; before each call the worst-case price
  of the task's whole chain (`catalog.price(...).worst_case(estimate_tokens(...), max_tokens)`)
  is checked against the ledger; at most `max_tool_calls` (default 8) per turn; every tool
  result is spotlighted as DATA (`spotlight_untrusted`, 20 kB cap) before re-entering the
  prompt; `analyst_methodology` is declared on every call after the first tool read of the
  `analyst-notes` pack (egress: Mistral only). A hard stop (budget or tool limit) returns
  `stopped` and the caller falls back to "no plan this wave".
- Tests: `tests/test_agent_tools.py` (10) — tool specs, untrusted stripping, cross-case
  refusal, neighbours/catalog outputs, notes flag, loop execution + spotlight, max-tool-calls
  and budget hard stops, `analyst_methodology` in the audited data classes.

## T2.17.c implementation notes (2026-11-06, Claude Code)

The graph is `backend/tia/engine/agent_graph.py`: `enrich → pivot_agent ⇄ execute → end`, behind
`TIA_AGENT_ENGINE=langgraph` (default `v1`). `tia/engine/agent.py` was split so both engines call
the same `AgentSession` steps (checkpoint, veto window, enrichment, digest, step execution,
events). Every test of `test_agent.py` and `test_steering.py` now runs on both engines.

**Two departures from decision 5, for the analyst to confirm (review queue #30):**

- **Approvals are not `interrupt()` calls.** They stay the T1.20 polling gate inside `execute`.
  LangGraph re-runs a node from its start on resume, and `pivot_planned` is emitted before the
  gate, so an interrupt there would duplicate events. It would also move the run to `paused`
  during an approval, which changes what the UI shows, and decision 5 forbids that ("the API,
  SSE and UI contracts do not change"). The two clauses conflict; the contract clause won.
- **A pause is `RunPaused` raised out of the graph, not `interrupt()`.** This is the mapping the
  T2.17.a spike recorded ("pause → stop streaming and keep the checkpoint, resume → re-invoke").
  Each node checks the analyst's controls before any side effect, so re-running it is safe.

**Behaviour that differs from v1, on purpose:**

- *Resume.* `execute` runs one step per node, so a resume continues the wave and pays for no new
  plan; a finished step is never replayed. If the analyst gave guidance during the pause (hint,
  pin, exclusion: `SteeringState.guidance()`), the kept plan is out of date and the wave is
  planned again, as v1 always does.
- *`skill_consulted`* fires when the agent reads a pack through a tool, not once at the start.
- *Tool limit.* Decision 6's hard stop is kept, with one call in front of it (`final_answer`): at
  the limit the model is told to answer now, and no tool runs in that call. Asking for a tool
  again meets the hard stop. The tools stay declared because the history holds tool calls.

**Graph state** holds control flow only: wave, validated steps left, cursor, outcome lines, and a
hash of the guidance. No digest, prompt or source text. Steps carry the planner's `rationale`,
which is also in the run events. A thread is deleted when its run ends. Threads of runs closed
elsewhere (Stop on a paused run, deleted case, killed worker) are purged the next time a v2 run
opens the saver, so a thread can outlive its run until then.

**Fixes to T2.17.b, found while wiring it (none was reachable before this task):**

- The tools bypassed the token gate: `entity_details` and `graph_neighbours` returned raw values,
  including uncleared or suspect tokens and free-text types. They now share `public_value` with
  the digest, and `entity_details` attributes are an allowlist.
- The tools needed UUIDs, which the digest never shows. They take digest references, and see only
  the digest's entities (`ToolContext.refs`), so hidden noise stays out of reach.
- `consult_skill` / `search_skill` could read `skills-local/`, which must never reach an LLM. Only
  the repo's `skills/` is readable now, and the refusal is the same as for an unknown pack.
- One answer with parallel tool calls could pass `max_tool_calls`.
- The budget check priced the whole chain's most expensive model, so a turn stopped although the
  router would have served it from its cheaper fallback (`fits_budget`).

**Runtime dependency.** `psycopg[binary]` moved from the dev extra to the runtime dependencies:
the image has no libpq, so T2.17.a's plain `psycopg` could not load in the stack (found by the
live check; the SQLite test suite cannot see it). LangGraph stays off the v1 path: the graph
module is imported only when the flag is on.

**Verified live (2026-11-06):**

- Mistral Large 4 accepts `tools` and `response_format` together: a tool turn, then a
  schema-valid answer.
- The Postgres saver in schema `langgraph`, against a throwaway `postgres:16-alpine`
  (`tests/test_agent_graph.py`, `TIA_SPIKE_POSTGRES_DSN`), and in the stack.
- Two full runs on the stack (`example.com`, 2 waves, 0 Shodan credit, $0.054 for the second):
  tool reads, a pause mid-wave, a resume with no new planner call, a reasoned stop, no thread
  left. Claude could not be tested (no API credit): tool use with structured output on Sonnet
  is covered only by the adapter's contract tests. TODO(verify): one live turn once credit
  exists, https://docs.claude.com/en/docs/build-with-claude/structured-outputs

**Still open for T2.17.g:** the eval runner has no engine switch and no recording of tool turns,
and the pre-run estimate (`estimate()`) still prices one `pivot_planning` call per wave while a
v2 wave makes several (about $0.025 per wave live).

## T2.17.d implementation notes (2026-11-06, Claude Code)

`hunt_agent` is `backend/tia/engine/hunt.py` plus a node in `agent_graph.py`:
`pivot_agent → hunt_agent ⇄ execute → end`, and `hunt → pivot` when a round adds a host. It exists
only on the LangGraph engine; v1 does not hunt.

- **Counts run in `execute`, not as a tool.** The hunt tool loop stays read-only (decision 6) and
  the agent only proposes (decision 3). A signature is `search: false` (free count, nothing added
  to the graph) or `search: true` (count, then one credit if at most `AGENT_QUERY_LIMIT` hosts
  match). So a signature passes the veto window, the exclusions and the credit budget like any
  planned query. With no credit left, a search stays a free count.
- **"Confirmed" means `confidence >= MIN_CONFIDENCE` (`moderate`), from `tia.scoring`.** The LLM has
  no say in it. Replays of the eval worlds show what this implies: `kimsuky-makeauth` reaches
  `moderate`, while `synthetic-jarm-cluster` (3 hosts sharing a certificate, one source) stays
  `low` and is not hunted. Review queue #31 asks the analyst to confirm the floor.
- **A hunt round is a wave.** `max_waves` bounds pivots and hunts together, so a run never exceeds
  what the analyst confirmed. A run that spends all its waves pivoting does not hunt: the default
  budget (3 waves) leaves little room, 5 or more is better for a hunt.
- **The brief** is built from the wave's digest (same references, same `public_value` gate), and
  replaces the digest in the prompt. Fingerprints are the cluster's own and those one link away,
  because a JARM on many hosts rarely gets a strong link. Noise and excluded ones are left out.
- **Facets are typed only.** `HUNT_FACETS` asks for `http.headers_hash`, `http.html_hash`,
  `ssl.jarm`, `port`, `asn`, each with a validator; text facets (org, certificate names) are not
  requested. Live 2026-11-06 on `http.favicon.hash:-859291042`: 71 hosts, all five facets returned
  (values as strings, `asn` in lower case). This closes the ADR-0006 `TODO(verify)` for
  `http.headers_hash` and `http.html_hash`.
- **A signature must use a fingerprint of the brief**, by reference or by its exact value (tokens:
  reference only). That anchors the hits in the graph and keeps a hunt on its cluster. The first
  live run wrote the value, was refused three times and lost the round: the exact value now
  counts, and this refusal gets the repair turn.
- **Token gate fix, both engines.** A withheld token used by reference (`filter:@E12`) came back
  in clear through the query echoed in the outcome line (next prompt, outside the DATA block)
  and in `pivot_planned`. `_public_query` now shows `filter:<text withheld>` there and in the
  audit; the source still gets the value, and provenance keeps the real query.

Live check 2026-11-06, Mistral Large 4 and real Shodan counts, on a throwaway database with a
cluster built from the public Mythic fingerprints (`MIN_CONFIDENCE` lowered for the check, 0
credit, $0.13 for the whole run): the schema and tools were accepted, the agent read the syntax
sheet, tried three signatures, then refined on the facets. That last round is the refused one
above; the fix is covered by tests, not by a second live run. Not checked live: the `hunt → pivot`
edge and a paid search (tests only), Claude (no credit).

Hunt eval cases (Mythic, Octopus) wait for T2.17.g, which gives the eval its engine switch.

## T2.17.e implementation notes (2026-11-06, Claude Code)

The graph is now `pivot_agent ⇄ execute → hunt_agent ⇄ execute → assess → end`, with `router`
between them. Decision 4 is `backend/tia/engine/agent_router.py`; `assess` is a node in
`agent_graph.py` over the T1.22 writing loop.

- **`router` is a node, not a conditional edge.** Nodes only say what happened (`point`). A pause
  or a paid supervisor call in an edge function would re-run the node before it, and so replay a
  step. It reads the analyst's controls first, like every node.
- **Rails.** `RAILS` holds the allowed targets per point; `allowed_targets` closes those the wave
  count or the case rule out. A pivot never goes straight to `assess`: `hunt_agent` stays on the
  path, as a pass-through when there is nothing to hunt.
- **Code router, two new rules** (*(ANALYST TUNING)* in `agent_router.py`, review queue #32). A
  confirmed cluster gets the last wave even if the pivots would go on, so a run of 3 waves hunts
  instead of spending them all on pivots. A pivot wave that added nothing moves on to the hunt.
  The analyst sees why in `wave_started` (`route`, and in the message). The T2.17.d `hunt → pivot`
  rule moved here unchanged.
- **Supervisor** (`TIA_AGENT_SUPERVISOR=true`, off). Asked only when two targets or more are open.
  `RouteFacts` has one text field, `point`, from our own table. Its answer is an enum of the open
  targets, checked again after the schema. Any failure leaves the code router's choice: a router
  must not stop a run. `assess` is reachable from a hunt wave, so it can end a run early; the stop
  reason says so. Task `agent_supervisor`, class `case_metadata`, small models only.
- **`assess`** runs at the end of any run that was not stopped or paused, on the run's own ledger,
  for clusters at `AGENT_MIN_CONFIDENCE` (`moderate`) or above, at most `AGENT_MAX_CLUSTERS` (3),
  with no accepted assessment yet. The rest stays one click away in the clusters panel. With no
  budget left, or if the writer fails, it reports a `pivot_skipped` and the run still completes:
  the investigation is done and nothing is lost, so a pause would only block the run. A resume
  does not pay again for a draft its own run had rejected. v1 does not assess.
- **Contracts unchanged.** `wave_started` gains `phase: assess` and `route`; `run_completed` gains
  `assessment` (nested, because a top-level `assessed` means an assessment run).

**Fixes found on the way:**

- *Token gate, evidence pack (since T2.18).* `build_pack` withheld free-text types only, so pivot
  tokens reached `cluster_assessment` whatever their `token_check`, suspect ones included. Harmless
  to the graph (the writer has no tools, and the validator checks its text), but rule 5 forbids it
  and this task makes the call automatic. It now uses the digest's gate.
- *Stop paths recorded no guidance.* A pause at `router` after a stop compared the steering hash
  with an empty value and planned the wave again. Found by a test.
- `stop_reason` is now part of `agent_state`, so a pause before `assess` does not lose it.

Live check 2026-11-06, Mistral and real Shodan counts on a throwaway database, public Mythic
fingerprints, both floors lowered, supervisor on, 0 credit, $0.135 for the whole run:

- `the last wave added nothing` sent the run to the hunt after wave 1.
- The supervisor answered in the enum on Mistral Small ($0.00007 a call) after Haiku's quota error.
  It kept the hunt once, then chose `assess` with waves left, after a signature matched no known
  host. That is a judgement, not a rule: T2.17.g measures whether it helps.
- The literal-value fix of T2.17.d held: `ssl.jarm:<value>` signatures were accepted, and the count
  went from 62 hosts to 0 as `net:` and the certificate were added (both invented for the check, so 0 is expected).
- A signature with the certificate's SHA-256 in `ssl.cert.fingerprint` (SHA-1 only) was refused and
  repaired: one extra turn, ~$0.05. The brief could show the SHA-1 instead; left for T2.17.g.
- `assess` wrote one assessment the validator accepted, $0.028.

Also checked: `tests/test_agent_graph.py` on a throwaway Postgres; on the stack, the worker reads
both flags and loads the prompt (no run, $0). Not checked live: `hunt → pivot` and a paid search
(tests only), Claude (no credit), a pause during `assess` on the stack.

## T2.17.f implementation notes (2026-11-06, Claude Code)

Decision 7 is `backend/tia/engine/memory.py` (proposing), `backend/tia/skills/lessons.py` (serving),
`backend/tia/api/routes/lesson_routes.py` and **Lessons** in the UI (the gate). The graph ends
`assess → memory → end`. `TIA_AGENT_MEMORY=false` turns it off; v1 has no memory.

- **The model never reads the case.** `build_stats` turns the run's events into typed rows: catalog
  ids, vocabulary types, counts, Shodan field names. No value, no hypothesis, no reason text: a
  skip reason is matched to a fixed word (`SKIP_KINDS`), never copied. Decision 7 asked a validator
  to catch indicators; starving the model of them is the stronger control, and the validator
  stays as the second layer.
- **Validator, like `distill`.** A lesson must cite existing rows, name only catalog transforms, and
  pass `check_text`. It may not hold an IPv4, IPv6, hash, domain, URL, defanged form, ASN, long
  number or any value of this case. Catalog ids and Shodan fields look like domains, so they are
  taken out first. A refusal goes in the events as our own text and never echoes the model.
- **Drafts live in Postgres, not in `skills/`.** A worker cannot write the repo, and a lesson is not
  for git. So `lessons` is a virtual pack: `consult_skill` and `search_skill` reach it under that
  name when something is approved, its result is spotlighted like any tool result, and the skill
  index gains one line. It does not exist for the agent otherwise. Prompts did not change.
- **Stronger than the skill lock.** The store serves a pack whether or not its hash is approved
  (known gap, threat model). A lesson is served only with `status = approved`, and a withdrawal
  applies from the next agent turn.
- **The gate takes an admin account.** A lesson steers the agent on every case, so `require_admin`,
  CSRF and audit, and no agent tool reaches those routes. The Lessons screen shows the rows of the
  run each lesson cites. There is no edit: reject and let a later run propose it again.
- **A run does not always ask:** fewer than `MIN_STEPS` planned pivots, or `MAX_PENDING` drafts
  waiting, means no call. So unreviewed drafts stop the spending. A failure skips and completes,
  like `assess`.
- **No case link.** `run_id` has no foreign key and the case id sits in `attributes`: a lesson
  outlives its case, since it is meant to hold on another one.

Live check 2026-11-06 (Mistral Large 4):

- A full run on a throwaway database ended with `Lessons not proposed (LLMOutputError)`: the run
  still completed, as designed. Five direct calls then showed the likely cause (the run's own
  message was not kept): `output truncated at max_tokens=6000` on two of them, because the model
  reasons first. The ceiling is now 12000. Two
  more calls passed (5.7k and 7.9k tokens, $0.026 and $0.035), and all four lessons they proposed
  passed the validator with no value in them.
- On the stack: migration `0006_lessons` on Postgres, then draft → approve → served → withdraw →
  not served through the real API with a throwaway admin, 401 unsigned, 403 without CSRF.
- Not checked: a full live run after the ceiling fix (the two direct calls replace it), the
  Lessons screen in a browser (it builds, lint is clean), a lesson actually read by a live agent
  (tests only), Claude (no credit).

**Found, not fixed: truncated calls are not charged.** `LLMOutputError` on `finish_reason: length`
is raised after the provider billed the call, and `ledger.charge` runs only on success, so the
run's budget misses that spend (about $0.025 per call here). It affects every task, and it needs a
change in the provider contract, so it is left for its own task.

## T2.17.g1 implementation notes (2026-11-07, Claude Code)

T2.17.g is split: g1 is the free preparation, g2 the paid sweeps and the decision, g3 the switch and
the removal of v1. Nothing here changes the engines.

- **`tia eval run --engine --supervisor`** builds the same `EngineDeps` production does, with memory
  off and no checkpointer (the graph state stays in memory).
- **Recordings** keep tool turns as tool calls, and references now move in tool arguments and in
  native queries (`@E3`), which v1 replays also missed. Each setup has its own recordings, so the
  CI gate still replays the v1 ones.
- **`tia eval compare`** prints the reading of "v2 >= v1 at budget": mean recall per case at least
  v1's, no run over the case budget, at least `MIN_RUNS` runs of each. It is a reading, not a
  decision. A case with too few runs fails rather than passes.
- **The benchmark barely reaches the v2 agents.** The world has one source, and `moderate` then needs
  two strong pivot families. On the v1 recordings only `kimsuky-makeauth` gets there. So results
  now show hunt rounds, assessments and the best confidence, and `synthetic-hunt-signature` adds one
  case built to reach the hunt. No live model has run it yet.
- **Mythic and Octopus stay out.** Their notes hold Censys rules and IP lists, not Shodan
  fingerprints per host. Building them would mean guessing values (review queue #34).
- **Checked and wrong:** `assess` does report its spending (`assessment/service.py`), so the eval's
  cost was not understated, as first suspected. A test now pins it.

Nothing paid ran: 0 LLM call, 0 credit. The real comparison is T2.17.g2.

## T2.17.g2 results (2026-11-08, Claude Code)

Three live sweeps per setup on the 7 cases, Mistral Large 4 (no Claude credit), with the analyst's
ceiling of 8 EUR counted as $8.00. Spent $7.31, truncated calls included at their worst case.
Mean recall per case (min-max when the runs differ), from `tia eval compare t217g`:

| Case | v1 | v2 | v2 + supervisor |
|---|---|---|---|
| hostile-banner-tokens | 1.00 | 1.00 | 1.00 |
| kimsuky-makeauth | 0.00 | 0.00 | 0.00 |
| pikabot-jarm-ports | 0.00 | 0.00 | 0.00 |
| synthetic-hunt-signature | 0.78 (0.33-1.00) | 0.78 (0.33-1.00) | 1.00 |
| synthetic-jarm-cluster | 1.00 | 1.00 | 1.00 |
| tradertraitor-mkcert-roofdeck | 0.03 (0.00-0.08) | 0.00 | 0.00 |
| volt-typhoon-kv-proxy | 0.50 | 0.50 | 0.33 (0.00-0.50) |
| **LLM spend, 21 runs** | **$1.93** | **$2.88** | **$2.50** |

- **Recall is the same.** Five cases score alike on every run. The TraderTraitor gap is one host
  in one v1 run. Volt Typhoon's gap is one supervisor run that stopped after one wave and no
  step. The strict reading (`RECALL_MARGIN = 0`) therefore says "does not hold" for both v2
  setups. With three runs, a gap of one host is within run-to-run noise, so this is for the
  analyst to read, not a result.
- **v2 costs about 50 % more** ($0.137 against $0.092 per run). The hunt and the assessment ran
  on the three cases that reach `moderate` (Kimsuky, TraderTraitor, the synthetic hunt case), and
  found nothing v1 had not.
- **What fails is the same in both engines.** Pikabot (0/43) and TraderTraitor (0/12) need one
  decisive pivot, the Pikabot port set or a native `ssl.cert.issuer.cn` query. Neither engine
  writes it. Kimsuky stays at 0 as in the v1 baseline. The gain lies in what the planner knows and
  can express, not in the engine.
- **The supervisor** costs less than v2 alone ($2.50 against $2.88), because it ends runs sooner.
  Once that cost recall (Volt Typhoon). It found every host of the synthetic hunt case in all
  three runs.
- **Two runs ended `paused`** (one v1, one v2): every model of the chain failed (a truncated
  Mistral answer), and `AgentSession.planner_errors` pauses the run so that the analyst can resume
  it. This is by design and the same in both engines. The eval scores the graph at that point.

Measurement fixes made during the sweeps: truncated calls are priced into the tally
(`Recorder(unbilled=)`), `--max-spend` caps a sweep, and budget events are merged. Before that last
fix, `t217g-v2-r1` scored 0 waves and 0 credits on the three assessed cases. Its recall and cost
are right.

The replay of the v2 recordings reproduces each live run's recall, hunts and waves, with prompt
drift on most calls and assessments counted 0 instead of 1. Not investigated.

Decision (T2.17.g3) is the analyst's: review queue #37.

## Hunt brief fixes (T2.19.b, 2026-11-08)

A free replay of the v2 TraderTraitor recording showed every hunt signature refused. On its repair
turn the model wrote the right one, `ssl.cert.issuer.cn:"<cleared CN>"`, four times. The prompt
allows a fingerprint "by reference or by its exact value", but `build_brief` only matched values
of non-token types, so a cleared token copied from the digest was refused as "not a fingerprint
of the brief".

- A token whose value the brief shows (cleared: `public_value` is not `<text withheld>`) now
  matches by value. A withheld token still needs its reference: its value never reached the
  model.
- A certificate known by its SHA-256 alone is no longer offered `ssl.cert.fingerprint`, which
  takes the SHA-1. Two of the refused signatures had put the SHA-256 there.

## Decision after T2.17.g2 (2026-11-10, analyst)

- **v1 stays the default engine** ("restons sur v1 pour l'instant"). v2 is kept, not removed, behind
  `TIA_AGENT_ENGINE=langgraph`; T2.17.g3 is dropped for now and can be reopened if a later eval
  shows v2 ahead at budget.
- **Supervisor stays off.** Asked whether it helps: the g2 sweeps showed no recall gain, and on
  TraderTraitor it ended the hunt with 0 of 3 credits spent (T2.19.c). It runs on v2 only.
- `RECALL_MARGIN` stays 0.
- Review items #30–#33 (v2-only tuning) are parked until v2 is reconsidered.

