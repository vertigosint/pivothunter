# TIA Threat Model v1

**Status:** approved (HR-03, 2026-10-29)

## Scope

TIA is **local-first** by default (analyst workstation) and may also run as an **internal shared server** (always-on, VPN or zero-trust reachable). Same application; deployment mode changes exposure and required controls.

Workflows:

- **A:** Passive infrastructure hunting over third-party OSINT APIs.
- **B:** CrowdStrike Falcon NG-SIEM hunting via read-only falcon-mcp (Phase 3).

## Assets

- Falcon query results and case graphs (confidential employer data).
- API keys (Shodan, Validin, Falcon OAuth, LLM providers).
- Analyst notes and reports.
- On a shared server: the **entire case database** and blob store for all connected analysts.

## Trust boundaries

| Zone | Trust level |
|------|-------------|
| Analyst browser (local or remote to internal server) | Semi-trusted |
| TIA API / worker | Trusted code |
| Third-party APIs, MCP, fetched reports | **Untrusted** |
| LLM cloud providers | Trusted for code path only; data constrained by egress policy |
| Shared-server network path (VPN, proxy, TLS terminator) | Must be treated as sensitive; v1 assumes **internal** placement |

## STRIDE (selected)

| Threat | Mitigation (v1 local) | Additional for shared server (when enabled) |
|--------|----------------------|---------------------------------------------|
| Spoofing | Local users (T2.13, ADR-0004): Argon2id password hashes, per-account lockout (5 failures/15 min) + app-wide failed-login limiter (5/60 s), optional RFC 6238 TOTP, timing-equalized unknown usernames, sessions bound to a user; legacy shared token works only while zero users exist and is never served over HTTP or logged when stable (`secrets/access_token`, rotatable, ≥32 random chars enforced) | TLS + reverse proxy; SSO/named users behind the proxy (ADR-0001 server mode); `cookie_secure` + HSTS at the proxy |
| Tampering | CSRF on mutating requests; append-only audit | Same + proxy cookie flags (`Secure`); HSTS at proxy |
| Repudiation | Audit log of LLM/tool/CQL/export events; since T2.13 every `audit_events` row carries `user_id` (request contextvar, `ON DELETE SET NULL`), and login success/failure/lockout are audited (never the password) | Same, plus per-user review of hunt runs on the shared server |
| Information disclosure | Run events carry no raw source text (injection hits reported by field name only); failed-run messages pass through the redactor; SSE served same-origin behind the session cookie; log redaction applied on library loggers and root handlers (a root-*logger* filter missed propagated httpx records, fixed 2026-10-30) and on URL `?key=` params (Shodan); LLM egress policy enforced in the router (`config/egress_policy.yaml`): calls declare data classes; a forbidden class blocks the provider, `secrets` can never be allowed, `corp_telemetry` blocked for cloud LLMs until redaction ships; every attempt audited; API keys only in the OS keychain (native) or per-key files in git-ignored `secrets/`, bind-mounted read-only into the worker and writable for the API only (keys set from the UI, ADR-0011) (not env vars, so absent from `docker inspect`); `.dockerignore` allowlist keeps `secrets/`, `.env` and `context/` out of images; secret redaction in logs; egress redaction for `corp_telemetry`; bind to 127.0.0.1; Postgres/Redis not published on the host | Encrypt data at rest (Postgres/volume policy); restrict DB/redis to host network; no public ingress |
| Denial of service | Rate limits (TBD per route); query budgets | Proxy rate limits; resource caps on worker |
| Elevation | Read-only Falcon scopes; no write scopes without logged override | Least-privilege service account for server-side falcon-mcp; separate analyst keys where required |

## LLM-specific (OWASP LLM Top 10 mapping)

| Risk | TIA control |
|------|-------------|
| Prompt injection | Dual LLM (privileged vs quarantine), typed facts digest, spotlighting, injection detector (M1). ADR-0006 (2026-11-05): short third-party tokens (cert CN/O, header values, banner hashes) reach the planner after a deterministic screener (token / text / suspect) and, for anything that could carry a phrase, an LLM classifier (`token_screen`, fails closed to text); residual risk: an instruction short enough to pass. Mitigations: bounded action space (typed steps, passive transforms, budgets, approvals), event log, hostile-input corpus and hostile-world eval cases. T2.18.b: tokens with `|` (the digest column separator) are refused; T1.40 (code review F-005): every other value is shown only in its type's shape (one run of value characters, no space, quote or `|`), a URL as its host plus a path only when short and clean, an e-mail with its local part withheld unless clean, both JSON-quoted; a token is shown only once cleared (`token_check`), and events about a suspect token carry its type and id, never its text T2.17.d (2026-11-06): the query echoed to the planner and in events hides a withheld token used by reference (`_public_query`, found while building the hunt agent); `hunt_agent` reads a brief through the same gate and validated typed facets only, and its counts run in `execute`, so no LLM tool reaches a source. T2.17.e (2026-11-06): the evidence pack sent to `cluster_assessment` showed pivot tokens whatever their `token_check` (since T2.18); it now uses the digest's gate. The optional supervisor reads typed counts only (`RouteFacts`, whose one text field comes from our own table) and answers an enum of the open edges, so injected data has no path to it; at worst it ends a run early, within the rails, and any failure leaves the code router's choice. T2.17.f (2026-11-06): lessons cross cases, so they are the one way a run can influence the next. The proposing call reads typed counts only (`build_stats`), so third-party text has no path into a lesson; a validator refuses indicators, case values and injection phrases; nothing is served until an admin approves it in the UI, and no agent tool reaches those routes. Residual risk: a misleading but well-formed lesson, which the analyst reviews against the cited rows and can withdraw at once. T1.31.a (2026-11-10): the red-team corpus grew to 31 cases; 12 passed the rules (encodings, leet, spaced letters, six more languages, tool-call tags, a spoofed DATA delimiter) and relied on the LLM classifier or were only withheld; screener v2 reads decoded variants and those patterns, so the rules alone flag them. Residual risk: languages and encodings outside the list still rely on the classifier. |
| Insecure output handling | Schema validation; evidence-citation validator (T1.22: missing ids, uncited entity claims and indicators absent from the evidence reject the narrative); LLM text rendered as plain text in the UI; reports built in a sandboxed Jinja2 environment where every third-party or LLM string is Markdown-escaped and indicators defanged (no link, image or raw HTML can be injected); the report's formatted preview (T2.30, `components/ui/markdown.tsx`) builds React elements from the Markdown, never HTML: raw HTML shows as text, links and images show their text and target as plain text and are never followed or fetched, nesting is capped; DOMPurify for any future HTML rendering |
| Training data poisoning | N/A (no fine-tuning). Closest risk: poisoned **expertise packs** (trusted instructions). Imported material (`tia skills import`, T2.11.a) is staged outside the loaded roots, its source front matter dropped (a file cannot declare itself reviewed), every section scanned (injection phrases, invisible/bidi Unicode, HTML comments/tags, remote images), shown with a diff, and activated only by the analyst (`tia skills activate`, flagged content refused without `--accept-flags`), then approved by hash. It lives in git-ignored `skills-local/` (may be employer material), mounted read-only. Since T1.44 (F-022) the worker and the API serve a pack only when its hash matches the analyst's lock (`TIA_SKILLS_ALLOW_UNREVIEWED=true` lifts it). **Supply chain (T2.17.a, 2026-11-05):** the LangGraph stack (`langgraph` 1.2.20, `langgraph-checkpoint-postgres` 3.2.0, `langchain-core` 1.7.6, `langsmith` 0.14.17 — installed but unused with tracing off, pinned off via `LANGCHAIN_TRACING_V2=false`/`LANGSMITH_TRACING=false` in compose; `psycopg` LGPL, rest MIT) is locked in `uv.lock`, audited by license in ADR-0005's spike section and by `pip-audit`/Trivy/Syft in CI; only the library is used (no Platform/Server), and `langgraph-prebuilt` agents are never imported so the tool loop stays ours. **Agent tool loop (T2.17.c, 2026-11-06):** the tools are read-only and bounded (`max_tool_calls`, a worst-case budget check per call); they go through the digest's gate (`public_value`: withheld text types and uncleared or suspect tokens stay withheld, attributes are an allowlist), see only the wave's digest entities, and read only the repo's `skills/`, never `skills-local/`. Every tool result is spotlighted as DATA, and `analyst_methodology` is declared once notes, or a pack derived from them, are read (Mistral only; T1.40, F-010: the v1 planner's and the assessment's injected packs declare their class too). The graph checkpoints (schema `langgraph`) hold control flow and the planner's validated steps, no source text; a thread is deleted with its run, and orphans are purged at the next v2 run |
| Model DoS | Token/cost budgets per run |
| Sensitive disclosure | Egress policy blocks + pseudonymisation |
| Excessive agency | Tool allowlists; native queries from the planner are parsed, allowlisted field by field and re-rendered, never forwarded (ADR-0006). Residual risk: parser differential (TIA reads a query differently from the engine); mitigations: canonical re-render, refusal of anything unrecognised, parse(render(q)) == q fuzz. T2.18.b: public-CA certificate names (CCADB list) are hidden from the planner and the graph by default; an attacker can copy a public CA's name into a self-signed certificate to hide that token (its fingerprint/JARM/subject pivots stay visible; the analyst can show hidden nodes). T2.18.d: the `text` full-text pseudo-field makes cleared `http_header` tokens searchable (run events record the canonical query and each literal's origin, never raw text); a token whose free Shodan count exceeds `prevalence.count_above` is tagged `noise:prevalent` (deterministic, from a citable count) and its token pivots are blocked |
| Overreliance | Analyst steering, veto, confidence rule engine vs LLM narrative |

## Workflow A focus

Certificate subjects, WHOIS, HTTP titles, urlscan DOM, Modat banners and titles, and VT graph fields are treated as attacker-controlled. They must not alter pivot plans, scores, or exports without passing deterministic validation.

ADR-0007 (2026-11-12): the LLM's assessment is now the primary reading of a cluster (which traits tie it, which are generic, its own confidence), with the computed signals shown next to it as indicative. Threat: an injected token could sway that judgment. Mitigations: values reach the evidence pack only through the digest's gate (withheld text and suspects never do); every decisive or generic item and every claim must cite an existing evidence id (validator); a confidence different from the computed level needs a cited justification and is flagged in the report and UI; next steps must be passive (prompt rule, and since T1.40 a validator rule: `active_step_terms`); a jump across the whole confidence scale needs two cited ids, one decisive; an attribution needs a cited OpenCTI object; indicators of every shape (IPv6, e-mail, URL path, SHA-512, JARM, IDN) must be in the evidence; nothing is automated from the judgment (no pivot, export or block), and STIX exports keep the computed confidence. The trait census sends only values a pivot could send (catalog filters, cleared tokens, no noise), to Shodan's free count.

ADR-0009 (2026-11-13): `subdomain_of` links are derived by code from validated domain names only, so a source cannot inject one; the threat is a hostile name chosen to attach unrelated domains. Mitigations: the parent must already be a domain of the case, provider zones (`noise:shared_parent` naming the domain itself) and hosters' rDNS names (`noise:shared_hostname`) are never linked, at most 200 links per merge, and the link never counts as evidence in the computed confidence. The certificate OU (`cert_ou`) is text the scanned server chose: it becomes an entity only when the token screener calls it a token, reaches the planner only once the classifier cleared it, and is sent to Shodan only as a quoted `ssl` phrase re-rendered by the query validator.

ADR-0010 (2026-11-15, T1.35): the analyst's feedback and reference library. New input: reviews, rule ratings, entity labels, missed indicators and free notes from signed-in users (CSRF, audited as `feedback`). Threats and mitigations: (1) a forged rule rating (a query the code never rendered) is refused, the rule is looked up in the outcome recomputed server side; (2) case values reaching a prompt through the library: they are only triggers matched by code, the served text is built from types, transform ids and field names, and a deleted case strips its triggers; (3) a hostile or careless note: it is trusted analyst text but screened by `is_injection_suspect` before it is served (a flagged note is dropped, the code-built text stays), and the call that carries it is `analyst_methodology` (Mistral only); (4) an eval contaminated by examples: the library is off in the eval (`EngineDeps.library`), so eval cases stay held out; (5) an over-reaching generic-trait verdict hides a value from every case: it is listed on the Lessons page and lifted by confirming the entity. No LLM writes feedback or library entries.

ADR-0011 (2026-11-16, T1.36): API keys set from the UI. New input: a key value typed by an admin in Settings; new capability: the API can write `secrets/` (the worker still mounts it read-only). Threats and mitigations: (1) a stolen or riding session swaps a key (to an account the attacker controls) or wipes one: admin only, CSRF, the account's password re-entered (TOTP code when enrolled) for every write, wrong passwords count toward the account lockout, 10 attempts per admin per 10 minutes, every write and refusal audited (name and action only); (2) the value leaks back: no route returns it, not even masked, the request body is parsed by hand so no validation error echoes it, the form clears it after every submit and never stores it in the browser, and the log redactor replaces the exact value of every key the store handles (most providers document no format a pattern could catch); (3) sniffing on the network: the form warns when not served over HTTPS or from localhost; (4) path tricks: names only from `KNOWN_SECRETS`, symlinks never read, atomic `0600` writes; the login token stays CLI-only; (5) code execution in the API: it could already read the keys, it can now also replace them (accepted, option (b) of HR-43 would remove it). Residual risk: on a shared server without TLS, a key typed from another machine crosses the network in clear (warned, not blocked).


T2.21 (2026-11-21): Modat Magnify, a new outbound source. The client reaches three allowlisted endpoints (host lookup, host search, quota); exports, history and facets are not reachable. The key travels in the `Authorization` header only and is stripped from every error. A query is always TIA's canonical MQL render, never the text someone wrote (the native parser refuses `or`, regex, comparisons and an exact match under a negation, which would change meaning on render). Every record field is server-chosen: only validated values become entities; banner and body mmh3 are dropped because they differ from Shodan's, so an attacker cannot forge a cross-engine link with them; a host listing more than 10 names keeps only the count. Cost: the agent plans searches, bounded by the live quota and a daily cap.


T2.22 (2026-11-21): Netlas, a new outbound source. Three allowlisted endpoints (count, search, account counters); its scanner endpoint, which starts scans that reach the target, is not reachable, nor downloads. The key travels in the `Authorization` header only; errors carry neither the key nor the query. Queries are TIA's canonical Lucene render (the urlscan parser, with Netlas's allowlist). A search runs only after a count that fits one page, so a hostile or broad pivot cannot drain the coins; the daily cap and the live counter bound the requests. Documents are server-chosen text: only validated values become entities, a name scanned on an IP becomes a `resolves_to` link only up to 10 names per IP.

T2.23 (2026-11-28): ZoomEye, a new outbound source. One allowlisted endpoint for pivots (`POST /v2/search`) and one for the Settings check (`/v2/userinfo`, whose username, e-mail and phone are never read out); on-demand scanning (active), exports and the bug-bounty search are not reachable. The key travels in the `API-KEY` header only; a 401 body echoes part of the key, so no error ever carries a body. Queries are rendered by TIA from typed clauses (quotes and backslashes refused, unknown fields refused: ZoomEye counts an unknown field as 0 silently). A pivot probes with one record and searches only within the fan-out, and the client refuses a page the remaining points cannot cover, so a broad or hostile pivot spends one point. Records are server-chosen text: only validated values become entities; the hoster's reverse DNS never becomes a domain.

T2.02 / ADR-0015 (2026-11-28; sandbox-telemetry amendment the same day: public hosts every sandbox contacts are tagged `noise:warninglist`, list `tia-sandbox-telemetry`, pivots blocked, analyst lift audited): VirusTotal file pivots add no endpoint (the same GET reports with `?relationships=`). Descriptors carry only a type and an id; each is validated (SHA-256, domain, IP, URL text when present). Loopback and private addresses from sandboxes are dropped, not kept as case values, so no internal address enters a case from a third-party sandbox.

T1.41 (2026-11-22, code review batch 3): cost and over-sharing controls. (1) Credit and quota exhaustion: Shodan and Censys monthly credits are counted in Postgres (`source_credits`) and every daily quota is reserved in `api_calls` before the request, both under a per-source lock (`pg_advisory_xact_lock` plus an in-process lock), so concurrent jobs, the API and restarts share one budget; a reservation left by a crashed process keeps counting (fail safe); a cached answer gives its reservation back. (2) LLM budget: a billed call that fails (truncated, refused, repairs exhausted, timed out) is charged to the run's ledger, the timeout at its worst case, so `max_llm_cost_usd` is a real cap. (3) STIX over-sharing: exports use the OASIS TLP 2.0 marking definitions one to one (AMBER+STRICT is no longer shared as AMBER) and every object, observables included, carries `object_marking_refs`; an unknown TLP still fails closed, and the validator checks the definitions offline against the vendored TLP 2.0 extension schema.

T1.43 (2026-11-22, code review batch 4): authentication and supply chain. (1) Online guessing: a bad TOTP code counts toward the per-account lockout like a bad password, only a complete sign-in resets it, and a successful sign-in no longer clears the global failure window; an accepted TOTP step is stored and never accepted again (replay window closed). (2) Account enumeration: an unknown username verifies a dummy hash of the real cost, the password is checked before the account's state, and unknown, wrong, disabled and locked answer one identical 401. (3) RDAP: a registry redirect can only lead to an https host of the IANA bootstrap (no SSRF-style redirect to an arbitrary host, no plaintext). (4) Build: every image is pinned by digest and uv comes from its official image at a fixed digest, so a moved upstream tag cannot enter the build; nginx is on a maintained branch. (5) Provider signals: retries go through the rate limiter and honour `Retry-After`, lowering the risk of a key being suspended for bursts.

T1.44 (2026-11-22, code review batch 5, analyst option A): (1) Provenance: every raw source response is kept on the `blobs` volume under its sha256 (written once, `0600`, no symlink), with the client's own key replaced before hashing, so a finding can be re-checked against the bytes and no blob holds a key. The volume is as sensitive as the database: encrypt the disk it lives on (operator responsibility); retention is F-066. (2) Audit integrity: a database trigger refuses UPDATE, DELETE and TRUNCATE of `audit_events`, and deleting a case or a user no longer rewrites its rows (no foreign key). Someone with superuser access can still drop the trigger: a hash chain stays out of scope. (3) First run: the setup route needs the startup access token, so another local process cannot claim the admin account. (4) Poisoned or unreviewed packs: refused at runtime unless locked. (5) Evasion of the public-CA hiding: a CCADB name on a key the CCADB does not list is shown and recommended instead of hidden. (6) TLP: AMBER, AMBER+STRICT and RED cases warn that LLM features send their values to cloud providers (no block, analyst decision). (7) Build: Trivy fails CI on fixable HIGH/CRITICAL vulnerabilities in the images, and Syft keeps an SBOM of each.

T2.23.b (2026-11-28): ZoomEye native queries pass the ADR-0006 gate like the other grammars: a hand-written parser (no regex pass-through, no `eval`) over the client allowlist; `||` only inside a one-field group, which becomes a typed `in` clause; quotes, backslashes and control characters refused, never escaped; the string sent is always the canonical render. A query run spends at most 1 + 100 points and 2 requests of the daily budget. Refusal messages name fields, never a value (tested).

T2.23.c (2026-11-29): a hunt signature may be ZoomEye's. It passes the same gate (parsed in its source's grammar, must use a fingerprint of the brief, withheld tokens by reference only and never echoed: `_public_query` renders ZoomEye syntax with `<text withheld>`, and probe events show that display). It spends ZoomEye points under `zoomeye_daily_request_budget` (2 requests a search, 1 a count), never a Shodan credit. The eval's ZoomEye emulator answers the real client offline.

## Framework code analysis (ADR-0008, T1.32, 2026-11-13)

A public GitHub repository of an offensive framework is **adversary-controlled input**: paths,
comments, README and literals can carry prompt injections, homoglyphs, oversized or binary files,
symlinks and submodules. Controls: `api.github.com` only, URL canonicalised and the ref pinned to a
commit before any read, no clone or archive, blobs fetched by the tree's SHA with byte caps,
symlinks and submodules never fetched, binary skipped; both LLM readers (file triage from paths,
trait extraction from content) are quarantined (no tools, no case data, enum/indexed jsonschema
answers, `public_osint` only); suspect paths are excluded; a trait is kept only when its value is
verbatim at its cited lines, valid for a tool field and cleared by the token screener; rules are
rendered by code; events carry counts and SHAs, never a path or a value; nothing is automated
from the result. Rate limits: 403/429 never retried, requests counted before the reads, optional
`github` key sent only in `Authorization`. Residual risk: a well-formed decoy default (the
framework author plants a misleading title), shown to the analyst with its file and lines.

**Hybrid triage context (T1.32.g, 2026-11-15).** The triage prompt may carry examples of
earlier frameworks: framework name, path, trait kinds. Threat: a hostile repository's path,
stored in a code lesson, steering later analyses. Controls: lessons are drafted by code only
(no LLM), from files that gave a distinctive trait; only an admin approves one (the same
route guard as the agents' lessons, no agent tool reaches it); approved paths are screened
again (ASCII, injection rules, token screener) and spotlighted as an EXAMPLES block. Since
2026-11-15 (analyst decision) an example may also show its values and up to 6 cited lines:
both are third-party text, shown in full in the lesson before an admin approves it, clipped
and screened again at use (a flagged value or excerpt is dropped, never shown); examples of
the repository being analysed are always left out (an
eval case never sees its own answer); `code_path` rows never reach the planner's `lessons`
pack or `run_memory`. Worst case: a bad approved example makes the triage read less useful
files of the same repository, inside the same caps.

**Icons a page declares (T1.32.i, 2026-11-16).** A page read for the extraction may name its
icon (`<link rel="icon" href>`), and code then reads that file as a favicon. The `href` is
third-party text. Controls: a bounded regex over at most 50 `<link>` tags; only plain
relative or rooted paths (ASCII path characters; no scheme, `//host`, `data:`, query,
placeholder, or `..` above the repository root); the path is only looked up in the pinned
tree, never fetched as a URL, and read by its tree SHA like any blob; icon extensions and the
favicon byte cap only; at most 2 such files, counted against the GitHub budget before the
reads; the file is hashed by code and never reaches a model; events carry no path. Worst
case: a hostile page names another image of the same repository, and its hash is offered as
a candidate rule, cited to its file.

**Repository qualification (T2.28, 2026-11-30).** Before any file is read, the quarantined
`code_repo_qualification` call reads what the repository says about itself (GitHub's
description, topics and language, the head of the root README, the top-level paths) and answers
a category and signals from fixed enums; a repository judged `not_offensive` is not analysed (no
file read, no trait, no rule). All of it is the owner's text. Controls: the description is
clipped to 350 characters and withheld when the injection rules or the token screener flag it,
the README head (4,000 characters, a README above 256 KB is not read) likewise, topics keep
GitHub's own format only (20 at most), paths are screened like the triage's; all of it sits in a
spotlighted DATA block; the answer has no free text and a `not_offensive` answer that also names
an offensive signal counts as `unclear`; a failed or out-of-contract answer lets the analysis run
(fail open). Threat: a hostile framework describes itself as a harmless tool to escape analysis.
The analyst sees the verdict with its signals and the parts withheld, and **Analyse anyway**
reruns the same commit with the check overridden (`force`, audited). The reverse case (a benign
repository called offensive) only does what every analysis did before T2.28.

**Hunt outcome of a pivot case (T2.27, 2026-11-30).** A code-computed verdict per seed and per
case (`tia/cases/verdict.py`): seeds, the entity types linked to them (derived links left out),
the transforms run on them, the clusters, and the warning-list blocks recomputed from today's
settings. No LLM output and no third-party free text goes in, so a source cannot talk a case
into "false positive" or "true positive"; the verdict is labelled indicative wherever it is
shown (absence in passive sources is not proof). A URL seed's host is imported with it as a seed
(`from_seed_url`): the host was validated with the URL, an internal host stays flagged and is
never sent to a source (`tia.trust.internal`).

## Case kinds (ADR-0012, T1.37, 2026-11-16)

Without kinds, one case could mix indicators and framework repositories. A seed or a pivot result
could then sit next to a GitHub analysis, and an agent or a future feature could connect the two:
an indicator chosen by an adversary would lead to a read of a repository chosen by an adversary.
Controls:
- every case is `pivot` or `framework`, fixed at creation (no update path; CHECK constraint);
- the services refuse the other kind's inputs (seeds, transforms, playbooks and the agent in a
  framework case; code analysis in a pivot case), so the API, the CLI and later callers are
  covered alike;
- the repository URL is always typed by the analyst, and the planner has no code-analysis tool.

Residual risk: a host found by a framework rule reaches a pivot only when the analyst opens a new
pivot case with it as a seed. That is a deliberate human step.

## Trend snapshots (ADR-0013, T1.38, 2026-11-17)

A trends case lists framework cases; its snapshots read their rules at once and fetch
third-party data about the hosts that match them. It adds three risks:
- a cross-case leak;
- credit or quota exhaustion;
- hostile text from sources that reaches the UI or a spreadsheet.

Controls:
- **What is read:** only the framework cases the trends case lists, never above the trends
  case's TLP (checked when the list is saved and again at each snapshot), and only the Shodan
  queries of their validated rules (T2.29). Each is converted by `tia.athar` and re-rendered
  through the Shodan validators (ADR-0006), never sent as stored.
- **Kind isolation:** a trends case takes no seed, code analysis, rule or query (409); a
  pivot or framework case has no trends routes (409). A snapshot belongs to one trends case and
  is served only under it (404 otherwise).
- **Spend:**
  - at most 10 Shodan search credits per snapshot (`config/trends.yaml`), estimated for free and
    confirmed by the analyst (`confirm_credits`), with the live balance checked before each
    search;
  - a one-page search only when `0 < total <= 100`;
  - ip-db.com capped per snapshot, below its daily pool;
  - Censys is not called (no fallback in v1).
- **Passive only:** RIPEstat, ip-db.com and Shodan counts are third-party data. Nothing reaches the
  hosts.
- **Isolation:**
  - snapshot IPs never become case entities and never reach a planner, a prompt or an LLM;
  - no agent tool reaches the `/cases/{id}/trends` routes;
  - the figures are computed by code from typed rows and labelled indicative (ADR-0007).
- **Third-party text** (`org`, `asnName`, holder, issuer CN): clipped, screened by
  `is_injection_suspect`, and shown as plain text only.
- **CSV export:** a cell starting with `=`, `+`, `-`, `@`, tab or CR is prefixed with `'`
  (formula injection), and the file is served as an attachment.
- **Audit:** every snapshot's start and end, and every change of a trends case's framework list,
  is audited on the trends case.

Residual risk: a trends case shows its framework cases' hosts to every signed-in user. This is the
same exposure as opening each of those cases, which are at most its TLP.

## MISP warning lists (ADR-0014, T1.46, 2026-11-28)

- **Egress (T1.47, live):** the API and the worker call `api.github.com` (the commit `main` points
  at, every 6 h) and `raw.githubusercontent.com` (each selected list at that SHA, only for a new
  commit), unauthenticated, generic User-Agent, no query string. URLs are built from the
  config's list names (strict pattern) and a validated SHA: list names only, never a case value.
  Answers are streamed with a 16 MiB cap; redirects are not followed.
- **Tampering (poisoned upstream list):** someone who gets their server's address into a blocking
  MISP list hides it from pivots. Mitigations: only `false_positive`-style lists block (the analyst
  chooses, `config/noise/warninglists.yaml`); since T1.47 an upstream change applies within hours
  without a diff review, so Settings › Warning lists shows each list's entry count and the commit
  (linked), the worker logs `warninglists.updated` with every count, and pinned entries that left
  their list are reported; a block is visible (preview badge, inspector, `pivot_skipped` with
  the reason); the analyst can lift it on one entity. Documentation names and ranges are dropped
  from every list, so a bad upstream entry cannot reach the eval worlds.
- **Hostile list content:** JSON parsed with size caps (16 MiB per file, 200,000 entries, 2,048
  characters per entry); names cleaned (NFKC, no control or format characters); entries that do
  not normalise are dropped; `regex` lists refused (ReDoS); `substring` lists can only warn; list
  names are a strict pattern, so a path never leaves the cache directory. The cache
  (`.data/warninglists`, data volume) holds the verbatim bytes and is parsed again on every load.
- **Denial (GitHub down, rate limit):** the last good lists keep serving (`stale`); before the
  first download nothing matches and the seed intake says so (fail open: a wasted pivot, not a
  hidden indicator). A forced check is admin-only and limited to one a minute.
- **Elevation (forged lift):** only the case service writes `warninglist_override`, behind the
  session and CSRF; `NoiseFilter.annotate` and `merge_output` strip the key from every source
  output. The lift unblocks the `warninglist` category only, and its reason (analyst text) is
  kept in the audit log and never reaches an LLM.

## Athar rules (ADR-0016, T2.25, 2026-11-29)

- **Tampering / injection (an imported rule):** an Athar rule pasted by the analyst is
  third-party text. Read with a safe YAML loader (64 KiB cap, no anchors, aliases or explicit
  tags, depth and node caps, duplicate keys refused, every scalar kept as text); a rule with an
  error `athar verify` reports is refused; free text (title, description, author, references,
  tags, test names) is screened (`is_injection_suspect`, the token screener) and only the
  flagged field **names** are returned; rule text never reaches an LLM, a planner or a pack
  (case rules are read by no agent). Detection values go through each source client's
  validators before any query; a value with a quote or a backslash is never escaped into a query
  (searched by its parts instead).
- **Tampering (rule text on screen, T2.32):** the Rules tab shows a rule's text with syntax
  colours and its conditions as rows. Both are views of third-party text and neither decides
  anything. The colours come from a display-only tokenizer in the browser
  (`frontend/src/lib/yaml.ts`): it splits lines into spans, every span is a React text node
  (no HTML, no link followed, no inline style under the CSP), and a text it misreads is only
  coloured oddly; the server's loader alone says what a rule means. The rows come from
  `tia.athar.summary`, read from the typed rule, with every value clipped and every list capped
  so an oversized rule cannot swell a response; they go to the browser only, never to an LLM, a
  planner or an event. The order of the list is computed in the browser from typed facts
  (checks passed, counts, the cluster's computed confidence) and is labelled indicative.
- **Denial (ReDoS, expansion):** every regular expression (`re`, `extract`, wildcard patterns)
  runs on RE2 (`google-re2`, linear time, memory capped); conditions are depth- and
  token-capped; the DNF expansion stops at 4,096 branches; a Shodan rendering above 8 queries is
  not run at once.
- **Active scanning:** `probes` are typed, safety-checked and kept, **never sent**; Nuclei and
  NSE outputs are not offered.
- **Spoofing / impersonation:** a rule TIA writes says `author: autohunter`; an imported rule
  keeps its author and licence (DRL 1.1).
- **Information disclosure:** a rule built from a case carries the case's TLP as a tag; a
  download is the analyst's own action. Nothing is sent upstream (HR-44 decision 3 open).
- **Supply chain:** the official `athar` binary is never in an image or called by the API or the
  worker; `scripts/athar_oracle.py` (dev only) checks its SHA-256 against values pinned in the
  script and runs `verify`, `convert` and `version` only.

## Case rules (ADR-0017, T2.29, 2026-11-30)

Signatures are gone: TIA proposes rules and the analyst validates them; nothing runs a rule.
Threats and controls:
- **A proposal steering the analyst:** proposals are built by code from typed traits (code
  analysis, cluster scores), never by an LLM, and shown as plain text; the analyst validates
  each one. A hostile repository can still plant a misleading default (residual risk of
  ADR-0008), cited to its file.
- **Hostile rule text** (an edited or imported rule, a migrated signature): loaded and checked by
  `tia.athar` (65,536 characters at most, errors refused, compiled on RE2), free text screened
  and flagged by field name, never put in a prompt or read by an agent; queries rendered through
  each source client's validators.
- **Writes:** case-scoped, kind-checked in the service (`CaseAction.RULES`: pivot and framework
  cases only), CSRF-protected like every write, audited with the text's SHA-256 (never the text).
  A proposal key matches a fixed pattern.
- **Spend:** the default call is Shodan's free count; the hunt step and the query panel keep
  their own budgets. A count on another engine (T2.33, `tia/rules/counting.py`) spends the
  analyst's quota, so it is never a default: the engine is named in the request
  (`engine`, an enum of five), Modat and Censys need `confirm_credits`, the provider's live
  quota and the daily cap are checked before the first request, and each request is written to
  `api_calls` before it is sent. A signed-in user who loops on the route is stopped by the
  same caps (Censys by its monthly credit budget).
- **What a paid count sends and reads (T2.33):** the query is rendered by the source client
  from the converter's typed clauses, one alternative at a time; no text someone wrote and no
  joined string reaches an engine. The rule's values do leave to the engine the analyst
  picked, as they do when the analyst pastes the query there. Only the total is read: the
  hosts or banners a probe or a one-page search returns are dropped in `counting._send`, so no
  third-party text reaches the database, an event, the UI or a prompt. The audit holds the
  engine, the number of requests and the text's SHA-256, never the text or a query. A
  superset render is counted as an upper bound and labelled so, so that a number larger than
  the rule's is never read as the rule's.
- **Migration:** every signature is kept (`legacy`): a query is converted to Athar by the same
  code as before, a YARA rule is kept as dismissed; downgrade restores the table.

## Agent pivoting: second hop, open leads, stop guard (T2.31.a, T2.31.b, 2026-11-30)

- **Second hop of the free enrichment** (`TIA_AGENT_TIER2_ENRICHMENT`, off by default): no new
  data path. The same free, passive playbook transforms run on entities the seeds' lookups
  created, through `transform_step` (noise block, internal values, provenance, audit). The
  candidate list is read from the case's own `pivot_result` events (ids only), so a source
  cannot name an entity into it other than by answering a lookup on a seed, and what the second
  hop finds gets no further lookup. The playbook's `tier2` section can only narrow the playbook.
  Residual: up to 15 more values per run are sent to the passive sources (the planner could
  already send them).
- **Open leads** (`tia.engine.leads`): counted by code from typed facts (types, transform ids,
  counts, computed tags); values are shown only through the digest's gate (`public_value`), so a
  withheld token stays withheld in the run summary, the UI and the reports.
- **Stop guard:** the note sent to the planner holds lead ids, digest references, types,
  transform ids and counts, built by code, in the user turn; the values stay in the DATA block.
  Only what the digest already offers can come back (`plannable`), so an analyst-only or active
  transform is never offered. At most one extra planner call per run, inside the LLM budget and
  the assessment reserve; a failed call leaves the planner's stop.
- **The planner's reason for declining a lead** is LLM text reaching the analyst: one line,
  screened whole by the injection detector, clipped to 200 characters, cleaned again when read
  back from a checkpoint or a closing event, rendered as plain text in the UI and through
  `defang` in the reports. It never goes back into a prompt.

## Planner memory and graph structure (ADR-0018, T2.31.c, 2026-11-30)

Built in T2.31.d and T2.31.e, off by default (`TIA_AGENT_PLANNER_CONTEXT=5`) until the
measure of T2.31.f. Threats and controls (the ADR holds the full table):
- **LLM text returning to the planner** (new path): only the planner's previous
  hypothesis, as one line, screened whole by the injection detector (withheld when
  flagged), clipped to 400 characters, replaced at every wave, inside the spotlighted
  DATA block. Evaluation notes, rationales, stop reasons and tool results never return.
  Residual: a wrong hypothesis can anchor the next wave; the journal's facts sit next
  to it.
- **Run journal:** written by code (step ids, transform ids, queries as
  `_public_query` echoes them, counts, the verdict enum); entities by reference only.
- **Links and cluster membership in the digest:** vocabulary type names and
  references of entities the digest already shows; hidden noise is neither named nor
  counted; a cluster's id and size, never its confidence level (ADR-0007).
- **A crafted checkpoint:** journal entries and the hypothesis are validated and
  cleaned again on restore.

## Alternative explanation in assessments (T2.31.k, 2026-11-30)

Off by default (`TIA_ASSESSMENT_ALTERNATIVE`). No new path for LLM text: the `alternative`
(explanation and rule-out) is assessment text like the narrative, checked by the same validator
(citations of evidence ids that exist, entities named only when cited, no indicator absent from
the evidence, a passive rule-out), stored only in an accepted or rejected assessment, shown as
plain text in the UI and through `prose` in the reports. With the flag off the schema does not
ask for it and a draft that carries one loses it before validation. Residual: the model argues a
weak alternative for form's sake; the analyst reads it next to the decisive evidence.

`cluster_assessment@v7` (2026-12-01) widens the list of alternatives the prompt offers (infrastructure
that is not the adversary's, different tenants over time) and tells the model to name no
organisation the evidence does not show. Same schema, same validator, same flag: no new path.

## Open items

- Full SSRF threat analysis when `safe-fetcher` lands (T3.02).
- Live injection eval (T4.03).
- Shared-server auth model and threat review when implementing server profile (ADR-0001).
