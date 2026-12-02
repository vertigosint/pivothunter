# ADR-0008: Framework code analysis: from a public GitHub repository to hunting rules

- **Status:** accepted with changes (**HR-41**, analyst 2026-11-13, in chat). The changes are
  T1.32.g; see *Analyst review (HR-41)* at the end.
- **Date:** 2026-11-13
- **Task:** T1.32 (`docs/TODO.md`), added to v0.1 by the analyst on 2026-11-13.
- **Analyst request (2026-11-13, in chat):** "gérer une url GitHub ou autre repository, lire
  l'arborescence de fichiers du répertoire sans consulter le code, identifier les fichiers
  susceptibles de contenir des éléments utiles à la création de notre heuristique, lire les
  fichiers en question et créer une règle heuristique pour chacun des outils supportés […] en
  respectant la syntaxe de chacun. Donc pas besoin de pivoter ici, simplement d'analyser du code.
  Il faut que tout cela soit automatique donc géré par un agent."
- **Analyst decisions (2026-11-13, in chat):** v0.1; **GitHub only**; the result belongs to a
  **case** (a `code_analysis` run); **rules only**, so nothing enters the graph, the planner's
  context or an expertise pack.
- **Amends:** spec §6 (new §6.8) and §9.2 rule 1 (one more quarantined reader); AGENTS.md gets a
  *Code analysis* section; threat model gets a *Framework code analysis* entry.

## Context

An analyst who studies an offensive framework (a C2, a phishing kit, an implant server) reads
its source code to learn what its servers show by default: the `Server` header, the HTML title
of the landing page, the default TLS certificate's names, the favicon, the default ports. Those
defaults are what Shodan, Censys, FOFA, VirusTotal and urlscan index, so they become hunting
rules. TIA already turns typed traits into one rule per tool (`tia/engine/outcome.py`, T1.30),
but only from traits observed on hosts in a case's graph. This ADR adds a second origin for
traits: the framework's own code, read by an agent.

The repository is **adversary-controlled input**. Its paths, comments, README and string
literals can hold prompt injections, homoglyphs, oversized or binary files, and links that try
to reach other files. The design treats it the way spec §9.1 treats any third-party field.

## Decisions

### 1. Fetch: GitHub REST API only, pinned to one commit, no clone

Verified against the official docs and with live unauthenticated calls on 2026-11-13
(`octocat/Hello-World` and `octocat/Spoon-Knife`: 200 each, `X-RateLimit-Limit: 60`,
`X-RateLimit-Resource: core`; the SHA media type answers `application/vnd.github.sha`):

| Step | Endpoint | Doc |
|---|---|---|
| Repository facts (`private`, `default_branch`, `archived`, `fork`) | `GET /repos/{owner}/{repo}` | https://docs.github.com/en/rest/repos/repos#get-a-repository |
| Pin the ref to a commit SHA (skipped when the ref is a SHA) | `GET /repos/{owner}/{repo}/commits/{ref}` with `Accept: application/vnd.github.sha` (the commit SHA alone: the JSON form carries the whole diff); `ref` = a commit SHA, `heads/BRANCH` or `tags/TAG` | https://docs.github.com/en/rest/commits/commits#get-a-commit |
| The commit's tree SHA (`sha`, `tree.sha`, no diff) | `GET /repos/{owner}/{repo}/git/commits/{commit_sha}` | https://docs.github.com/en/rest/git/commits#get-a-commit-object |
| List the tree, no content | `GET /repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1`; entries `path, mode, type, sha, size`; `truncated` true above **100,000 entries or 7 MB** | https://docs.github.com/en/rest/git/trees#get-a-tree |
| Read one selected file | `GET /repos/{owner}/{repo}/git/blobs/{file_sha}`; base64 `content`, `size`; blobs up to 100 MB | https://docs.github.com/en/rest/git/blobs#get-a-blob |

Headers: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2026-03-10` (the
current version on the docs, 2026-11-13). Rate limits
(https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api): **60
requests/hour per IP without a key, 5,000 with a personal access token**; over the limit GitHub
answers 403 or 429 with `x-ratelimit-remaining: 0` and `x-ratelimit-reset`, and warns that
continuing "may result in the banning of your integration".

Rules:

- **No `git clone`**, no archive download: no git protocol, hooks, submodules, LFS or archive
  bombs, and nothing of the repository is written to disk.
- **Host allowlist: `api.github.com`**, HTTPS only, no redirect followed to another host.
- The input URL is canonicalised before any call: `https://github.com/{owner}/{repo}` with an
  optional `.git` suffix, an optional `/tree/{ref}` (one segment), or a separate `ref` field.
  `owner` matches `^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`, `repo` `^[A-Za-z0-9._-]{1,100}$`
  (not `.` or `..`), `ref` is a 40-hex SHA or `heads/…` / `tags/…` from `[A-Za-z0-9._/-]`, at most
  200 characters, no `..`, `//` or leading/trailing `/`. Anything else is refused with a clear
  error. Values go to httpx as path segments built from validated parts, never concatenated
  from input text.
- The ref is **pinned to a commit SHA** first; every later call uses SHAs. The run records
  `owner/repo@commit`, so the analysis is reproducible and its cache key is immutable.
- A blob is fetched **by the SHA the tree gave**, never by a path; a SHA must be 40 hex. Its
  content is checked against that git object id (`sha1("blob <size>\0" + data)`), so the analysis
  reads exactly what the tree listed.
- `private: true` is refused (public repositories only, analyst 2026-11-13).
- One analysis costs `4 + N` requests (N selected files, 20 by default): about two analyses an
  hour without a key. Before the first blob, the client reads `x-ratelimit-remaining`; if it is
  below the requests still needed, the run fails at once with the reset time and a hint to set
  the key. 403/429 rate-limit answers are **not retried** (only transport errors and 5xx are).
- **Optional key `github`** (`uv run tia secrets set github`, added to `KNOWN_SECRETS`): a
  fine-grained token with *Public repositories (read-only)* access and no permission. It is sent
  only in `Authorization: Bearer`, never in a URL or an event; a log-redaction test covers it.
  Without a key everything works, slower.
- **OPSEC: passive.** TIA talks to GitHub, never to the framework's servers. GitHub shows a
  repository's owner aggregated traffic counts; whether API reads count, and whether any IP is
  ever exposed, is `TODO(verify): https://docs.github.com/en/rest/metrics/traffic`. The UI says
  that the analysis is visible to GitHub.

### 2. Caps (ANALYST TUNING)

| Cap | Default | Why |
|---|---|---|
| Tree response bytes | 8 MB (GitHub's own cap is 7 MB) | streamed, then refused |
| Entries kept for selection | 100,000; a `truncated` tree is used as is and flagged | GitHub's limit |
| Candidates shown to the triage LLM | 300 paths, each clipped to 200 characters | prompt size |
| Files read (`N`) | 20 | rate limit, cost |
| Bytes per file | 256 KB, from the tree's `size` before any fetch | prompt size |
| Bytes in total | 2 MB | cost |
| Lines per extraction call | 2,000 (a file above that is cut into windows) | prompt size |
| LLM budget per analysis | USD 0.20 (`budget_usd`, checked before each call) | cost |

Modes `120000` (symlink), `160000` (submodule) and type `tree` are never fetched. A blob that is
not valid UTF-8 or holds a NUL byte is binary: it is skipped, except the two kinds code reads
itself (decision 4).

### 3. The agent: two quarantined LLM calls, code decides everything else

```
URL ─▶ canonicalise ─▶ repo facts ─▶ pin commit ─▶ tree (paths, sizes, modes; no content)
        │                                                   │
        │                              deterministic scorer (ANALYST TUNING) ─▶ ≤300 candidates
        │                                                   │
        │                     LLM 1 `code_file_triage` (paths only) ─▶ indexes (≤ N)
        │                                                   │
        │                              blobs by SHA ─▶ line-numbered text, spotlighted
        │                                                   │
        │                LLM 2 `code_trait_extraction` (per file window) ─▶ typed traits
        │                                                   │
        │          code: verbatim check at cited lines ─▶ validators ─▶ screener ─▶ traits
        │          code: favicon mmh3, certificate facts ─────────────────────────▶ traits
        │                                                   │
        └──────────────────────────────▶ code renders one rule per tool (outcome mappers)
```

Both LLM calls are **quarantined** in the spec §9.2 sense: no tools, no case data (not even the
case title), a strict jsonschema answer, at most two repairs, data class `public_osint` only.
The worst an injection can do is make the analysis miss traits; it cannot reach a source, a
case, the graph, the planner or another run.

**LLM 1, file triage** (`prompts/code_file_triage/v1.md`, small model). It sees the candidate
paths, each JSON-quoted with an index and its size, inside the spotlighted DATA block, with the
repository's `owner/repo` as validated values. Paths are untrusted text: each is screened
(`tia.trust.injection.is_injection_suspect`, `tia.trust.tokens.is_suspect`); a suspect path is
left out of the analysis entirely and counted in the flags. A path with non-ASCII or control
characters is left out too (T1.32.c): the rules only know some languages, and framework paths are
ASCII in practice. Favicons and certificate files (at most 5) are chosen by the scorer, never by
the model, since code reads them. The answer is
`{"selected": [{"index": int, "kind": enum}]}` with `kind` in `http_server`, `tls`,
`listener_config`, `default_profile`, `web_assets`, `deploy`: an index outside the list is
refused, and there is no free-text field. The deterministic scorer runs first so that a hostile
or useless model still leaves the analysis bounded; when the LLM fails, the scorer's top `N`
are used.

**LLM 2, trait extraction** (`prompts/code_trait_extraction/v1.md`). Code prefixes each line
with its number and wraps the window in randomised delimiters. The answer is a list of
`{"kind": enum, "value": str (≤ 200), "file": int, "line_start": int, "line_end": int,
"setting": "hardcoded" | "configurable_default"}`; `line_end - line_start ≤ 20`. No reason or
explanation field: the evidence is the cited lines, which the UI shows with a link to the file
at the pinned commit.

**Code keeps a trait only when all of these hold** (else it is dropped and counted by reason):

1. the cited file and lines exist;
2. the value appears **verbatim** in the cited lines (for `default_port`: as a whole number);
3. it passes the validator of each tool field it maps to (decision 5); a value no tool accepts
   is dropped;
4. it passes the token screener (`tia.trust.tokens`); a suspect is dropped and flagged by kind,
   never by text.

### 4. Facts computed by code, never by the LLM

- **Favicon:** a blob named `favicon.ico`, `favicon.png` or `favicon.svg` (≤ 1 MB) gives
  Shodan's `http.favicon.hash`: MurmurHash3 x86 32-bit, seed 0, signed, over Python's
  `base64.encodebytes(data)` (newline every 76 characters). Shodan does not document the
  method (community sources, https://blog.shodan.io/deep-dive-http-favicon/). **Checked
  2026-11-13** on the verbatim fixture `tests/fixtures/shodan/host_8.8.8.8.json`: this method gives
  `56641965`, Shodan's own `favicon.hash`; base64 without the newlines gives another value. T1.32.d
  keeps that check as a test. Implemented in pure Python
  with published test vectors, so no new native dependency.
- **Certificates:** a PEM or DER blob (`.pem`, `.crt`, `.cer`, `.der`, ≤ 64 KB) is parsed with
  `cryptography` (already a dependency) into SHA-1, SHA-256, subject and issuer CN/O/OU. A
  private key in the same file is never read (only `CERTIFICATE` blocks) and never stored.
- Nothing else is computed. **JARM, JA3S and JA4 cannot be derived from code** and are never
  claimed. Body and header hashes (`http.html_hash`, `http.headers_hash`) depend on what the
  server actually sends, so they are left out of v1.

### 5. Trait kinds and rules

Trait kinds of v1, each mapped to tool fields. A mapping marked *verify* is used only once
T1.32.e has checked it against the tool's docs; until then that tool says it has no field for
the trait (the T1.30 rule: never guess a field).

| Kind | Shodan | Censys | FOFA | VirusTotal | urlscan |
|---|---|---|---|---|---|
| `http_server_header` | `text` `"Server: v"` (as `http_header` today) | `text` | `server` | `port_banner` | — |
| `http_header` (other name: value) | `text` | `text` | *verify* | — | — |
| `html_title` | `http.title` | *verify* | *verify* | *verify* | *verify* `page.title` |
| `http_body_string` | `http.html` | *verify* | *verify* | — | — |
| `default_port` | `port` | *verify* | *verify* | — | — |
| `uri_path` | — | — | — | — | *verify* `page.url` |
| `tls_subject_cn`, `_o`, `_ou` / `tls_issuer_cn`, `_o` | as `cert_cn` / `cert_org` / `cert_ou` with the subject or issuer role (T2.19.a) | `text` | `cert` / `cert.issuer.cn` | `ssl_subject` / `ssl_issuer` | — |
| `cert_sha1`, `cert_sha256` (decision 4) | `ssl.cert.fingerprint` (SHA-1) | `host.services.cert.fingerprint_sha256` | — | `ssl_thumbprint` | — |
| `favicon_mmh3` (decision 4) | `http.favicon.hash` | — | `icon_hash` | — | — |

Rendering reuses `tia/engine/outcome.py`: the existing mappers gain the new kinds, every value
goes through the tool's validator (`tia/engine/query.render` for Shodan, Censys and urlscan,
`fofa/syntax.py`, `virustotal/intel_syntax.py`), and a new mapping gets a fuzz case in
`tests/test_query.py`. The LLM never writes a query string.

**Which traits make the rule** (ANALYST TUNING, in code next to `PREFERENCE`): distinctive first:
`favicon_mmh3`, `cert_sha256`/`cert_sha1`, `tls_issuer_cn`, `tls_subject_cn`, `html_title`,
`http_server_header`, `http_header`, `http_body_string`, `tls_*_o`/`_ou`, then `default_port` and
`uri_path`, which only narrow a rule and never make one alone. Up to `MAX_TRAITS` (3) per rule.
A trait is **generic** when its value is in the generic list (`config/code_analysis.yaml`,
ANALYST TUNING, seeded only from citable sources: web-server and framework defaults such as
`nginx`, `Apache`, `Werkzeug`, `uvicorn`, OpenSSL's `Internet Widgits Pty Ltd`, `localhost`,
`404 Not Found`) or is a `default_port`. A generic trait is never the first clause. A trait with
`setting: configurable_default` is kept and labelled: operators can change it, so the rule finds
the operators who did not.

The result card shows, per tool, the rule, the traits it uses with their file and lines, the
traits the tool cannot express, and the computed labels (*distinctive*, *generic*,
*configurable default*). These are **indicative** (ADR-0007): the rule is a candidate for the
analyst, never run automatically. *Copy*, *save as signature* (Shodan, Censys, urlscan, through
the existing parser gate) and a manual free Shodan count (`rate_breadth`) are buttons.

### 6. Run, storage, API

- Run mode **`code_analysis`** (workflow `infra`), status only through `transition()`, every
  step an `EventLog` event, always ends with `run_completed`. Events carry counts, kinds, file
  indexes, SHAs and plain-language messages, **never a path or a value** (they are source text).
- A new table **`code_analyses`** (migration): `run_id`, `owner`, `repo`, `ref`, `commit_sha`,
  `tree_truncated`, `files` (index, path, size, blob SHA, selection kind), `traits` (kind, value,
  file, lines, setting, screener result), `flags` (counts by reason). Paths and values are stored
  clipped and shown as plain text. Rules are **computed on read** from the traits (like T1.30),
  so a renderer fix applies to past analyses.
- API: `POST /api/v1/cases/{id}/code-analysis` (`url`, optional `ref`, optional budget) → run;
  `GET /api/v1/cases/{id}/code-analysis/{run_id}` → files, traits, rules. CSRF and auth as every
  route; audited.
- Cache: tree and blob responses through `BaseSourceClient`, keyed by SHA (immutable), long TTL.
- Two LLM tasks in `config/models.yaml` with their fallback chains (Mistral and Anthropic, low
  effort), prompts versioned under `prompts/`.

### 7. What is out of scope

Pivots and automatic counts; GitLab, Codeberg or any other host (a later decision); private
repositories; building, running or installing anything from the repository; reading issues,
releases, wikis or Actions; deriving TLS or HTTP hashes that depend on a live server; storing
traits as graph entities; feeding the planner or a pack.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Prompt injection in a path, comment, README or string | Both readers are quarantined (no tools, no case data, enum/indexed schema); paths screened, suspects excluded; values kept only if verbatim at the cited lines, valid for a tool field and cleared by the screener; nothing is automated from the result. Residual: a well-formed but misleading default (a decoy title), which the analyst sees with its file and lines. |
| Model invents a convincing value | Verbatim-at-cited-lines check; no free-text field. |
| SSRF or a request to another host | Only `api.github.com`; URL built from validated parts; blobs by tree SHA; no redirect to another host. |
| Huge tree or file, archive bomb, binary | No clone or archive; streamed byte caps; sizes checked from the tree before a fetch; binary skipped. |
| Symlink or submodule pointing elsewhere | Modes `120000` and `160000` never fetched. |
| Rate-limit exhaustion and ban | Requests counted before the blobs; 403/429 never retried; optional key. |
| Key leakage | `github` key only in the `Authorization` header via the secret store; redaction test. |
| Values rendered in the UI or a report | Plain text only; rules through the canonical renderers; no HTML. |
| Analyst exposure (OPSEC) | Passive: GitHub only; GitHub's traffic visibility to the owner stated in the UI (`TODO(verify)`). |
| Cost | Budget checked before each call on one `CostLedger`; `N` and byte caps. |

## Consequences

- The `v0.1.0` tag waits for T1.32 (analyst decision).
- New code: `tia/gateway/sources/github/` (client), `tia/codeanalysis/` (scorer, extraction,
  checks, computed facts), mappers in `tia/engine/outcome.py`, one migration, two prompts, two
  tasks, a UI entry and result card.
- No contract changes: `SourceResult`, `LLMProvider` and the run state machine are used as they
  are; `code_analysis` is a new value of the existing free `mode` string.

## Implementation notes (T1.32.b–e, 2026-11-13)

Built while HR-41 stays open, at the analyst's request ("en attendant continue de coder la
feature"); anything the review changes is reworked.

- **Pinning** uses `commits/{ref}` with `Accept: application/vnd.github.sha` (the commit SHA
  alone), then `git/commits/{sha}` for the tree: the JSON `commits/{ref}` answer carries the whole
  diff. An analysis costs `4 + N` requests.
- **Blob integrity:** every blob is checked against its git object id before it is used.
- **Favicon:** the method matched Shodan's own hash on the verbatim fixture (decision 4). A second
  code trait, `favicon_sha256`, gives urlscan its only rule (`hash`, the SHA-256 of any resource a
  scanned page loads).
- **Paths:** non-ASCII and control-character paths are left out with the suspect ones.
- **Rules** use only fields already allowlisted and verified in each module; Censys titles, bodies
  and certificate names go through its full-text term. Not rendered yet: FOFA `title`, `body`,
  `header`, `port` and every urlscan path field (unverified), so `uri_path` is extracted but
  renders nowhere.
- **Events** reuse the frozen `RunEventType` values: `wave_started` per phase (tree, selection,
  reading), `pivot_executing` / `pivot_skipped` per file, `injection_flagged` with field kinds,
  `budget_update` (LLM cost, GitHub requests), `run_completed`. No contract change.
- **Models:** both tasks start on Mistral Small (Haiku as fallback): every value is checked by code
  anyway, and a full window costs about $0.006.

### After the live check (T1.32.f, 2026-11-13, `cobbr/Covenant`)

- **One file per rule.** A scanner matches one service banner at a time, and a framework's
  surfaces (the operator UI, each listener) live in different files and answer on different
  ports. A rule therefore ANDs only traits of one file. Each tool gets up to
  `MAX_RULES_PER_TOOL` (4) rules, the files in the order of their best trait. Extra favicon
  files (`.svg`, PNG sizes) go last, so they do not crowd out a listener's own rule.
- **Request headers refused.** A C2 profile defines both the implant's request and the server's
  response. Request-only fields (RFC 9110, `Cookie`, Fetch metadata) are dropped as
  `request_header`, and `code_trait_extraction@v2` tells the model so.
- **Lenient on `name`.** A `name` on any kind other than `http_header` is ignored instead of
  dropping the trait (22 had been lost), and an `http_header` named `Server` becomes
  `http_server_header`.
- **Cost measured:** 979 files listed, 12 read, 10 extraction calls, $0.0085 on Mistral Small,
  15 GitHub requests without a key.

## Review brief for HR-41 (the decisions that matter)

1. **Caps** (decision 2): `N` = 20 files, 256 KB per file, 2 MB in total, USD 0.20 per analysis.
2. **Scorer table** (T1.32.c, `(ANALYST TUNING)` in `tia/codeanalysis/scorer.py`): which paths and
   names count as promising.
3. **Trait kinds and the generic list** (decision 5, `config/code_analysis.yaml`): what counts as
   *generic* (for example, should "Hello World!" be generic?), and whether `uri_path`, which
   renders in no rule yet, is worth keeping.
4. **Rules** (`tia/codeanalysis/rules.py`, `PREFERENCE`, `MAX_CLAUSES` 3, `MAX_RULES_PER_TOOL`
   4): the order of trait kinds. Today an HTML title comes before a `Server` header.

## Analyst review (HR-41, 2026-11-13, in chat)

Approved with changes, built in T1.32.g:

1. **Caps:** 40 files, 4 MB in total, USD 0.50 per analysis (256 KB per file unchanged).
2. **Hybrid file selection:** the path scorer stays as a safety net (it ranks and caps what the
   LLM sees, and is the fallback). The triage LLM decides with a richer prompt
   (`code_file_triage@v2`) and the context of earlier cases: typed examples (framework, path,
   trait kinds found; never a value or code) from the approved eval cases (HR-42, T1.34) and from
   lessons drawn from past analyses, which stay drafts until an admin approves them.
3. **Generic list:** "Hello World!" is generic.
4. **Rule order:** `http_server_header` before `html_title`.

### Built (T1.32.g, 2026-11-15)

- **Caps:** `MAX_FILES` 40, `MAX_TOTAL_BYTES` 4 MB, budget USD 0.50 (API, worker and form).
- **Hybrid triage:** `code_file_triage@v2` (what to look for, including the UI's product
  configuration) with an EXAMPLES block from `tia/codeanalysis/context.py`. A finished analysis
  drafts `code_path` lessons by code (a file that gave a distinctive trait: path + kinds; at most
  8 per analysis, 40 pending), reviewed in **Lessons** like the agents' ones. See the threat model.
- **Generic list and order:** "Hello World!", common UI words (English and Chinese) and common
  response headers (`header_names`) are generic; `http_server_header` before `html_title`; a
  value that contains the repository's name ranks right after the exact fingerprints.
- **Live-trial fixes (2026-11-14):**
  - Next.js app icons (`app/icon.*`) are favicons, ranked above `favicon.ico`.
  - `code_trait_extraction@v3` adds `http_body`, which code turns into `http_body_sha256`. The
    body must be one whole literal with no placeholder or escape. Censys maps it to
    `host.services.endpoints.http.body_hash_sha256` (field from the Platform docs; the value
    format is `TODO(verify)`).
  - New drops: `header_name_as_value`, `file_name` (a certificate file taken for a CN),
    `backend_port` (`backend_ports` in `config/code_analysis.yaml`, IANA-cited), and
    `not_in_literal` (a variable name taken for a value in source code). Injection screening
    runs before the literal checks, so a hostile value is always reported as one.
- **Not added:** Shodan `ssl.cert.subject.o` is undocumented and counted 0 for "Mythic"
  (2026-11-15) against 60 for `ssl:"Mythic" port:7443`. Shodan `http.html_hash` is not used,
  because its input is not verified.
- **After the second live trial (2026-11-15, the three eval cases, 40 files):** trait recall
  ARTEX 5/5, Mythic 3/3, Octopus 4/5. Added from it: the scorer fills the room the model
  leaves (the model's picks first); `MAX_CALLS` 60; drops `code_expression` (a dotted code
  expression such as `APP_CONFIG.meta.title` in JSX), `template_placeholder` (`{{ … }}`,
  `${…}`, `$var`, `<%`), and `manifest_name` (a web manifest's name taken for a title).
- **Examples may show values and code (analyst 2026-11-15, queue #50):** an example now carries
  the values found in that file (at most 4, 120 characters, hashes left out) and, for lessons, up
  to 6 cited lines (400 characters); the lesson's text shows both, so the admin approves exactly
  what the triage will see. Prompt `code_file_triage@v3`. Files read by code (favicons,
  certificates) no longer give lessons or examples.
- **Default values that work together (T1.32.h, analyst 2026-11-15):** a generic value may now
  make a rule with others when one *specific* anchor is present (a port other than 80/443 and
  back-end ports, or a non-generic certificate field or header): a *combination*, labelled to be
  counted before use. Each rule also gets a *framework variant* narrowed by the framework-wide
  settings it lacks (the default ports as one set, the one `Server` header the framework sets),
  which breaks the one-file rule on purpose for settings that apply to every response. Back-end
  ports are kept as generic values. Full text may take several phrases; `MAX_CLAUSES` 4.
- **Real-case review (T1.32.i, analyst 2026-11-16):** two UI runs (PentAGI, Strix) compared with
  the Shodan queries of the GitGuardian article
  (https://blog.gitguardian.com/ai-pentesting-tools-beyond-artex/). Free Shodan counts the same
  day decided each fix:
  - **CA as issuer.** When the code generates a CA and signs the served certificate with it, the
    CA's subject is the served certificate's *issuer*. Code relabels an LLM `tls_subject_cn` that
    names an authority (`CA` as an upper-case word, "Certificate Authority"), and the subject O
    cited on the same lines, as `tls_issuer_*` (`relabelled.ca_issuer`); prompt
    `code_trait_extraction@v4` says so too. PentAGI: `ssl.cert.issuer.cn:"PentAGI CA"` 238
    hosts, `ssl.cert.subject.cn:"PentAGI CA"` 0.
  - **Declared icons** (`tia/codeanalysis/icons.py`): an icon a read page declares is read and
    hashed by code (at most 2). Strix: `viewer/static/logo.png` = -566184040, 13 hosts, the
    article's hash. See the threat model.
  - **Never candidates:** test directories and files, test data, fixtures, mocks, migrations,
    `.ico` files not named as favicons; prompt templates are penalised (PentAGI's `testdata/`
    DuckDuckGo page gave a title, its `templates/prompts/*.tmpl` took 12 of 32 slots).
  - **Drops:** `server_not_named` (a `Server` value whose lines never say "server": Strix's
    client docstring), `callback_port` (an OAuth loopback callback port, RFC 8252 §7.3),
    `dev_server_port` (vite/webpack/… config files); OpenRouter's app attribution headers
    (`HTTP-Referer`, `X-Title`, `X-OpenRouter-*`) are request headers.
  - **Rules:** a rule holds one value per header name; a rule that generic values narrow also
    comes as its distinctive **core** (variant `core`). The analyst refused a list of headers
    that never become a clause (2026-11-16: "Un "404 Not Found" peut devenir un pattern dans une
    séquence de condition plus large […] je redoute que si on exclut on empêche la création de
    règle incluant ces strings"). Free counts the same day back it: Strix's banner alone 12,
    with its page's `Content-Type: text/html` 12, with its API's `application/json` 0. So no
    value is excluded; the failure was a value from another response plus two values of one
    header. When a deploy file (Compose, Dockerfile) publishes ports, the framework variants
    use those only (PentAGI: 8443, not the code default 8080).
  - **Image:** `eval/code/cases` ships in the API image; the stack's triage had run with no
    example.
  - **Eval:** draft cases `pentagi` and `strix` (HR-42); a certificate value covers an analyst
    rule only in the same role (issuer or subject).
  - **After the live recordings (same day):** a `<title>` read in a `.html` page ranks before
    titles found in code (Strix's "Strix Results" had lost its slot to a CLI banner and a PDF
    title); among deploy files the main Compose file or Dockerfile wins over add-on stacks
    (PentAGI's observability and Langfuse ports); an OpenAPI/Swagger `info.title` is not a
    page title (`api_spec_title`); a complete literal passed as is (`make_response("…")`)
    that holds `<title>{kept title}</title>` and no placeholder gives its `http_body_sha256`
    by code (`derived.body_from_title`): with prompt v4 the model reported Octopus's body on 1
    live run of 3, its title on 3 of 3.
  - **Not added:** the SAN `pentagi.local` (`"pentagi.local"` counted 0).

## Amendment 2026-11-30: repository qualification (T2.28)

The analyst analysed `manaflow-ai/cmux` (a macOS terminal for AI coding agents) as a test: the
run read 46 files, kept 74 traits and wrote rules for every engine. "Il ne devrait même pas y
avoir de query." Decision 1 listed the tree and decision 3 picked files, but nothing asked
whether the repository was an offensive framework at all.

- **Decision:** a third quarantined call, `code_repo_qualification` (prompt v1, Mistral Large
  first: this answer can stop an analysis), runs after the tree is listed and before the triage.
  It reads GitHub's `description`, `topics` and `language` (same `GET /repos/{owner}/{repo}`,
  checked live 2026-11-30), the head of the root README (one more blob, by its tree SHA) and the
  top-level paths. It answers `category` (`offensive_framework`, `offensive_tool`,
  `not_offensive`, `unclear`) and up to 6 `signals` from a fixed list; no free text.
- **Policy (code):** `not_offensive` stops the run before any file is read (stored as
  `flags.not_analysed`, no rule, no Athar rule); everything else runs as before; a failure or an
  out-of-contract answer is `unclear` (fail open); `not_offensive` with an offensive signal is
  `unclear`. **Analyse anyway** (`force: true` on the request, audited) overrides the stop.
- **Where it is off:** `EngineDeps.repo_qualification` is off by default, so the tests and the
  code eval (`tia eval code`, whose recordings hold no such call) are unchanged; the stack turns
  it on (`TIA_CODE_REPO_QUALIFICATION`, default true).
- **Cost:** one call of ~2k input tokens (~$0.003 on Mistral Large 4), one GitHub request.
- **Live check 2026-11-30 (analyst's go, $0.04):** the 5 framework eval cases (ARTEX, Mythic,
  Octopus, PentAGI, Strix) at their pinned commits all `offensive_framework` (signals
  `agentic_pentest`, `c2_or_teamserver`, `red_team_platform`); `manaflow-ai/cmux`
  `not_offensive` (`developer_tool`, `end_user_app`). A first pass cut 2 of 6 answers at
  `max_tokens` 1,024 (Mistral Large spends up to ~1k output tokens): raised to 4,096. The
  screener withheld the README of Octopus and cmux; both were still judged right.
