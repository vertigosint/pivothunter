# ADR-0016: one Athar rule per heuristic, rendered by TIA for the engine the analyst picks

- Status: **accepted in part** (HR-44: 1a, 1b, 1c decided by the analyst on 2026-11-29; 2 and 3
  open). Requested by the analyst in chat on 2026-11-29: "plutôt que de
  créer autant de règles qu'il y a de moteurs de recherche, nous pourrions utiliser Athar pour
  avoir en output une seule règle, que l'on pourrait convertir depuis notre outil en query sur le
  moteur de notre choix". Arbitrated with the `llm-council` skill the same day (summary in
  *Council*). Nothing in this ADR is built yet.
- **Analyst, 2026-11-29 (second message):** the project's age and missing version key are not
  objections ("un projet mené par Florian Roth, particulièrement renommé dans le domaine […] je
  veux justement être précurseur"); the official binary may be run ("c'est safe"). This ADR
  therefore adopts Athar as TIA's rule format from the start (no export-only fallback), keeps a
  version pin as ordinary dependency hygiene, and keeps only the no-regression gate (AGENTS.md
  rule 2) before the per-engine mappers go.
- Date: 2026-11-29
- Task: T2.25 · Related: ADR-0006 (pivot tokens, native query syntax), ADR-0007 (indicative
  signals), ADR-0008 (framework code analysis), ADR-0012 (case kinds), ADR-0013 (trend
  snapshots), spec §9 (security)

## Context

### What TIA does today

A heuristic leaves TIA as **one rule per engine**, written by three producers that each carry
their own trait-to-engine mappers:

| Producer | Code | Engines |
|---|---|---|
| Run outcome (pivot cases, T1.30) | `tia/engine/outcome.py` (`_shodan`, `_censys`, `_modat`, …) | shodan, censys, modat, netlas, zoomeye, fofa, virustotal, urlscan |
| Framework rules (T1.32) | `tia/codeanalysis/rules.py` (`MAPPERS`) | the same eight |
| Hunt agent (T2.17.d, T2.23.c) | `tia/engine/hunt.py`, `prompts/hunt_agent/v2.md` | shodan, zoomeye |

Saved signatures are per engine too (`tia/infra/signatures/schemas.py`: `shodan_query`,
`censys_query`, `zoomeye_query`, …), and trends cases read `shodan_query` signatures
(ADR-0013). Every query, whoever wrote it, is parsed into a typed `CompositeQuery`, validated
field by field and re-rendered (ADR-0006): that boundary does not move.

### Athar (read 2026-11-29)

Sources: the repository `Athar-HQ/Athar`, read at `main` commit
`3d67de80701ad35d9df758345a95f0df55a45959` (2026-11-28) and compared with the **pinned tag
`v0.5.0` = commit `87055a803cee13011ea54511ff115d087fe3811c`** (T2.25.a: `main` is 127 commits
ahead, see *Version skew* in the research note) (`spec/athar-spec.md`, `README.md`, `AGENTS.md`, `docs/decisions.md`, `docs/hunt.md`,
`docs/conversion-targets.md`, `docs/prior-art.md`, `rules/README.md`, `cli/internal/convert/*`,
`cli/internal/fields/fields.go`, `cli/internal/rule/*`, the 112 rules), release
[v0.5.0](https://github.com/Athar-HQ/Athar/releases/tag/v0.5.0) (2026-11-25), and the
announcement article (F. Roth, "Athar: a standard for service fingerprints", Medium, read from
the analyst's copy on 2026-11-29). The article adds three points the design uses: a rule
describes properties of a response, never engine syntax, so an engine change is one converter
fix; "the scanner defines what a rule means, not the engine query" (the planned `athar match`
filters the over-matches of an `approximate` query over stored records, which TIA's passive
evaluator does today on case hosts); and Athar's own `AGENTS.md` has an AI coding agent turn a
query and one host into a tested rule. TIA builds the rule by code instead (section 4).

- **Format.** One YAML rule describes **one service** (one IP and port). Sigma metadata and
  Sigma's `detection` grammar (selections; `contains`, `startswith`, `endswith`, `all`, `re`
  (RE2), `cased`, `exists`, `gt`…, `cidr`, `hex`; `condition` with `and`, `or`, `not`,
  `1 of`, `all of`), over an engine-neutral **field taxonomy** (spec §5). New keys: `target`,
  `probes` (custom requests, active), `identifies`, `extract`, `confidence`, `tests` (a `match`
  and a near-miss `no_match`, run by `athar verify`), `native` (original queries, provenance
  only), families and variants (`related: variant-of`). `x-<engine>.<field>` carries an
  engine-proprietary field that only that engine's backend reads.
- **Matching semantics.** Case-insensitive by default, a bare value is an exact match, a value of
  a string field stays text even when YAML would read a number (`0100`), list fields match when
  one element matches.
- **Conversion (spec §10).** Each query is labelled `exact`, `approximate`, `superset` or
  `unsupported`. *Superset rule:* an unconvertible selection becomes TRUE under an even number of
  `not`s and FALSE under an odd one; a query that collapses to TRUE is refused.
- **CLI** (Go, one unsigned binary, SHA-256 in `checksums.txt`): `verify`, `convert` (FOFA,
  Shodan, Censys CenQL, ZoomEye, Modat, urlscan, Hunt.io, Nuclei, Nmap NSE), `scan` (active).
  Planned: `match` (rules over stored engine records, passive) and `hunt` (a proposal).
- **Maturity.** Created 2026-11-24 by the author of Sigma; "Status: draft. The rule format can
  still change"; no `format:` version key yet (`docs/decisions.md` → *Open*). The analyst
  accepts that risk to be an early adopter; the pin (section 1) and the golden files (section 7)
  turn each Athar release into one tested upgrade.
- **Licences.** Rules: Detection Rule License 1.1 (keep `author`, a link and the licence;
  messages based on a rule's matches name its author). CLI, spec and docs: **not decided yet**.

### Gaps between Athar and TIA (from the code, not guessed)

| Gap | Athar v0.5.0 | TIA today |
|---|---|---|
| Shodan banner `hash`, `http.headers_hash`, `http.title_hash`… | no taxonomy field (engine-proprietary) | live-verified Shodan filters, among TIA's most durable traits |
| Certificate OU | no `tls.cert.subject.ou` | `cert_ou` entity, `tls_subject_ou` trait |
| Key size (Pikabot's `cert="4096 bits"`) | no field | Shodan `ssl.cert.pubkey.bits` |
| Certificate subject/issuer O | in the taxonomy; converter v0.5.0 maps it on **no** engine (Mythic's two O rules become `superset` or `unsupported`); `main` maps it since `66f8c15` | full text only (Shodan `ssl:`, Censys `text`), exact on Modat; the analyst's `ssl.cert.subject.o` and Censys `leaf_data.subject.organization` are in **no** TIA allowlist (T2.25.c verifies and adds them) |
| Modat service scope | conditions joined at host level (`a and b`) | the analyst's Modat rules use `same_service( … )` |
| Censys headers, Censys favicon mmh3 | header search "not verified yet" (dropped); no mmh3 field | header filter in the Censys client; no mmh3 either |
| Shodan `http.html_hash` | marked unverified (†) | live-verified |
| Censys output | nested `host.services: ( … ) or ( … )`, `=~` regex | `parse_native(source="censys")` accepts an AND/NOT subset only |
| Netlas, VirusTotal | no backend | renderers exist |
| FOFA, Hunt.io | backends | FOFA render-only, no Hunt.io |

### Ground-truth measurement (2026-11-29, by hand)

The council asked for the kill criterion to be measured before any code: does the analyst's own
final rule fit one Athar rule? Every clause of the known final rules, tagged:

| Case | Final rules | Clauses | Athar taxonomy field | needs `x-<engine>` | spans two services |
|---|---|---|---|---|---|
| `artex` | Shodan 2, Modat 2 | 6 | 6 (favicon mmh3, title, body ×2, port, `www-authenticate`) | 0 | 0 |
| `mythic` | Shodan 4, Censys 6 | 12 | 12 (cert O ×3 incl. `ssl:` full text, title ×2, body ×2, JARM ×2, port ×2…) | 0 | 0 |
| `octopus` | Censys 2 | 6 | 6 (title, port set ×2, Server ×2, body SHA-256) | 0 | 0 |
| `pentagi` | Shodan 3 | 3 | 3 (title, favicon, issuer CN) | 0 | 0 |
| `strix` | Shodan 2 | 2 | 2 (title, favicon) | 0 | 0 |
| `pikabot-jarm-ports` | FOFA Q4 | 5 | 4 (JARM, port set, Server, issuer ≠ R3) | 1 (`4096 bits`) | 0 |
| **Total** | | **34** | **33 (97 %)** | **1 (3 %)** | **0** |

Three clauses take a judgement to place (`ssl:Mythic` and FOFA `cert!="R3"` search the whole
certificate; TIA places them on `tls.cert.subject.o` / `tls.cert.issuer.cn`). The framework and
hunt ground truth fits (≥ 80 % neutral, single-service). **Run outcomes of pivot cases**
(T2.25.a, the infra eval replayed offline): 8 rules, 23 traits, **19 neutral (83 %), 4
`x-shodan` (17 %)** (headers hash ×3, banner hash ×1); **7 of 8 rules are one service**, the
Kimsuky one spans two ports and becomes two rules. Host → trait edges carry `ports`, so the
producer groups traits by service.

### Prototype with the official CLI (2026-11-29)

A throwaway script (scratchpad, not TIA code) built **16 Athar rules by code, no LLM**, from the
typed traits behind the analyst's final rules of the five framework cases (kind → field table,
values verbatim, tests built from the values, id derived from the traits). Detailed results:
`docs/research/athar-prototype-2026-11-29.md` (a research note kept in the maintainers' repository).

- `athar verify -strict` (v0.5.0, archive SHA-256 checked): **16/16 rules, 32/32 tests**. The
  first run refused a UUIDv5 id: the spec wants a v4 layout, so the writer derives a stable id
  from a hash with v4 bits (the oracle caught what a hand review would have missed).
- The public rules: the 35 of tag v0.5.0 pass (107/107 tests); of the 105 on `main`, 2 fail
  because they use `raw:` test responses added after v0.5.0 (version skew).
- `athar convert` against the analyst's Shodan rules: **9 of 11 identical** clause sets; the 2
  others (Mythic `ssl:Mythic port:7443`, `ssl.cert.subject.o:"Mythic"`) are lost by the
  converter, not by the format: Athar's converter v0.5.0 has no subject-O mapping (`main` has
  one). TIA's allowlists lack `ssl.cert.subject.o` too (above). Censys and Modat show the other
  gaps of the table above.

Conclusion: the **format** expresses all 16 rules; the **converter** must be TIA's (section 3),
checked against the CLI, with each gap listed and offered upstream (T2.25.g).

## Decision (proposed)

### 1. A pinned Athar profile that TIA owns: "TIA-Athar profile v1"

TIA **writes**, **reads** and **evaluates** the whole Athar detection language of the pinned
version, tag `v0.5.0` / commit `87055a8`: **no operator the spec allows is refused** (analyst, HR-44
1b, 2026-11-29: "ne refuse pas d'opérateurs autorisés dans la conception des règles Athar").
Every rule TIA writes must pass `athar verify -strict` of that version. What stays refused is not
an operator but an unsafe input or an active action (table below). The pin and the field map
live in one module, `tia/athar/profile.py`, so moving to a later Athar release is one tested
change.

| Area | Supported | Still refused (reason) |
|---|---|---|
| Top-level keys | every key of spec §2 (`title`, `id`, `related`, `status`, `description`, `references`, `author`, `date`, `modified`, `tags`, `target`, `probes`, `detection`, `identifies`, `extract`, `confidence`, `falsepositives`, `tests`, `native`) | unknown keys (Athar's own check) |
| `probes` | read, written, kept with the rule; a probe-bound selection is unconvertible on engines (Athar's superset rule) | **sending** a probe: active against adversary infrastructure (spec §9, the `opsec: active` policy) |
| Fields | the whole taxonomy (spec §5); `x-<engine>.*` for every engine TIA renders, the field checked against that source client's allowlist | an `x-` field that the engine's client has no validator for (kept in the rule, unconvertible on that engine) |
| Modifiers | all of spec §6: bare (exact), `contains`, `startswith`, `endswith`, `all`, `re` (RE2), `cased`, `exists`, `gt`/`gte`/`lt`/`lte`, `cidr`, `hex`; `*` and `?` wildcards; `keywords` selections; value lists | none |
| Condition | `and`, `or`, `not`, parentheses, `1 of x_*`, `all of x_*`, `1 of them`, `all of them` | none |
| Resource limits (DoS caps, not language limits) | ≤ 64 KiB per rule, condition depth ≤ 16, ≤ 64 selections, ≤ 100 values per list, ≤ 50 tests; `re` patterns ≤ 1 KiB | larger input, with the reason |

**How each operator stays safe.**

| Operator | Evaluation (tests, passive pre-check on case hosts) | Rendering to an engine |
|---|---|---|
| `re` | **RE2 only** (Python binding `google-re2`, linear time, `max_mem` capped; TODO(verify): https://pypi.org/project/google-re2/ licence and wheels before adding it). The stdlib `re` (backtracking) never touches a rule's pattern | only where the engine documents an RE2-compatible regex (Censys `=~`); elsewhere unconvertible, superset rule |
| wildcards, `startswith`/`endswith`/`contains` | code, on the typed value | the engine's operator when it exists, else `approximate` as Athar labels it |
| `exists`, `gt`…, `cidr`, `hex` | typed comparison (`ipaddress` for `cidr`, `bytes.fromhex` with a size cap for `hex`) | per engine where it documents the operator (Shodan `net:` for `cidr` on the address, ranges where an engine has them), else superset |
| `keywords` | substring over `service.banner`, `http.headers_raw`, `http.body` | the engine's free-text search, quoted by code |

**One rule, OR included, on every engine.** A rule's alternatives (`1 of sel_*`) are what Athar
is for, and TIA's producers use them (section 4). The prototype shows that Athar's converter
v0.5.0 refuses such a rule on Shodan ("can only OR values of one filter") and on Censys as soon
as one alternative has no Censys field (the superset rule turns it into TRUE, the OR collapses).
TIA's converter does better without breaking Athar's semantics: the condition is put in negation
normal form, then **per engine**:

- an engine that ORs across fields (ZoomEye, FOFA, Modat, Censys) gets **one query**;
- Shodan, which cannot, gets **one query per alternative** (DNF branches), each counted for free
  first; their union is the rule's result;
- an alternative an engine cannot express is **left out and named** ("`sel_icon` not covered on
  Censys"): the query then misses only what that alternative alone would find, and the rule card
  says which other engine covers it. The Athar fidelity label is kept per alternative.

Above `MAX_BRANCHES = 8` (ANALYST TUNING) Shodan alternatives, the analyst picks which ones run;
this is a credit guard, the rule itself is never refused. Each query is still a `CompositeQuery`
rendered by code through the source's validators (ADR-0006).

**As built (T2.25.c, 2026-11-29).** The converter maps Athar operators onto the existing clause ops (`eq`, `neq`, `in`, `exact`) per engine, and renders one-service groups for Censys (`host.services: ( … )`) and Modat (`same_service( … )`) from the clients' validated clauses; `Clause.field` takes 64 characters. T2.25.c2 (same day) added `regex`, comparisons and `exists` as clause ops and `same_service` on `CompositeQuery`, rendered where an engine documents them (Censys `=~`, ranges, `:*`, `host.services: ( … )`; Modat `=~`/`==~`, comparisons, `same_service( … )`) and parsed back; `cidr`, `hex` and wildcards stay dropped (no engine form verified). A one-service query does not run before T2.25.e. A value holding a quote is searched by its parts between quotes (never escaped). Results against the CLI: `eval/athar/DIFFERENCES.md`.

**Contract change (consequence of 1b).** `CompositeQuery` (frozen since M0) gets the clause ops
the engines need for these operators (`contains`, `prefix`, `suffix`, `regex`, `exists`,
`range`, `cidr`) and OR groups across fields; `parse_native` accepts the matching native syntax
(ZoomEye `||` across fields, Censys `or` and `=~`). Each new op has a validator per field and a
fuzz case in `tests/test_query.py`. Recorded under HR-44 1b.

### 2. The field map (Athar field ↔ TIA vocabulary ↔ allowlisted engine field)

The per-engine field names stay in each source client's allowlist (`FIELDS` / `FILTERS`,
`SHODAN_FIELDS`, `ZOOMEYE_FIELDS`); the map only joins Athar's taxonomy to TIA's types. A test
checks that every engine cell names an allowlisted field. Checked 2026-11-29 (T2.25.a), then
**completed** the same day (analyst: "fais en sorte qu'on n'ait plus de manque"): every field an
engine documents or answers was added, after a check per source (sources in each client's
docstring): Shodan's own filter list (`/shodan/host/search/filters`, 94 filters) and free counts;
Modat's `GET /search/spec/v1`; the Censys Platform docs (no live check: a free PAT cannot search);
ZoomEye live counts (1 point each; its help pages render only in a browser); FOFA's rules
whitepaper in its official GitHub organisation. `~` = full-text stand-in (`approximate`);
**engine** = the engine has no such field (its own list says so); **plan** = the field exists
but the analyst's plan refuses it; **verify** = documented only by implication, left out.

| Athar field | TIA type | Shodan | Censys | ZoomEye | Modat | Netlas | FOFA (render) |
|---|---|---|---|---|---|---|---|
| `http.title` | `html_title` | `http.title` | `…endpoints.http.html_title` | `title` | `http.title` | `http.title` | `title` |
| `http.body` | `http_body_string` | `http.html` | `…endpoints.http.body` | `http.body` | `http.body` | `http.body` | `body` |
| `http.body.sha256` | `http_body_hash` | engine | `…endpoints.http.body_hash_sha256` | engine (`body_hash`, plan, algorithm undocumented) | `http.body_sha256` | `http.body_sha256` | engine |
| `http.body.mmh3` | `http_body_hash` (`shodan_mmh3`) | `http.html_hash` | engine | engine | `http.body_mmh3` | engine | engine |
| `http.headers.server` | `http_header` | ~`text` | ~`text` | `http.header.server` | ~`banner` | `http.headers.server` | `server` |
| `http.headers.<other>` | `http_header` | ~`text` | ~`text` | ~`http.header` | ~`banner` | — | ~`header` |
| `http.status_code` | — | `http.status` | verify | engine | `http.status_code` | — | engine |
| `http.favicon.mmh3` | `favicon_mmh3` | `http.favicon.hash` | verify (`…favicons.hash_shodan`, used by Athar, not in the docs) | `iconhash` | `http.favicon.mmh3` | engine | `icon_hash` |
| `http.favicon.md5` | — | engine | `…favicons.hash_md5` | `iconhash` (MD5 accepted) | engine | engine | engine |
| `http.favicon.sha256` | `favicon_sha256` trait | engine | `…favicons.hash_sha256` | engine | `http.favicon.sha256` | `http.favicon.hash_sha256` | engine |
| `tls.jarm` | `jarm` | `ssl.jarm` | `host.services.jarm.fingerprint` | `ssl.jarm` | `tls.jarm` | `jarm` | `jarm` |
| `tls.ja3s` / `tls.ja4s` | — / `ja4s` | `ssl.ja3s` / engine | `host.services.tls.ja3s` / — | — | plan (entitlement) | — | — |
| `tls.cert.subject.cn` / `issuer.cn` | `cert_cn` | `ssl.cert.subject.cn` / `ssl.cert.issuer.cn` | ~`text` (paths verify) | `ssl.cert.subject.cn` / `ssl.cert.issuer.cn` | `tls.subject.common_name` / `tls.issuer.common_name` | plan | ~`cert` / `cert.issuer.cn` |
| `tls.cert.subject.o` / `issuer.o` | `cert_org` | ~`ssl` (engine: `ssl.cert.subject.o` counts 0, like an unknown filter) | `host.services.cert.parsed.subject.organization` / `…issuer.organization` | ~`ssl` (plan: "Not allowed filter") | `tls.subject.organization` / `tls.issuer.organization` | plan | ~`cert` |
| `tls.cert.subject.dn` / `issuer.dn` (and OU) | `cert_ou` | ~`ssl` | ~`text` | ~`ssl` | `tls.raw_subject` / `tls.raw_issuer`; OU `tls.subject.organizational_unit` | plan | ~`cert` |
| `tls.cert.san` | — | engine | ~`text` | ~`ssl` | `tls.extensions.subject_alt_name.dns` | plan | ~`cert` |
| `tls.cert.sha256` / `sha1` | `x509_certificate` | engine / `ssl.cert.fingerprint` | `host.services.cert.fingerprint_sha256` / `…fingerprint_sha1` | engine / `ssl.cert.fingerprint` | `tls.fingerprint_sha256` / `tls.fingerprint_sha1` | plan | — |
| `tls.cert.serial` | `cert_serial` | `ssl.cert.serial` | (`cert.parsed.serial_number`, certificate dataset) | — | — | — | — |
| `tls.version`, `tls.cipher`, `tls.alpn` | — | `ssl.version`, `ssl.cipher.name`, `ssl.alpn` | — | — | — | — | — |
| `ssh.banner` | — | ~`text` | — | — | `ssh.server_id` | — | ~`banner` |
| `service.port` / `target.ports` | port of the edge / `default_port` | `port` | `host.services.port` | `port` | `port` | `port` | `port` |
| `keywords`, `service.banner` | — | ~`text` | ~`text` | — | ~`banner` | — | `banner` |
| `x-shodan.hash` | `banner_hash` | `hash` | — | — | (`banner_mmh3`: other algorithm input, verify) | — | — |
| `x-shodan.http.headers_hash` | `http_headers_fp` | `http.headers_hash` | — | — | — | — | — |
| `x-shodan.ssh.fingerprint` | `ssh_host_key_fp` (Shodan's **MD5**; Athar's `ssh.hostkey.sha256` is another hash, TODO(verify) closed) | engine (no filter in Shodan's list) | — | — | — | — | — |
| `x-shodan.ssl.cert.pubkey.bits` | — (Pikabot's `4096 bits`) | `ssl.cert.pubkey.bits` | — | — | — | — | — |
| — (dropped with a note) | `uri_path` trait | only a custom probe could check it | | | | | |

**Coverage of the 105 public rules of Athar `main`** (every field has a TIA field, exact or
full-text), before → after the additions: Modat 81 → **102** (the 3 left need a favicon MD5,
which Modat does not index), Censys 44 → **92**, FOFA 26 → **74**, ZoomEye 45 → **73**, Shodan 72
(unchanged: the rest needs SHA-256 body or favicon hashes, which Shodan's own filter list does not
have), Netlas 58 (certificate fields need a paid plan). What remains is an engine or plan limit,
which no converter can close: Athar labels those queries `superset` and TIA names the missing
alternative (section 1).

urlscan has no server field TIA renders (page records: `hash` / `files.sha256` only, approximate
for `http.body.sha256` of a loaded file). VirusTotal stays render-only as today.

### 3. TIA's own implementation, in Python, from the spec

`tia/athar/` (no Go code copied; the CLI's licence is undecided). **Built in T2.25.b (2026-11-29)**, except `convert.py` (T2.25.c); semantics read from the CLI at the pinned tag and checked against it: same verdict on all 57 reference rules and on the 105 of `main`, writer output accepted by `athar verify -strict` and converted identically. A module `profile.py` holds the pin and the caps:

| Module | Job |
|---|---|
| `loader.py` | `yaml.safe_load` on a size-capped text, refusing anchors and aliases, custom tags and duplicate keys; strict Pydantic model (`extra="forbid"`); string fields kept as text (spec §6) |
| `condition.py` | bounded recursive-descent parser for `condition` → AST; NNF; DNF with the branch cap |
| `fields.py` | profile field map (section 2), each value through the TIA validator of its type (`tia.trust.facts`, the source clients' validators) |
| `evaluate.py` | passive evaluator over typed records (a test response, or a host already in the case): used for `tests` and to pre-check a rule on the case's own hosts at zero credits. Only typed values; no regex in v1 |
| `convert.py` | branch → `CompositeQuery` per engine, plus TIA's fidelity label per engine with Athar's definitions and notes; superset rule; refuse a collapse to TRUE |
| `writer.py` | canonical YAML out (stable key order, quoting so `athar verify` reads every value as written), with `author` and `references`; only keys Athar knows, so `-strict` passes |

**Amendment (T2.25.j, analyst 2026-12-01, queue #93 and #95).** For the rules **TIA writes**
(`tia.athar.produce.convert_own`: framework and cluster rules, and case rules read on the Rules
tab), a branch that loses a condition on an engine and keeps only generic ones
(`produce.weak_condition`: the analyst's generic list of `config/code_analysis.yaml`, an IP
address, a common web or back-end port, a common header's presence) is **not covered** on that
engine instead of `superset`. Measure 2 of T2.25.i: reverse_ssh's alternative lost its body
SHA-256 on Shodan and searched `nginx` + `keep-alive` + `text/html`, 27,250,472 hosts. Rules from
elsewhere (the conformance set, the importer) still convert exactly as Athar defines it.

Engines: shodan, zoomeye, censys, modat, netlas, urlscan (runnable, through the existing query
runs: count or probe first, one page, `confirm_credits` where it exists), fofa and virustotal
(render-only, as today). Netlas and VirusTotal are TIA-only backends.

### 4. Producers emit one Athar rule (code builds it, never an LLM)

Every key of the rule has a code source; no key is free text from a model:

| Key | Built from |
|---|---|
| `detection` | typed traits (kind → Athar field, section 2), value verbatim and validated; the modifier is chosen by the field (text fields `contains`, hashes and certificate names bare = exact) |
| `condition` | `1 of sel_*` over the alternatives of one service (title, favicon, certificate…), `and service` for conditions every alternative needs (ports, `Server`); `not filter_*` for exclusions (a noise host, the original favicon of a rebrand) |
| `target` | protocol and `tls` from the fields used; `ports` from `default_port` or observed ports |
| `tests` | framework: a `match` response from the cited values, a `no_match` near miss per value (the public rules do the same: "minimal samples built from values in the project repository"); run outcome: a stored observation of a cluster host (match) and a noise or other-cluster host (no_match), passive, never a packet |
| `title`, `description` | templates over product, category and trait kinds; plus the source repository and commit |
| `confidence` | code from the trait kinds and the computed cluster confidence (ADR-0007), never the LLM's |
| `id` | stable hash of (family, traits) with UUIDv4 layout; `related` from the producer's structure |
| `identifies`, `tags`, `author`, `references`, `native` | case facts; the case's TLP as `tlp.<level>`; `author: autohunter` (HR-44 1c); the repository URL; the analyst's original query |

What a model still does, unchanged: *choosing* which traits matter (quarantined code triage and
extraction; the planner; the hunt agent). It picks, code writes. Generalising a family
("every rebrand keeps this phrase") stays a trait choice made by the analyst or the agent, with
the evidence shown.

- **One rule per service, not per query.** A framework or a cluster gives one rule for each
  service it exposes, with every trait set as an alternative (prototype: the five framework cases
  give **6 rules**, ARTEX being two services, the console and its proxy on 8788, against 16
  per-query rules and the analyst's 18 per-engine strings). A second rule is written only for a
  second service, or for a `variant-of` that narrows the family (ports, header combinations).
- **Framework rules** (`codeanalysis/rules.py`): traits → the family rule (the `core` traits as
  alternatives) plus variants when they narrow, `variant-of` the family. `tests`: a `match` test built from the traits verified at their cited lines, and a
  `no_match` near miss built by code (the same response without the decisive trait).
- **Run outcome** (`outcome.py`): cluster traits → one rule per service. Traits are combined
  only when they were observed on the **same IP and port** (a cert on 443 and a banner on 22 are
  two rules, `related: similar`). `tests` come from the cluster's hosts (match) and from a
  noise-tagged or other-cluster host (no_match); they are case data and carry the case's TLP.
- **Hunt agent** (`hunt_agent@v3`, after T2.25.d): the model proposes an Athar *detection* as
  schema-bound JSON (`fields` and `op` enums of the profile, facet values only, as today); code
  builds the YAML, the parser checks it, at most two repairs. Which engine runs it is chosen by
  code from the fidelity labels and the budgets, never by the model. A `superset` render is
  never run by the agent.

### 5. Where the analyst sees and uses it

- **Rule card** (run outcome, Frameworks tab, Signatures tab): the Athar YAML first, an engine
  picker, the rendered query, its fidelity and notes, copy and `.yml` download. Per-engine
  rules become views of the one rule.
- **Signatures:** a new `sig_type: athar_rule` (`body` = canonical YAML; no migration, the
  `signatures` table already stores type + text). A run names the engine. Existing per-engine
  signatures stay valid; "Convert to Athar" goes `parse_native` → `CompositeQuery` → Athar.
  Trends keep reading `shodan_query` and later accept `athar_rule` rendered to Shodan.
- **Import** (analyst only): paste an Athar rule or a file. Every free-text field (`title`,
  `description`, `author`, `references`, `falsepositives`, test strings) is untrusted: clipped,
  screened with `is_injection_suspect`, shown as plain text, never put in a prompt. Detection
  values go through the field validators and the token gate. An imported rule never runs until
  the analyst confirms it.

### 6. How the agents know Athar syntax

- A pack `skills/athar-rules/`, **generated** by an importer from the pinned spec
  (`tia skills sync athar`, like `pivot-atlas`): the profile, the field map, the operator
  semantics, the fidelity rules and a few public rules as examples, with their DRL attribution
  and links. `data_class: public_osint`. The analyst approves and locks it (HR-10, as every
  pack).
- "Knows the syntax perfectly" is **enforced by code**, not trusted to a model: the jsonschema of
  the hunt answer only allows profile fields and operators, the parser refuses the rest with a
  reason fed to the repair attempt, and code writes the YAML.
- For coding agents working on TIA: `tia/athar/README.md` points to the pinned spec and to this
  ADR.

**Built (T2.25.h, 2026-12-01).** After a review of Athar's public rules on `main`
(`docs/research/athar-public-rules-2026-12-01.md`; the 23 that cover eval frameworks held out),
code writes rules the way their authors do: ATT&CK and `category.` tags, `identifies.product`
for a framework, false positives and a description that cites where each condition was read,
all from code tables. A product's own header whose value is set at run time becomes a presence
condition (`|exists`, the phrase `Name:` where an engine searches headers as text); a value
code reads at the start or end of a composed literal becomes `startswith` / `endswith`; a lone
JARM in a cluster rule gets the port it was seen on.

**Built (T2.25.f, 2026-11-30).** The pack and `hunt_agent@v3` exist.

The pack, `skills/athar-rules/`:
- `tia skills sync athar` generates it from TIA's own tables: the profile, the taxonomy,
  `convert.ENGINE_FIELDS`, the fidelity rules and the conventions. It makes no network call and
  rebuilds byte for byte; a test keeps the committed pack equal to the code.
- Two departures from the text above, both for safety. The examples are rules built by code
  from demo values, not public rules, because `eval/athar/README.md` keeps the public rules out of
  every pack and prompt (contamination). The spec text is linked, not copied, because its licence
  is not settled.

`hunt_agent@v3` (`tia/engine/hunt_athar.py`):
- The model's conditions are references to the brief's fingerprints or typed facet values. It
  never writes a field, an operator or a value of its own.
- Code derives the Athar conditions (`produce.trait_conditions`) and writes the rule through the
  writer and the parser.
- Code picks the engine. Shodan goes first. ZoomEye takes the signature when Shodan cannot render
  it whole, has no credit left, already searched it, or holds a required fingerprint on the
  cluster's hosts only.
- The chosen render becomes a native signature, with fingerprints by reference, and goes through
  `validate_hunt` like a v2 answer.
- When a Shodan search adds no new host, code runs the same signature on ZoomEye in the same
  wave. A signature Shodan counted at 0, or a narrower one, goes to ZoomEye directly. One
  recall check per wave, outside the step limit. Analyst 2026-11-30, after 10 live runs: Shodan
  case 10/10, ZoomEye case below v2; "Fais le passage automatique à ZoomEye côté code".
  Measured only on the runs before this rule.
- It is behind `TIA_HUNT_ATHAR` (off). v2 stays in production and in the CI replay.
  Analyst 2026-11-30: "J'ai approuvé le pack." (locked with `tia skills approve`) and "V2 pour
  la chasse pour l'instant."

### 7. The official CLI: an offline oracle, never a runtime dependency

- Not in any image, never called by the API or the worker, `athar scan` never run.
- Allowed to the coding agent and the analyst (analyst 2026-11-29), `verify` and `convert`
  only, offline, the binary checked against `checksums.txt` first.
- `scripts/athar_oracle.py` (dev only, built in T2.25.a; stdlib only): downloads the release
  asset of the platform, refuses it unless its SHA-256 equals the value **pinned in the script**
  (copied from the release's `checksums.txt`), keeps the binary in the system temp folder, runs
  only `verify`, `convert` and `version` (any other subcommand is refused in code), and writes
  `eval/athar/golden/<version>/` for every rule set under `eval/athar/rules/`; `check` exits 1
  when the CLI answers otherwise. CI compares TIA's converter with these recordings; it never
  runs the binary. Layout and rules: `eval/athar/README.md`.
- **Pin = a release tag** (today `v0.5.0`, commit `87055a8`): spec, rules and binary agree, and
  only releases ship checksummed binaries. Each release is an upgrade task: new
  `upstream-vX.Y.Z/`, new golden set, E1 diff, profile change.

### 8. Security and licence rules

- Probes are never sent; Nuclei and NSE outputs are not offered (they run active scanners).
- An exported rule is case data: the case's TLP is written in `tags` (`tlp.<level>`), and export
  goes through the existing TLP checks. A rule whose traits come from a pack of class
  `analyst_methodology` is marked so and never leaves TIA automatically.
- Upstream contributions (issues or pull requests to Athar about field gaps) are outward-facing:
  only with the analyst's go, never with case data.
- Imported public rules keep `author`, the link and the DRL 1.1; a report or run event naming a
  match of an imported rule names its author. TIA's own rules carry `author: autohunter`
  (analyst, HR-44 1c), kept in Settings, and the TLP of their case (`tlp.<level>` tag; an export
  never lowers it).

## How it is tested (the analyst's condition: existing cases whose final rule is known)

| Id | Test | Data | Gate |
|---|---|---|---|
| E1 | **Conformance**: TIA's converter vs `athar convert` on the public rules inside the profile, per shared engine (shodan, zoomeye, censys, modat, urlscan, fofa): same fidelity and same canonical clause set after `parse_native` | `eval/athar/golden/v0.5.0/` | every difference listed in `eval/athar/DIFFERENCES.md` with its reason (some are on purpose: TIA's live-verified fields) |
| E2 | **No regression on the framework eval**: the Athar path, rendered per engine, scored with `tia.eval.code.score` against `analyst_rules` | `eval/code/` (5 approved cases) | rule match per case ≥ today's direct mappers; Shodan clauses identical (shadow diff) |
| E3 | **Hosts, not strings**: each Athar render's precision and recall on the frozen worlds | `eval/infra/` (Pikabot, TraderTraitor, `synthetic-hunt-*`) | recall ≥ today's rendered rules |
| E4 | **Round trip**: analyst final rule → `parse_native` → `CompositeQuery` → Athar → same engine | `analyst_rules` of `eval/code/` | identical canonical string, or a listed reason |
| E5 | **Public reference** (reported, never scored, never fed to the pipeline: those rules come from the same public repositories, so agreement shows convergence, not correctness) | `eval/athar/rules/upstream-v0.5.0/` (35 rules, tag v0.5.0), and `main` read-only for reference | none |
| E6 | **Hostile input**: alias bombs, deep conditions, unknown keys, catastrophic-backtracking patterns (RE2 runs them in linear time), oversized `hex`, probes (kept, never sent), injection strings in every free-text field, homoglyph titles, YAML type coercion, oversized lists | `tests/test_athar_*.py` | evaluated within the caps, refused over them, free text screened; nothing sent |
| E7 | **Live, free**: Shodan counts of the Athar render vs today's rule on the 5 framework cases (0 credits); optional ZoomEye probes (1 point each), with the analyst's go | live | reported |

### Switch gate (replaces the council's kill criteria, analyst 2026-11-29)

**Measured (T2.25.d, 2026-11-29):** E2 15/15 analyst rules covered by the Athar path, as by today's mappers, 22 rules built and all accepted by `athar verify -strict`; E3 recall of the Athar path >= today's on all 7 replayed infra cases (better on 2); both are CI gates. E7 (free live Shodan counts, analyst's go 2026-11-29): 31 of today's 35 Shodan queries identical on the Athar path, none of the others finds fewer hosts (Octopus's port variant 0 -> 1). HR-44 decision 2 approved the same day ("ok pour le basculement").

**Switched (T2.25.e, 2026-11-29; analyst's three choices the same day):** the per-engine
mappers of `tia.engine.outcome` and `tia.codeanalysis.rules` for Shodan, Censys, Modat, Netlas,
ZoomEye and FOFA are gone. Each engine's rule is the Athar trait choice converted by
`tia.athar.convert`, whose `ENGINE_FIELDS` is now the only engine field map. VirusTotal and
urlscan keep their mappers (no Athar backend).

- **One engine's view.** Only conditions the engine takes whole go into its selection
  (`produce.condition_fields`: a field, a value its validator accepts, a render that is not
  `superset`), so the next trait fills in as before. A code-analysis rule also keeps one
  clause per *engine* field.
- **Outcome.** Each engine shows the rule of the cluster's **main service**, the group holding
  its most durable trait (`produce.main_service`). Ratings and corrections attach to that rule.
  The other services stay Athar rules.
- **Corrections.** Wrong-field corrections (T1.35) are matched against the engine field the
  converter renders. A flagged trait leaves that engine's selection.
- **One-service groups.** Rules carry `same_service`, and a saved signature keeps it.
- **Changed expectations,** each for a verified field the old mappers never used:
  - Censys adds `host.services.jarm.fingerprint`.
  - FOFA adds `title`, `header` and `port`.
  - ZoomEye takes `http.header` for a custom header.
  - ZoomEye renders a bare value with `=`, marked `approximate`. Athar matches
    case-insensitively, and `==` is case-sensitive, so it could find fewer hosts.
  - Censys and Modat rules on one service render as a group.

- The per-engine mappers are removed (T2.25.e) only when E2 and E3 show no regression on any
  approved case. A regression is fixed in the profile, the field map or the converter; it does
  not send TIA back to an export-only design.
- The `x-shodan` share and the share of multi-service heuristics on pivot outcomes (T2.25.a) are
  reported, and a multi-service heuristic becomes two rules linked `related: similar`.

## Council (llm-council, 2026-11-29)

Five advisors, five anonymous peer reviews, one chairman. Unanimous: never shell out to the CLI
(the boundary re-parses everything and refuses its Censys output; unsigned binary, licence
undecided); do not freeze a contract on a five-day-old unversioned draft; refuse rather than
widen the boundary. Split: the Executor (backed by all five reviews) for an Athar subset in
shadow mode with a kill criterion; the Contrarian, First Principles and Outsider for an export
only plus a TIA-owned trait IR; the Expansionist for full adoption (overruled: `re`/`or` over
third-party data, ReDoS, superset spend). Blind spots added by the reviews and taken in above:
eval contamination (E5), one service per rule (outcome rule), imported rules are untrusted
(section 5), export is egress (section 8), semantic equivalence (E3), migration of signatures
and trends, the hunt agent's output.

**Analyst's answer (2026-11-29):** the maturity objections (age, no version key) are overruled;
the safety findings stand (no shell-out at runtime, untrusted imports, TLP on export); the
boundary widens only by typed, validated clause ops (HR-44 1b). The prototype then settled the
shell-out question on facts: the release converter loses rules (cross-field OR on Shodan and
Censys, certificate O) that TIA's converter will render.

## Alternatives

- **A. Shell out to `athar convert`.** Rejected: its output must be re-parsed anyway, Censys
  output does not parse, the release converter refuses cross-field ORs on Shodan and Censys
  and drops certificate O (prototype), and its licence is undecided.
- **C. Athar as one more export format.** Rejected by the analyst (2026-11-29): Athar is the
  format, not an export.
- **D. Wait.** Rejected by the analyst; the profile pin limits the cost of spec churn.
- **A TIA-only trait IR with no Athar.** Solves the duplicated mappers but not the analyst's
  goal (a portable, shareable rule) nor the import of the 112 public rules.

## Consequences

- One rule per heuristic, N renders derived from it; the eight mappers of `outcome.py` and
  `codeanalysis/rules.py` are removed only after E2 and E3 pass (T2.25.e).
- `SourceResult` does not change. `CompositeQuery` gets new ops and cross-field OR groups
  (section 1, HR-44 1b). New contract surface: the profile and `sig_type: athar_rule`.
- Spec churn costs one profile change per Athar release, caught by E1 against a new golden set.
- The profile is a contract from HR-44's approval, pinned to v0.5.0; each Athar release is an
  upgrade task (new golden set, E1 diff, profile change). The UI shows the pinned version
  ("Athar v0.5.0"). The undecided CLI and spec licence only matters for copying Go code (none
  is copied) and for the DRL attribution of imported rules (section 8).
