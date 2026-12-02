# ADR-0014: qualify seeds and pivot results with the MISP warning lists

- Status: proposed. The analyst asked for it in chat on 2026-11-28, after noting that a seed such
  as 8.8.8.8 is treated as an IOC: "on met en place un mécanisme interne qui va vérifier que l'IOC
  ne fait pas partie de https://github.com/MISP/misp-warninglists", then "concentrons nous sur le
  check des IOCs dans misp warninglist. Un appel réseau sur GitHub serait-il facile à mettre en
  place ? L'idée d'avoir des avertissements ou des blocages est intéressante. Il faut permettre à
  l'utilisateur de lever un blocage en cas de force majeure". Reading a report with an agent to
  check a seed's source is out of scope ("ne pas inclure cela dans la todo").
- Date: 2026-11-28
- Task: T1.46 · Related: ADR-0006 (noise and tokens), ADR-0007 (indicative signals), HR-08 (noise
  policy), HR-14 (scoring). Review: queue #67.

## Context

The analyst pastes IOCs from reports. Some values are not indicators: a public DNS resolver, a
CRL host, the hash of an empty file, the security vendor's own blog. TIA accepted them as seeds
and spent pivots and planner waves on them. Before this ADR, 8.8.8.8 was tagged `cdn`
(`google_services`), which blocks only the IP-to-domain pivots.

The MISP project maintains exactly this knowledge as warning lists
(https://github.com/MISP/misp-warninglists, CC0-1.0, 232 lists, active). Each list has a `type`
(`string`, `substring`, `hostname`, `cidr`, `regex`), optional `matching_attributes` and a
`category`: `false_positive` ("very unlikely to be the indicator itself") or `known` (shared
infrastructure: a report can still be right). Facts read on 2026-11-28 at commit `922dbb3e`.

## Decisions

1. **Synced, not queried** *(superseded by amendment 2 below, T1.47)*. `tia noise sync` resolves the configured ref to one commit through the
   GitHub REST API and reads each selected `lists/<name>/list.json` at that commit (contents API,
   raw media type, unauthenticated). The parsed lists are written to `config/noise/warninglists/`
   with their commit, licence and source, committed and reviewed by diff, like the CDN ranges and
   the CCADB names. Nothing is fetched at run time, and no case value ever leaves the machine:
   GitHub has no lookup API, and TIA would not send an IOC anywhere to check it.
2. **The selection is the analyst's** (`config/noise/warninglists.yaml`, ANALYST TUNING): each list
   is `block` or `warn`.
   - `block`: the value gets the noise tag `warninglist` (category in `config/noise/policy.yaml`,
     `block: ["*"]`). Every pivot from it is blocked, whoever asks (manual, playbook, agent:
     `execute_pivot` already goes through `NoiseFilter.blocked`). It applies to seeds and to
     entities a pivot finds. The digest shows `noise:warninglist` and offers no option.
   - `warn`: a warning on the seed at import, nothing else: no tag, no block, the scoring and the
     planner unchanged. Shared infrastructure lists (`known`: Tor, scanners, dynamic DNS…) and
     `tranco10k` are here, so the many actor hosts in clouds and PaaS zones are not affected.
3. **A flagged seed is still imported.** The analyst decides; a report's IOC list stays whole.
   The preview and the import result carry `attributes.warninglists` (list, name, effect, MISP
   category); a blocking hit also writes its `warninglist` tag at import, so the scoring sees it.
4. **The "force majeure" lift is per entity, with a reason, audited and revocable.**
   `PUT /cases/{id}/entities/{eid}/warninglist-override` (reason 3-500 characters, no control
   characters, CSRF) writes `attributes.warninglist_override` (reason, lists, time); `DELETE`
   removes it. Both write an audit row (`warninglist_block_lifted` with the reason,
   `warninglist_block_restored`). The lift unblocks only the `warninglist` category: a sinkhole or
   any other noise block stays. The digest then shows `warninglist-lifted-by-analyst` (never the
   reason: it is free text) and the scoring drops the warning-list factor. A source can never set
   or clear the lift: `NoiseFilter.annotate` and `merge_output` strip the key from every output.
5. **Matching follows MISP's reference implementation** (PyMISPWarningLists `_slow_search`):
   `string` exact, `hostname` the value (or a URL's host) or a parent, `cidr` membership,
   `substring` containment. Case-insensitive, because every TIA type it applies to is.
   `matching_attributes` restrict a list to the TIA types they name (a hash list never tags a
   domain). Two refusals, in code: `regex` lists are not loaded (a third-party pattern run on case
   data is a ReDoS risk), and a `substring` list can only warn (it hits inside unrelated names).
6. **Documentation names and ranges are never listed.** RFC 2606, RFC 6761 §6.2, RFC 5737 and
   RFC 3849 values (example.com/.net/.org, `.example`, `.test`, `.invalid`, TEST-NET,
   `2001:db8::/32`) are dropped from every list when it is parsed: the eval worlds and the tests
   use them, and they are never a public service. MISP's `public-dns-hostname` does list
   `example.com` at `922dbb3e`; the test of the repository's lists caught it.
7. **The figures stay indicative** (ADR-0007): the link factor (`noise.warninglist`, 0.05, HR-14)
   is a typed fact like the other noise categories. An LLM never sets, reads the reason of, or
   lifts a warning-list block.

## Consequences

- 29 lists today (about 4 MB in the repository). The image ships them with `config/`; a refresh
  is a sync, a diff review and a rebuild.
- A poisoned upstream list could hide an actor's server: a block is visible (preview badge,
  inspector, `pivot_skipped` events with the reason), the sync is pinned to one commit and
  reviewed by diff, only `false_positive` style lists block, and the analyst can lift a block.
  Recorded in the threat model.
- `public-dns-v4` includes open resolvers that can be compromised routers (botnet nodes): blocked
  by default, review queue #67; the lift covers a real case.
- Not done: a Settings button to refresh the lists (the stack's `config/` is read-only and baked
  into the image); the very large hash lists (`windows-binary-hashes`, 55 MB; `nioc-filehash`,
  10 MB).

## Amendment: the list arbitration (llm-council, 2026-11-28)

The analyst delegated the choice ("fais un arbitrage toi-même avec le llm council et
implémente-le"). Five advisors, an anonymised peer review (unanimous on the strongest answer) and a
synthesis gave:

1. **Principle.** A list blocks only when an actor cannot own, rent, register under or compromise
   any of its entries, and it matches precisely. A block must be right for every entry; a warning
   only on average. Lists describing a population of hosts (open resolvers, residential IPs,
   abused platforms, DDNS, scanners on rented cloud IPs, sinkhole snapshots) warn.
2. **`public-dns-v4`/`-v6`/`-hostname` warn**, with `block_only`: the public anycast resolvers
   (Google, Cloudflare, Quad9, OpenDNS, AdGuard, Control D, CleanBrowsing, Comodo) still block.
   Their 62,780 IPv4 entries are mostly residential open resolvers, which is what a
   compromised-router botnet (Volt Typhoon KV) is made of. Pinned entries must be on the list.
3. **Guards in code:** a block never lands on an IP in a TIA `cdn`/`cloud` range (`crl-ip` holds
   183 such addresses) nor on a name under a `shared_parent` zone; pinned entries excepted.
4. **`sinkholes` warns** (12 entries in Cloudflare/AWS/GCP space, 17 ranges wider than a host);
   TIA's own curated `sinkhole` category keeps blocking. `shodan-scanning`/`censys-scanning`
   warn (rented cloud IPs). `personal-email-domains` and `disposable-email` added as warn.
   `tlds`/`second-level-tlds` stay out (with suffix matching, `com` matches every domain).
5. **Warn reaches discovered entities too** (`attributes.warninglists`, the inspector, and a
   context tag `warninglist:<list>` in the digest), with no block and no score factor: a resolver
   found by a pivot is no longer invisible.
6. **The block follows today's settings:** stored `warninglist` tags are ignored by the filter and
   the scoring, which recompute from the current lists, so a list moved to `warn` unblocks the
   entities tagged before.
7. **Measured, not argued:** a test keeps every seed, expected and stretch host of the eval cases
   unblocked (`test_no_eval_world_indicator_is_blocked`).

Not done (raised in review): an expiry for list entries relative to an IOC's observation date,
and per-list hit counts to catch a poisoned or over-broad list early.

## Amendment 2 (2026-11-28, T1.47): read live from GitHub, no copy in the repository

The analyst, on reading decision 1: "J'ai dit précédemment que je préférais faire des requêtes sur
le répertoire GitHub de MISP warning list plutôt qu'avoir une copie locale désynchronisée. Change
cela." The same day they confirmed that the agent chooses which lists block or warn ("définis
toi-même quelles listes bloquent et lesquelles avertissent"): the council's choice above stands.

1. **Queried, not synced.** `config/noise/warninglists/` is gone. The API and the worker each hold
   one `WarningListFeed` (`tia/engine/noise/warninglist_feed.py`). Every
   `warninglists_refresh_hours` (default 6) it resolves `ref` (`main`) to a commit with
   `GET api.github.com/repos/MISP/misp-warninglists/commits/main` and `Accept:
   application/vnd.github.sha` (one REST call; 60 an hour unauthenticated), and only when the
   commit changed downloads each selected list from
   `raw.githubusercontent.com/MISP/misp-warninglists/<sha>/lists/<name>/list.json` (an immutable
   path, outside the REST limit). Both were checked live on 2026-11-28. The worker checks from an
   arq cron job (every 15 minutes, a no-op until due), the API from a background task.
2. **Still nothing about a case leaves the machine.** URLs are built from the config's list names
   (strict pattern) and a validated SHA; no query string; generic User-Agent `tia-warninglists`.
   GitHub learns that a TIA instance reads the public lists, nothing more.
3. **A shared cache, validated on every read.** The verbatim `list.json` bytes go to
   `warninglist_cache_dir` (`.data/warninglists`, on the data volume both containers mount) with a
   `state.json` (commit, last check, last download). A process that sees a fresher state loads it
   instead of downloading again. Every load re-parses the bytes with `parse_misp_list` (same caps,
   no regex, documentation values dropped), so a file on the volume is never trusted as checked.
4. **Failure is visible and fails open.** A download is all or nothing: one bad or missing list
   keeps the previous commit. The last good lists keep serving while GitHub is unreachable
   (`stale`). Before the first download, nothing matches (`unavailable`) and the seed intake says
   that its seeds were not checked. Settings › Warning lists shows the commit, the last check,
   each list and its effect, a failed check, and pinned entries that left their list; an admin
   can check now (at most once a minute, audited `noise/warninglists_refresh`).
5. **Deterministic where it must be.** `load_noise_filter` gets no lists unless a feed is passed:
   the eval, its replay and the unit tests never call GitHub (tests build feeds from the verbatim
   fixtures; `TIA_WARNINGLISTS_REFRESH_HOURS=0` there).
6. **The eval measure moves to live checks.** It cannot be a fixed test any more:
   `tests/test_warninglists_live.py` (`TIA_LIVE_TESTS=1`) downloads the real lists and checks
   that every selected list exists, every pin is on its list, 8.8.8.8 blocks, documentation
   ranges never match and no eval world indicator is blocked; `tia noise warninglists
   --check-eval` runs the same eval check on what the stack serves. Passed on 2026-11-28 at
   `922dbb3e`.

Trade-offs accepted: an upstream change applies within hours without a review by diff (decision 1
had that review); the mitigations are the guards of decision 3 and amendment 1, the pins' check,
the per-list entry counts in Settings and the `warninglists.updated` log line with every list's
count. A block can change between two runs of one case when a new commit lands; the analyst's lift
still applies.
