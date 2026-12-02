# ADR-0015: file pivots on VirusTotal (two relationship types)

- Status: accepted by the analyst in chat on 2026-11-28 ("ADR + 2 types"), after asking for hash
  pivots on the free VirusTotal key ("Actuellement il n'y a pas de pivot sur les hashs. Avec l'API
  free de VirusTotal on devrait pouvoir le faire").
- Date: 2026-11-28
- Task: T2.02 · Related: spec §6.1 (vocabulary), ADR-0007 (indicative signals), ADR-0009
  (derived links)

## Context

TIA's graph had `file_hash` entities but no pivot from or to them: `virustotal.file_report` only
read the verdicts. The VirusTotal public API exposes, to every key, these relationships
(https://docs.virustotal.com/reference/files, `domains-object`, `ip-object`; tables read
2026-11-28, column "Accessibility: Everyone"):

- file: `contacted_domains`, `contacted_ips`, `contacted_urls`, `execution_parents`,
  `dropped_files`, `bundled_files` (also `pe_resource_parents/children`, not used yet);
- domain and IP address: `communicating_files`, `referrer_files`.

`embedded_*`, `itw_*`, `memory_pattern_*`, `downloaded_files` and `similar_files` are Enterprise
only. The analyst's key allows **1 request a day and 31 a month** (`overall_quotas`, read live
2026-11-28), so one pivot must be one request: `GET /files/{id}?relationships=a,b,c` returns the
report plus each relationship's first descriptors (type and id) in one call
(https://docs.virustotal.com/reference/relationships).

Spec §6.1 already has `communicates_with (VT)` and `downloaded_from (VT)`. It has no type for a
file that **names** a domain or an IP in its content (`referrer_files`), nor for a link between
two files (dropped, executed by, bundled in).

## Decisions

1. **Two relationship types** join the vocabulary (`tia/graph/vocabulary.py`, spec §6.1):
   - `references`: file -> domain / IP (`referrer_files`: the address is written in the file;
     nothing says it was contacted).
   - `file_related`: file -> file, with an edge attribute `kind`:
     `dropped` (src dropped dst), `executed` (src executed dst, VirusTotal's
     `execution_parents` read from the child), `bundled` (src contains dst).
2. `communicates_with` carries the network relationships: file -> domain / IP / URL
   (`contacted_*`) and, read from the other side, `communicating_files`.
3. **Scoring** (ANALYST TUNING, HR-14, `config/scoring.yaml`): `references` capped at 0.5 (a
   binary embeds update servers, certificate URLs and libraries' domains), `file_related` at 0.6.
   `communicates_with` stays uncapped as before. These are indicative signals (ADR-0007).
4. **STIX export**: both types map to `related-to` (2.1 has no standard SCO-to-SCO type for
   them); the edge's `kind` stays in TIA.
5. Only validated values become entities: a SHA-256 for files, `validate_domain` for domains,
   `ipaddress` for IPs, a URL only when the descriptor carries its text and it parses (the id of
   a VirusTotal URL object is a hash, not the URL). Descriptors carry no free text; the seed's
   own names and labels stay under `untrusted` as before.

## Consequences

- One request per pivot reads a file's network and file neighbours, or a domain's / IP's files.
  On the analyst's key that is still the whole day's quota: the transforms stay
  `planner: never` (analyst 2026-11-21) and manual.
- A descriptor list is the first page only (VirusTotal's default for embedded relationships);
  its `meta.count`, when present, rides on the seed as `vt_relationships`.
- Two new types to keep in sync: vocabulary, spec §6.1, STIX map, scoring caps.

## Amendment 2026-11-28: sandbox telemetry (analyst, review queue #69 option B)

A sandbox's own Windows contacts the same hosts whatever the sample. On WannaCry (the fixture),
the MISP lists blocked only `x1.c.lencr.org` (`crl-hostname`); Akamai `dscr.akamai.net`,
`assets.msn.com`, `svc.cloud.microsoft` and the Let's Encrypt OCSP host `r3.o.lencr.org` only
warned (`tranco10k`, which stays `warn` because it also lists abused platforms).

- Two families. Addresses of the sandbox itself (loopback, private, `in-addr.arpa`) are dropped
  by the normaliser and counted (unchanged). Public hosts the sandbox's OS contacts are **kept and
  tagged**: TIA's own list `tia-sandbox-telemetry`, zones under `sandbox_telemetry_domains` in
  `config/noise/indicators.yaml` (ANALYST TUNING), matched on the name or a subdomain, for domains
  and for a URL's host.
- The tag is `noise:warninglist` with that list as provider, so it behaves exactly like a MISP
  `block` list: every pivot blocked, the analyst's lift from the inspector (audited), the digest
  and the scoring unchanged. It does not depend on the MISP feed, so it holds offline too.
- Only zones seen in a case and not already on a MISP `block` list are added, each with where it
  was seen (AGENTS.md *Noise*: no guessed values). Residual risk: an actor's C2 under one of these
  zones (not plausible for Microsoft- or Akamai-owned names) would need the analyst's lift.
