# Roadmap

What comes after v0.1, in order. Each item names how it will be judged; agent changes are
measured on several live benchmark runs before they become a default.

## Next (v0.2)

1. **Rule precision, the remaining fixes of the last measure against the best public Athar
   rules.** Template placeholders (`{name}`, printf verbs) never become values; port variants keep
   the same component's ports and never a well-known non-HTTP port for an HTTP rule; a static page
   served whole becomes `http.body.sha256` by code; one-field ORs render as Shodan value lists;
   more Censys and ZoomEye fields (favicon hash, status code, headers by name and value, JA3S);
   `startswith`/`endswith` rendered exactly on Modat and Censys. Two known misses: certificate
   names passed through function calls (Sliver) and certificate code found by content only
   (Gophish). *Judged by:* the same three measures (converter, framework code analysis, free
   counts of cluster rules), precision first.
2. **Converter conformance on the upstream Athar rules, published.** The comparison with
   `athar convert` covers the maintainers' private rule sets today; extend it to the public rules
   (path matching of nested folders) and explain every conversion where PivotHunter is less faithful
   than the official converter (today 20 of 175, mostly by design: quotes are searched by their
   parts rather than escaped into a query).
3. **Recycled cloud addresses.** A C2 address on a cloud provider is often someone else's server
   a few weeks later, and the planner can follow the new tenant (seen in the v0.1 acceptance
   test: a QakBot C2 on a recycled AWS address led the agent into a legitimate company's
   origin servers). The verdict already warns; next, a benchmark world built on this trap and
   planner guidance measured against it (dates of the report against the dates of what the
   address serves now).
4. **Passive DNS the agent may use.** A seed that no longer resolves still has a past. One free
   source first (a keyless public tier where one exists, then a free-key one), domain → past IPs
   and IP → past domains, with first and last seen dates feeding the temporal scoring.
5. **"Is this a known C2?"** abuse.ch ThreatFox and URLhaus lookups (free key): the malware family
   as a typed label from a closed list, never free text in a prompt.
6. **urlscan results.** Read an existing scan's contacted hosts and resource hashes (never submit
   a scan), the passive equivalent of a browser capture.
7. **Scanner noise.** GreyNoise community lookups as a warning tag on mass scanners, never a block.
8. **OpenCTI.** A dry-run, idempotent push of a case, and a live import test of the STIX export
   (help wanted: it needs an OpenCTI instance to validate against).
9. **Trends on several engines.** Spread snapshot counts over the engines where you have quota,
   with per-engine thresholds learned from real cases rather than Shodan's.

## Later

- A local LLM provider (Ollama) with its own egress class, for cases that must not leave the host.
- Sessions that survive an API restart.
- Concurrent free steps inside a wave, only if a measured run shows the wait matters.
- Validin, once its API documents a response shape that a client can be verified against.
- Field gaps reported upstream to Athar (certificate hashes, banner and header hashes,
  certificate OU and key size), never with case data.

## Not planned

- **Active scanning or hunting as a service.** PivotHunter reads third-party data; anything that can
  reach adversary infrastructure stays manual, off by default and out of the agent's reach.
  Validated rules are counted and copied into the engines, not run by PivotHunter on a schedule.
- **Free-text LLM output in the planner's prompt.** The planner reads code-built facts and
  screened tokens only (ADR-0006, ADR-0018).
- **SIEM or EDR hunting.** The original plan had a CrowdStrike Falcon (NG-SIEM / CQL) workflow;
  it is out of scope. The STIX and CSV exports are the hand-off to other tools.
