# ADR-0009: derived subdomain links, the certificate OU token, the assessment reserve

- Status: accepted (analyst in chat, 2026-11-13: "procède à l'ensemble des corrections proposées")
- Date: 2026-11-13
- Task: T1.33 · Related: ADR-0006 (pivot tokens), ADR-0007 (LLM judgment over indicative signals)

## Context

The analyst ran a new TraderTraitor case (seed 85.137.56.245, 2026-11-13) and compared it with
the attribution workbook and the eval case `tradertraitor-mkcert-roofdeck`. The run took the right
first pivot (the private mkcert issuer CN, 1 credit) and found the second live host, but the
review showed five gaps the code, not the LLM, caused:

1. **A subdomain hung loose.** Shodan's DNS records said `fa.grenight.com` once resolved to
   85.137.56.10 (same /24 and hoster as the seed). Nothing tied `fa.grenight.com` to the seed's
   domain `grenight.com`, so the host fell in a cluster of its own, and the assessment called it
   unexplained.
2. **`case_hosts` counted CDN edges.** `itcy-sysvalidatorit.shop` showed `case_hosts=5`: four of
   them are Cloudflare addresses already tagged `noise:cdn`.
3. **The operator profile was dropped.** mkcert writes the `user@machine` that issued a leaf in its
   subject OU (`halid@halid-Raider-GE78-HX-14VIG (Halid)`) and the CA's own in the issuer OU
   (`ub@ub-Standard-PC-Q35-ICH9-2009`). The workbook's three operator profiles (halid, yuli, ub)
   come from there; the graph had no type for it.
4. **The second cluster was never assessed.** Planning spent $0.084 of $0.20, the first assessment
   $0.083 (one repair), and $0.03 was too little for the second cluster.
5. **The assessment draft cited bare ids** ("via E:11", "E:41/E:43": 10 warnings, one repair) and
   suggested "historical Shodan queries", which do not exist (Shodan's history is per IP).

## Decisions

1. **`subdomain_of` (domain → nearest parent domain in the case).** `tia.graph.store.merge_output`
   derives it from the validated domain names of each merge, both ways (a new subdomain finds its
   parent; a new parent collects the case's subdomains). Only the nearest ancestor present in the
   case is linked (`a.b.example.com → b.example.com → example.com`), never a TLD. Never linked: a
   provider's own zone as parent (`noise:shared_parent` whose provider is the domain itself: a
   dynamic DNS or PaaS parent such as `duckdns.org`), and any `noise:shared_hostname` name (a
   hoster's reverse DNS, such as `dedicated.vsys.host`). The edge carries the producing pivot's
   provenance (source, transform, query), so a name found by an unclustered transform (crt.sh) stays
   unclustered. At most 200 derived links per merge.
   - Scoring: `relationship_cap.subdomain_of: 0.7` (strong with a medium prior), and
     `confidence.derived_relationships: [subdomain_of]`: the link joins a cluster (connectivity)
     but never counts as evidence in the confidence metrics, since it restates names a source
     already gave. No source dates: `timing: observed`.
   - STIX: `related-to` between the two `domain-name` objects.
2. **`cert_ou` entity, `shares_cert_ou` relationship** (certificate → token, edge `role`
   subject | issuer), like `cert_cn` / `cert_org` (ADR-0006): only a value the token screener calls
   a `token` becomes an entity; the LLM classifier clears it before the planner sees it. Shodan only
   (`ssl.cert.{subject,issuer}.OU`, a string, checked on the verbatim fixture
   `host_85.137.56.245_mkcert.json`). Censys is left out: no verified field in our fixtures.
   - Pivot `shodan.cert_ou_to_hosts`: Shodan has no OU filter; the `ssl` full text covers it,
     verified live 2026-11-13 with free counts (`ssl:"halid@halid-Raider-GE78-HX-14VIG (Halid)"`
     → 2 hosts, as many as the issuer CN). Count first, prior `medium`, blocked by `public_ca` and
     `prevalent` like the other certificate tokens. The census counts OUs for free.
   - Scoring: `relationship_cap.shares_cert_ou: 0.3` (as `shares_cert_cn`; a department name is
     not an operator, the free count tells them apart).
   - Hunting rules: Shodan `ssl`, Censys `text`, FOFA `cert`, VirusTotal `ssl_subject|ssl_issuer`.
3. **Noise-free `case_hosts`.** `case_host_counts` leaves out hosts carrying a noise tag.
   `known_hosts` (the Shodan no-search rule) keeps them, so it stays as careful with credits as
   before.
4. **Assessment reserve.** When a run ends with an assessment (v1 with `TIA_AGENT_ASSESS`, always on
   LangGraph), planning stops before a wave when `remaining - last wave's cost < reserve`. The
   reserve is `TIA_AGENT_ASSESS_RESERVE_USD` (default $0.10), at most half the run's LLM budget. The
   run then *completes* (stop reason "kept $x of the LLM budget for the assessment"), it does not
   pause. Shared in `AgentSession.assessment_reserve_reached`; off in tests and the eval replay
   (`EngineDeps.assess_reserve_usd = 0`). The default run budget stays $0.20.
5. **`cluster_assessment@v3`.** Ids only inside square brackets (`[E:12]`, `[E:41, E:43]`), never
   "via E:11"; a `why` is one sentence; Shodan searches today's index only, past scans need a source
   that keeps them; the `cert_ou` and `subdomain_of` facts are explained. v2 is unchanged.

## Consequences

- A domain found under a case domain now joins its cluster when the link is strong, which is what
  brings 85.137.56.10 next to the seed in the TraderTraitor case. A crt.sh page of subdomains does
  not start a cluster by itself (unclustered transform).
- Spec §6.1 gains `cert_ou`, `shares_cert_ou` and `subdomain_of`. Existing cases get the links and
  the OU tokens only when a pivot touches those entities again.
- Residual risks: a domain bought under a free-subdomain provider that is not in
  `shared_parent_domains` links to the provider's zone when that zone is in the case. The scoring
  keeps such a link out of the confidence metrics, and the analyst adds the provider to
  `config/noise/indicators.yaml`. The OU is text the server chose: screened like every token, and
  shown to the planner only once cleared.
- Thresholds (`0.7`, `0.3`, `$0.10`) are ANALYST TUNING, listed in the review queue.
