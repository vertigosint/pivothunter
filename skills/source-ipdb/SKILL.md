---
name: source-ipdb
description: ip-db.com IP Reputation API - what it is good and bad at, the check-only rule (never POST /report, /blacklist or /feed.txt), quotas (1,000 checks/day free per account, 10,000 with a verified e-mail), the one endpoint TIA uses and the transforms that call it. Consult before planning any ipdb transform.
review_status: reviewed  # arbitrated by delegation of the analyst (llm-council), 2026-11-10 (HR-10)
reviewed_by: llm-council (delegated by vertigosint)
reviewed_on: 2026-11-10
hr: HR-10
sources: ["https://ip-db.com/en/api-docs", "https://ip-db.com/openapi.json"]
verified_on: 2026-11-03
---

# ip-db.com (IP-DB)

IP-DB is a **free IP reputation database**: any IPv4/IPv6 address is checked against 46 open
threat-intelligence blocklists, community abuse reports and live DNSBL queries, returning a 0-100
abuse confidence score with its breakdown, matching blacklist names, network type
(residential/datacenter/vpn/tor), ASN/ISP, geolocation, the RDAP abuse contact and report counts.
Verified against https://ip-db.com/en/api-docs and the OpenAPI 3.1 spec at
https://ip-db.com/openapi.json (both checked 2026-11-03), plus a **live call with the analyst's
key on 2026-11-03** (`GET /check/185.220.101.45` → 200; verbatim fixture
`backend/tests/fixtures/ipdb/check_185_220_101_45_live.json`). Base `https://ip-db.com/api/v1`,
key in the `Key` header, stored as `ipdb` (`uv run tia secrets set ipdb`, HR-05).

## Good at / bad at

- **Good:** "is this IP abusive, and why" — one call gives a score with evidence (which feeds,
  how many community reports, /24 neighbourhood state), VPN/proxy/Tor/hosting detection, ASN and
  geo, plus the network's abuse mailbox for takedowns. Pool refreshes every 30 minutes.
- **Bad:** the score is crowdsourced/aggregated — treat it as a **hint, not a verdict**
  (source rating C in `config/sources.yaml`); geolocation is city-level at best; `asnOrg`/`isp`/
  `abuseContact` are free text from registry records (quarantined as untrusted in TIA). IPv6
  `prefixNeighbourhood` is null.

## IP-only API — no domain DNS lookup

The v1 REST API has **no domain endpoint** (OpenAPI lists only `/check/{ip}`, `/report`,
`/blacklist`, `/feed.txt`). The DNS record lookup at https://ip-db.com/en/dns-lookup is a
**website tool that queries the domain's authoritative nameservers live** — in TIA terms that is
`opsec: active` (it can reach a nameserver the adversary runs), and there is no key-based endpoint
to call it anyway. Domain→IP in TIA therefore stays with the passive sources
(`shodan.domain_resolve` / `shodan.domain_dns_records`, free — Shodan's own DNS DB;
`virustotal.domain_resolutions`, 1 request/day) or the opt-in active DoH transforms
(`dns.domain_resolve`, `TIA_ACTIVE_TRANSFORMS=true`). The keyless MCP at https://ip-db.com/mcp
exposes `check_ip`, `check_blacklists` and `domain_whois` (WHOIS, not DNS A records) — it is meant
for LLM clients and is not used by TIA.

## Blacklist / AbuseIPDB information

`/check` returns the matching feeds as **names** in `blacklistSources` (AbuseIPDB appears there
when listed — the API does not expose AbuseIPDB's per-report details, those are website-only) and
the live DNSBL matches in `dnsbl` (zone, label, listed, codes). In the graph these land on the IP
entity as typed counts `ipdb.blacklist_count`, `ipdb.dnsbl_count`, `ipdb.dnsbl_listed_count`, with
the feed-name lists quarantined under `attributes.untrusted.blacklist_sources` / `.dnsbl` (clipped,
injection-screened).

## The keyless MCP server (https://ip-db.com/mcp) — what it adds over the REST API

Verified live 2026-11-03 (`tools/list` + one `tools/call` each; transport: streamable-http POST
JSON-RPC). Three tools, **keyless** (no key, shared/anonymous quota — TIA's per-key `api_calls`
caps do not apply):

| MCP tool | vs the REST API |
|---|---|
| `check_ip` | same report as `GET /check/{ip}`, **plus** a fraud-screening recommendation (allow/review/challenge/block); also accepts a **hostname** and resolves it first — that resolution is live, i.e. active opsec |
| `check_blacklists` | **richer than REST**: per-IP `listed_count`/`checked_count` (e.g. 8 of 58), each listed threat blocklist with `category` + matching `cidr`, the clear lists, and DNSBL listed/clear with zones+codes |
| `domain_whois` | WHOIS/RDAP from whois.ip-db.com: registrar, created/updated/expires, statuses, nameservers, **hosting IPs each with their ip-db reputation** (ip/asn/org/country/listed/score), plus a mail/Web security assessment (SPF, DMARC, DNSSEC, TLS, transfer lock) |

No DNS-record tool in the MCP (the web DNS lookup stays live/active and API-less). TIA does not
call the MCP: the REST API with the analyst's key covers `check_ip` with an auditable 1,000/day
quota, domain→IP is already passive via Shodan's free DNS transforms, and WHOIS registration is
already covered by RDAP (`rdap.domain_registration`). **Analyst decision 2026-11-03: stay
REST-only** — no MCP transform will be added.

## Check-only rule (never report, never pull the pool)

TIA's client (`backend/tia/gateway/sources/ipdb/client.py`) has **one** op, `check`
(`GET /api/v1/check/{ip}`). There is no code path to:

- `POST /api/v1/report` — reporting an IP writes to a third party and changes what everyone
  sees; never from an automated agent.
- `GET /api/v1/blacklist` (paginated pool, 60/hour) and `GET /api/v1/feed.txt` (plain-text
  firewall feed) — bulk feeds, not pivots; the feed only accepts `?key=` in the URL, and TIA
  sends the key in the `Key` header only, never in a URL.

## Quotas and rate limits (api-docs "Rate limits", checked 2026-11-03)

- `/check` is limited **per account** (all keys share one pool): **1,000 requests/day** on a free
  key, **10,000 with a verified e-mail**, resetting at 00:00 Turkey time (UTC+3). `/blacklist` and
  `/feed.txt` are 60/hour (not used). 429 = limit reached; the body carries `error`/`limit`/
  `resetsAt`.
- TIA enforces a local daily cap `ipdb_daily_request_budget` (default 1,000,
  `TIA_IPDB_DAILY_REQUEST_BUDGET`), counted from the `api_calls` table per UTC day (a backstop;
  the provider's UTC+3 reset is authoritative), and maps 429 to `IpdbQuotaError`: the pivot
  skips as retryable instead of failing the run.
- **Planner eligibility (ANALYST TUNING):** unlike VirusTotal (1 request/day) and urlscan, the
  T2.15 transforms carry **no `quota_requests`**, so the **agent planner may offer them**
  (analyst decision 2026-11-03) — the daily cap above still applies to every run. If you would
  rather keep ipdb manual-only, set `cost.quota_requests: 1` on the two transforms in
  `catalog/transforms/ipdb.yaml` (they then disappear from the planner's options).

## Endpoint and transforms

| Endpoint | TIA op | Notes |
|---|---|---|
| `GET /api/v1/check/{ip}` | `op=check` | the only one. Response schema `CheckResult` (fields in `references/check-fields.md`) |

| Transform | Input | Meaning |
|---|---|---|
| `ipdb.ipv4_check` | ipv4 | full reputation report for this IPv4 address |
| `ipdb.ipv6_check` | ipv6 | full reputation report for this IPv6 address |

Each report becomes typed attributes on the IP entity (`abuse_confidence_score`, `score_label`,
`score_breakdown`, `network_type`, `country_code`, report counts, `last_reported_at`,
`report_url`, `prefix_neighbourhood`, `lifted_listing`) plus an `asn` entity with a
`hosted_in_asn` link. Free text (asnOrg, isp, city, abuse contact, blacklist/DNSBL names) stays
quarantined under `attributes.untrusted` with injection flags.
