---
name: source-urlscan
description: urlscan.io - what it is good and bad at, the search-only rule (never submit scans), quotas and rate limits (1,000 searches/day on the analyst key, 365-day history on the free account), the endpoints and search fields TIA uses, and the transforms that call it. Consult before planning any urlscan transform or composite query.
review_status: reviewed  # arbitrated by delegation of the analyst (llm-council), 2026-11-10 (HR-10)
reviewed_by: llm-council (delegated by vertigosint)
reviewed_on: 2026-11-10
hr: HR-10
data_class: public_osint  # published with the open-source release (2026-12-01): its text is public, so any provider may read it (F-010)
sources: ["https://docs.urlscan.io/pages/api-intro", "https://docs.urlscan.io/apis/urlscan-openapi/search", "https://docs.urlscan.io/pages/search-api-reference", "https://docs.urlscan.io/pages/api-rate-limits", "https://docs.urlscan.io/pages/result-api-reference", "skills/analyst-notes/references/search-engines-comparison.md"]
verified_on: 2026-11-01
---

# urlscan.io

urlscan.io is a **website scanning platform**: anyone can submit a URL, a headless browser visits
it, and the resulting metadata (page, IP, ASN, contacted domains/IPs/URLs, downloaded file hashes,
verdicts) is stored and searchable. Verified against the official docs and one live search with
the analyst's key on 2026-11-01 (base `https://urlscan.io/api/v1/`, key in the `API-Key` header).

## Good at / bad at

- **Good:** historical "what did this site look like / talk to" questions — phishing pages reused
  across domains, redirect chains, IPs a domain served from, files a page downloaded (SHA-256),
  TLS issuer per page, page titles. Search covers **public scans by anyone plus your own
  unlisted/private scans**.
- **Bad:** coverage depends on someone having submitted the URL (no exhaustive scan of the
  Internet like Shodan/Censys); on the free account the search history is limited to the **last
  365 days** (`search_date_limit_days: 365`, seen live 2026-11-01); page content is
  attacker-controlled (title, server banner, AS name are untrusted text in TIA); search summaries
  do not include the full `lists`/`verdicts` (those need the Result API, which TIA does not fetch).

## Search-only rule (never submit scans)

TIA's client (`backend/tia/gateway/sources/urlscan/client.py`) has **one** op, `search`
(`GET /api/v1/search/`). There is no code path to `POST /api/v1/scan/` — submitting a scan would
reach the target infrastructure and can alert it (analyst rule 2026-11-01). Do not add it.

## Quotas and rate limits (official docs + live headers, 2026-11-01)

- Per-action windows per **minute / hour / day**, fixed, resetting at UTC midnight; only HTTP 200
  responses count; **429** beyond (`docs.urlscan.io/pages/api-rate-limits`).
- Every answer carries `X-Rate-Limit-*` headers showing the tightest window (live 2026-11-01:
  `X-Rate-Limit-Action: search`, `X-Rate-Limit-Scope: user`, window `minute`, limit 120,
  remaining 119) — the per-day number is not always visible, so TIA does not rely on it.
- The analyst's key allows **1,000 searches/day** (HR-05). TIA caps the source at
  `urlscan_daily_search_budget` (default 1000, `TIA_URLSCAN_DAILY_SEARCH_BUDGET`), counted from
  the `api_calls` table per UTC day (shared by API and worker, like VirusTotal), and each urlscan
  transform declares `cost.quota_requests: 1`. The agent planner uses urlscan pivots like any
  passive transform (`planner: auto`, analyst 2026-11-21; they waited for an approval from
  2026-11-04); the daily cap still holds, so prefer pivots whose answer can change the
  hypothesis. A 429
  maps to `UrlscanQuotaError`: the pivot skips as retryable instead of failing the run.
- One search returns `total` (exact up to 10,000, then `has_more: true`) **plus the first page**,
  so TIA sends a single probe with `size` = the transform's fan-out threshold (capped at 100) and
  never pages (`search_after` is refused). Above the threshold the hits are aggregated on the
  input entity (`pivot_stats`), not expanded.

## Endpoints and fields TIA uses

| Endpoint | TIA op | Notes |
|---|---|---|
| `GET /api/v1/search/?q=…&size=…&datasource=scans` | `op=search` | the only one. `q` is an Elasticsearch query string built from the allowlist in `references/search-fields.md`; values always double-quoted, quotes/backslashes/control chars refused |
| `GET /api/v1/result/{uuid}/` | — not used | full scan document (`lists`, `verdicts`, `data`); search-only policy (T2.04) |

The quoted phrasing `field:"value"` was verified live 2026-11-01 on `domain`. Each other
allowlisted field is `TODO(verify)` with one search on first use (same pattern as Censys T2.01).

## Transforms (catalog/transforms/urlscan.yaml, all passive, 1 search each)

| Transform | Input | Search field | Meaning |
|---|---|---|---|
| `urlscan.domain_scans` | domain | `domain` | scans that contacted this domain or a subdomain |
| `urlscan.page_domain_scans` | domain | `page.domain` | scans whose final page is on this exact domain |
| `urlscan.ipv4_scans` / `urlscan.ipv6_scans` | ipv4 / ipv6 | `ip` | scans that contacted this address |
| `urlscan.asn_scans` | asn | `asn` | scans that contacted this ASN (big fan-out, aggregated) |
| `urlscan.url_scans` | url | `task.url` | scans of this exact URL |
| `urlscan.file_hash_scans` | file_hash | `files.sha256` | scans that downloaded a file with this SHA-256 (needs the SHA-256) |

Each scan result becomes a `urlscan_scan` entity (the scan UUID) with `observed_in_scan` links
from the URL/domain/IP it revealed, `resolves_to` from the page domain to the page IP, and
`hosted_in_asn` from the IP to its ASN. Free text (title, server, AS name, TLS issuer, PTR) stays
quarantined under `attributes.untrusted` with injection flags.
