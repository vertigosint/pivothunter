---
name: source-censys
description: Censys Platform API v3 - what it is good and bad at, the 1-credit-per-action cost model, the free-PAT limit (lookups only, search is 403 without an organization), the endpoints TIA uses, and the CenQL fields the renderer allowlists. Consult before planning any Censys transform or composite query.
review_status: reviewed  # arbitrated by delegation of the analyst (llm-council), 2026-11-10 (HR-10)
reviewed_by: llm-council (delegated by vertigosint)
reviewed_on: 2026-11-10
hr: HR-10
data_class: public_osint  # published with the open-source release (2026-12-01): its text is public, so any provider may read it (F-010)
sources: ["https://docs.censys.com/reference/get-started", "https://docs.censys.com/reference/v3-globaldata-asset-host", "https://docs.censys.com/reference/v3-globaldata-asset-certificate", "https://docs.censys.com/reference/v3-globaldata-search-query", "https://docs.censys.com/docs/censys-query-language", "https://docs.censys.com/docs/platform-credits-free-starter", "skills/analyst-notes/references/search-engines-comparison.md"]
verified_on: 2026-11-01
---

# Censys (Platform API v3)

Censys scans the Internet and stores **hosts** (services, certificates, passive DNS), **certificates**
and **web properties**. The legacy Search v2 API (search.censys.io) is retired for Free users; everything
goes through the Platform API at `https://api.platform.censys.io/v3/`, authenticated with a Personal
Access Token as `Authorization: Bearer <PAT>` (verified live 2026-11-01).

## Good at / bad at

- **Good:** independent internet-wide scan (corroborates Shodan); passive DNS per host
  (`host.dns.names`, reverse PTR); certificates indexed by **SHA-256** (no SHA-1 dance like Shodan);
  TLS presented chains; HTTP endpoint details (title, body hash sha256, headers).
- **Bad:** no free tier for search — a free PAT can only **look up assets** (see below); favicon hash is
  sha256 (TIA's `favicon_mmh3` is Shodan's mmh3, so Censys favicons are not pivoted in v0.2);
  JA3/JA4/JARM live in the paid Adversary Investigation module (`TODO(verify)` field paths).

## Credit costs (official docs, verified 2026-11-01)

**Every action costs 1 credit**: entity lookup, any search query, each extra page, each aggregate.
There is **no free count** endpoint. Censys Free = 100 credits/month + 5 free API actions/day
(https://docs.censys.com/docs/platform-credits-free-starter). TIA caps the source at
`censys_monthly_credit_budget` (default 100) and skips pivots once it is spent.
The agent planner may use the three **lookups** (`censys.ip_host`, `censys.ipv6_host`,
`censys.cert_lookup`) **without approval** (`planner: auto`, analyst decision 2026-11-15): each
costs 1 credit, so prefer them where Shodan has nothing or a second, independent scan matters
(a certificate's SANs by SHA-256, a host Shodan never indexed), not as a duplicate of a free
Shodan lookup. The two **searches** are never offered to the planner (`planner: never`): a free
PAT gets 403 (re-checked live 2026-11-15). A Censys query or signature run by the analyst needs an
explicit credit confirmation (`confirm_credits`).

Because one search already returns `total_hits` plus the first page, TIA's search transforms send a
**single** query with `page_size` = the fan-out threshold: the count and the page cost the same 1
credit, and above the threshold the hits are aggregated, not expanded.

## Free PAT limit (verified live 2026-11-01)

`POST /v3/global/search/query` answers **403 "This endpoint requires an organization ID for API
access. Free users can only access this endpoint through the Platform UI."** With the analyst's free
key, only these work:

| Endpoint | Cost | TIA op |
|---|---|---|
| `GET /v3/global/asset/host/{ip}` | 1 | `op=host` → `censys.ip_host` / `censys.ipv6_host` |
| `GET /v3/global/asset/certificate/{sha256}` | 1 | `op=cert` → `censys.cert_lookup` |
| `POST /v3/global/search/query` | 1 (+1/page) | `op=search` → `censys.cert_sha256_to_hosts`, `censys.domain_to_hosts` — **403 on a free PAT** (re-checked 2026-11-15), never planned, skipped as retryable when run by hand |

Accept headers: `application/vnd.censys.api.v3.host.v1+json` / `.certificate.v1+json` for lookups,
`application/json` for search (all verified live 2026-11-01).

## CenQL fields the renderer allowlists (T2.01)

See `references/cenql-fields.md`. The planner never writes CenQL: it picks a field and a validated
value; the renderer (`tia/gateway/sources/censys/client.py`) quotes text, refuses quotes/backslashes,
and joins clauses with `and`. Certificates are queried by SHA-256
(`host.services.cert.fingerprint_sha256` / `cert.fingerprint_sha256`).

`TODO(verify)` once an organization key exists: live-validate every allowlisted field with one search,
and the search-hit envelope (`result.hits[]` / `result.total_hits` / `next_page_token`).
