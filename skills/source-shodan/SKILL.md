---
name: source-shodan
description: Shodan host-scan data - what it is good and bad at, credit costs per endpoint, the credit policy TIA follows, and the filters useful for infrastructure pivots. Consult before planning any Shodan transform or composite query.
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-10, queue #1)
reviewed_by: vertigosint
reviewed_on: 2026-11-05
hr: HR-10
data_class: public_osint  # published with the open-source release (2026-12-01): its text is public, so any provider may read it (F-010)
sources: ["https://developer.shodan.io/api", "https://help.shodan.io/the-basics/credit-types-explained", "https://www.shodan.io/search/filters", "skills/analyst-notes/references/tooling.md", "skills/analyst-notes/references/search-engines-comparison.md", "skills/analyst-notes/references/methodology-and-techniques.md"]
verified_on: 2026-10-30
---

# Shodan

Shodan scans the Internet and stores the **banners** services return (HTTP, TLS, SSH, …) per IP
and port. It answers "which servers present this feature?" (certificate, favicon, title, header
hash, JARM, SSH fingerprint) and "what does this IP expose?".

## Good at / bad at

- **Good:** service fingerprints across the whole IPv4 space; facet analysis to judge noise
  (`analyst-notes` tooling: the best tool to spot false positives); host history.
- **Bad:** passive DNS (use Validin), certificate issuance history (use crt.sh); some actors block
  Shodan's scanners, and scan frequency is lower than some competitors (`analyst-notes`
  search-engines comparison).

## Credit costs (official docs, verified 2026-10-30)

| Endpoint | Cost |
|---|---|
| `GET /shodan/host/count` (with filters and `facets`) | **no query credit** (also measured live) |
| `GET /shodan/host/search` | 1 query credit if the query has **any filter**, and 1 per 100 results **past page 1** |
| `GET /shodan/host/{ip}` | **no query credit** (measured with `/api-info` before/after, 2026-10-30) |
| `GET /dns/resolve?hostnames=…` | **no query credit** (measured live 2026-11-01: `query_credits` 98 → 98) |
| `GET /dns/domain/{domain}` | **no query credit** (measured live 2026-11-01) — subdomains + DNS records with `last_seen` |
| `GET /api-info` | returns remaining `query_credits` and `scan_credits` |

One query credit = 100 results. Credits renew at the start of each month. Query credits are only
spent on **search filters and page 2+** (help.shodan.io/the-basics/credit-types-explained) — the
host lookup, count and the DNS endpoints are all free.

## Free DNS endpoints (T2.14, verified live 2026-11-01) — the passive domain → IP pivot

Shodan's own DNS database answers **without contacting the domain's nameservers** (fully passive,
no OPSEC exposure), for free:

- `GET /dns/resolve?hostnames=example.com,www.example.com` → `{"example.com": "172.66.147.243",
  "unknown.example": null}` — current A/AAAA per hostname. TIA: `shodan.domain_resolve`
  (`resolves_to` edges).
- `GET /dns/domain/example.com` → `{"domain", "subdomains", "tags", "more", "data": [{subdomain,
  type, value, options, last_seen}]}` with A/AAAA/NS/MX/TXT/SOA/CNAME records. TIA:
  `shodan.domain_dns_records` (`historical_resolves_to` with `last_seen` for A/AAAA,
  `uses_nameserver` for NS, `resolves_to` for CNAME; MX/TXT/SOA stay quarantined text on the domain
  entity — the graph vocabulary has no MX relationship).

## Credit policy (ANALYST TUNING)

These rules decide how fast the monthly credits go. Edit them, then
`uv run tia skills approve source-shodan`.

1. Always run **`count` with facets first** (free) to measure fan-out and noise.
2. Run **`search` only if the count is at most 100**, so one page (1 credit) covers everything.
3. Between 100 and the transform's fan-out threshold: refine the query (add a constraint) and
   count again, rather than paging.
4. Never request page 2+ without analyst approval (veto threshold in the run settings).
5. Prefer `host/{ip}` lookups for known IPs over searches.

## References

| Reference | Content |
|---|---|
| `filters` | Filters useful for pivots, grouped by artifact |
| `query-patterns` | Composite patterns from the analyst's notes and Pivot Atlas |
