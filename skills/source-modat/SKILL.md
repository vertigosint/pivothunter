---
name: source-modat
description: Modat Magnify - what it is good and bad at, the free key's limits (host lookups free; 100 searches and 1,000 results a month, 1 request every 3 s), the endpoints TIA uses, the MQL fields the renderer allowlists, and the transforms that call it. Consult before planning any Modat transform or composite query.
review_status: draft  # written by the coding agent 2026-11-21 (T2.21); waits for the analyst (review queue)
hr: HR-10
sources: ["https://api.magnify.modat.io/openapi.json", "https://api.magnify.modat.io/search/spec/v1", "https://cms.magnify.modat.io/docs/account-management.md", "https://cms.magnify.modat.io/docs/host-and-service-mql.md"]
verified_on: 2026-11-21  # OpenAPI v1.90.0, the query-language spec endpoint and live calls with the analyst's free key
---

# Modat Magnify

Modat scans the Internet and stores **hosts** (one record per IP, with its services), each
service carrying its banner, TLS certificate and JARM, HTTP title, body and favicon hashes.
A second independent scan next to Shodan and Censys: a host Shodan missed, or saw with another
certificate, can show up here.

## Good at / bad at

- **Good:** a free **host lookup** (`modat.ip_host`) that spends nothing; certificate, JARM,
  favicon and body-hash searches over its own scan; the favicon mmh3 is computed like Shodan's
  (same value on 8.8.8.8, checked live 2026-11-21), so a Shodan favicon pivots here unchanged.
- **Bad:** searches are scarce on a free key (**100 a month, 1,000 results a month**); JA3S/JA4
  read `redacted` on a free key; protocol, rDNS and domain searches need an entitlement the key
  lacks; the banner and body **mmh3** differ from Shodan's on the same service, so TIA never makes
  them entities (a shared value would be a false link). A shared hoster's IP lists hundreds of
  names (`fqdns`: 200 on 8.8.8.8): above 10, TIA keeps the count only.

## Quotas and rate limits (live, 2026-11-21)

- A **lookup** (`GET /host/{ip}/v1`) spends no search (the quota endpoint did not move).
- A **search** spends one search plus one result per host returned. TIA asks for 10 hosts at
  most (analyst 2026-11-21), so 100 searches use the 1,000 results exactly.
- The agent plans Modat searches like any passive pivot (analyst 2026-11-21, "Auto, daily cap"),
  within `modat_daily_search_budget` (default 3 a day, config, ANALYST TUNING) and the live
  quota (`GET /search/quotas/v1`, read before each search). Over either, the pivot is skipped
  and can be retried. **Spend searches on pivots whose answer can change the hypothesis**:
  a certificate SHA-256, a private issuer CN, a favicon; a JARM alone is weak.
- 1 request every 3 seconds on a free key (a 429 says so): the client waits and retries.

## Endpoints TIA uses

| Endpoint | TIA op | Notes |
|---|---|---|
| `GET /host/{ip}/v1` | `op=host` | free; services, certificates, fingerprints, names |
| `POST /host/search/v1` | `op=search` | body `{query, page: 1, page_size: 10}`; answers `total_records` + one page |
| `GET /search/quotas/v1` | quota check | free; also Settings › Sources › Test |

Not used: service-level search (TIA pivots on hosts), exports (Enterprise), facets (entitlement),
DNS and history.

## Query language (MQL) and the fields TIA allowlists

`field<op>value`, clauses joined with `and`, `not` in front of a clause. TIA renders every query
itself (canonical form below) from typed clauses; native MQL the analyst writes is parsed first
(AND/NOT subset: no `or`, regex, case-sensitive match or comparisons yet).

| Field | Kind | TIA `eq` renders | `exact` |
|---|---|---|---|
| `ip`, `port`, `asn.number`, `geo.country` | values (sets allowed: `port={80,443}`) | `=` | — |
| `tls.jarm`, `tls.fingerprint_sha256`, `http.body_sha256` | hex | `=` | — |
| `http.favicon.mmh3` | signed 32-bit integer (Shodan's algorithm) | `=` | — |
| `tls.subject.common_name`, `tls.issuer.common_name`, `tls.subject.organization`, `tls.issuer.organization`, `tls.subject.organizational_unit`, `http.title` | text, always quoted | `~` (contains, case-insensitive) | `=` (whole value, case-insensitive) |
| `banner`, `http.body` | text, always quoted | `~` | — |

Verified live 2026-11-21 in one search:
`tls.issuer.common_name="WR2" and port=443 and http.title~"Google Public" and banner~"HTTP/1.1 200" and not geo.country=FR`
(1,133 hosts). A header line (`Server: nginx`) is searched in `banner`, the raw response headers.

## Transforms (catalog/transforms/modat.yaml, all passive, all planned by the agent)

| Transform | Input | Field | Cost |
|---|---|---|---|
| `modat.ip_host` / `modat.ipv6_host` | ipv4 / ipv6 | lookup | free |
| `modat.cert_to_hosts` | x509_certificate (its SHA-256) | `tls.fingerprint_sha256` | 1 search |
| `modat.cert_issuer_cn_to_hosts` | cert_cn seen as an issuer | `tls.issuer.common_name` (exact) | 1 search |
| `modat.cert_cn_to_hosts` | cert_cn seen as a subject | `tls.subject.common_name` (exact) | 1 search |
| `modat.favicon_to_hosts` | favicon_mmh3 | `http.favicon.mmh3` | 1 search |
| `modat.body_hash_to_hosts` | http_body_hash `sha256:` only | `http.body_sha256` | 1 search |
| `modat.jarm_to_hosts` | jarm | `tls.jarm` | 1 search |

A search above 10 hosts keeps only its total on the input entity (`pivot_stats`), like the other
paid engines. Free text from a record (AS org, page title, certificate names) stays under
`attributes.untrusted`, clipped and screened; only validated values become entities.
