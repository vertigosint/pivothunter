---
title: "urlscan.io search fields allowlisted by the TIA renderer"
sources: ["https://docs.urlscan.io/pages/search-api-reference", "https://docs.urlscan.io/apis/urlscan-openapi/search", "https://urlscan.io/search/"]
verified_on: 2026-11-01
---

# urlscan.io search fields allowlisted by the TIA renderer

Field names checked against the Search API reference (2026-11-01). Values are rendered by
per-field validators in `backend/tia/gateway/sources/urlscan/client.py`: every value is
**double-quoted**, and quotes, backslashes and control characters are **refused** (Elasticsearch
query strings have escapes; refusing is safer). Clauses join with `AND`; `neq` renders as
`NOT field:"v"`; `in` renders `field:("a" OR "b")` (list fields only). The planner never writes
query-string syntax. Wildcard (`*`) and regex (`/…/`) fields need a signed-in user and are **not**
allowlisted. The quoted phrasing was verified live 2026-11-01 on `domain`; each other field is
`TODO(verify)` with one search on first use.

| Field | Value type | Fills from entity |
|---|---|---|
| `domain` | domain, quoted | domain |
| `page.domain` | domain, quoted | domain |
| `page.apexDomain` | domain, quoted | domain |
| `ip` | IP or CIDR, quoted | ipv4, ipv6 |
| `page.ip` | IP or CIDR, quoted | ipv4, ipv6 |
| `asn` | AS number with `AS` prefix, quoted (`asn:"AS15169"`) | asn |
| `page.asn` | AS number with `AS` prefix, quoted | — |
| `hash` | 64-hex SHA-256 of any HTTP response, quoted | — |
| `files.sha256` | 64-hex SHA-256 of a downloaded file, quoted | file_hash (SHA-256 only) |
| `task.url` | normalised http(s) URL, quoted | url |
| `page.url` | normalised http(s) URL, quoted | — |
| `filename` | requested-URL text, quoted | — |
| `page.country` | ISO 3166 alpha-2, quoted | — |

Response envelope (verified live 2026-11-01): `{"results": […], "total": <exact ≤ 10,000>,
"took", "has_more", "search_date_limit_days"?}`. Each result: `_id`/`task.uuid` (scan id), `task`
(url, domain, apexDomain, time, method, visibility), `page` (url, domain, apexDomain, ip, asn,
asnname, country, title, server, status, ptr, mimeType, tlsIssuer, …), `stats`, `result`,
`screenshot`, `sort`, `labels`, `submitter`, `canonical`. Verbatim live response:
`backend/tests/fixtures/urlscan/search_domain_example_com.json`.
