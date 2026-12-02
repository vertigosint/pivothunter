---
title: "ip-db.com CheckResult fields (GET /api/v1/check/{ip})"
sources: ["https://ip-db.com/openapi.json", "https://ip-db.com/en/api-docs"]
verified_on: 2026-11-03
---

# `CheckResult` — the one response TIA consumes

Schema `#/components/schemas/CheckResult` in https://ip-db.com/openapi.json (OpenAPI 3.1, checked
2026-11-03). Errors are `{"error": "..."}` with 400 (invalid IP), 401 (bad key), 429 (limit).

| Field | Type | TIA handling |
|---|---|---|
| `ipAddress` | string | echoed; the queried (validated) IP stays authoritative |
| `ipVersion` | 4 \| 6 | typed attribute `ipdb.ip_version` |
| `isPrivate` | boolean | typed attribute `ipdb.is_private` (other fields may be null then) |
| `abuseConfidenceScore` | integer 0-100 | typed `ipdb.abuse_confidence_score`; out-of-range dropped |
| `scoreLabel` | clean \| low \| suspicious \| critical | typed `ipdb.score_label` (enum enforced) |
| `scoreBreakdown` | {feeds, reports, dnsbl, liftedListing, neighbourhood} | typed `ipdb.score_breakdown` |
| `liftedListing` | object \| null | typed `ipdb.lifted_listing` (delistedAt, priorScore, cycles, daysSince) |
| `prefixNeighbourhood` | {block, listed, blockSize, percent} \| null | typed `ipdb.prefix_neighbourhood` (CIDR validated); null for IPv6 |
| `countryCode` / `countryName` / `city` | string \| null | code → typed `ipdb.country_code` (ISO alpha-2 upper); name/city → untrusted |
| `asn` / `asnOrg` / `asnName` / `asnDomain` / `asnDrop` | integer / string / object \| null | asn → `asn` entity + `hosted_in_asn`; the rest → untrusted (asnDrop seen null live 2026-11-03) |
| `isp` | string \| null | untrusted |
| `networkType` | residential \| datacenter \| vpn \| tor \| unknown | typed `ipdb.network_type` (enum enforced) |
| `abuseContact` | {email, name, handle} \| string \| null | untrusted (registry free text) |
| `reportUrl` | uri | typed `ipdb.report_url` (http(s) only) |
| `totalReports` / `distinctReporters` | integer | typed `ipdb.total_reports` / `distinct_reporters` |
| `lastReportedAt` | date-time \| null | typed `ipdb.last_reported_at` (ISO 8601 UTC) |
| `blacklistSources` | string[] | typed count `ipdb.blacklist_count`; names → untrusted `blacklist_sources` (clipped, screened). AbuseIPDB appears by name when listed; per-report details are website-only |
| `dnsbl` | {zone, label, listed, codes}[] | typed counts `ipdb.dnsbl_count` / `dnsbl_listed_count`; entries → untrusted `dnsbl` (clipped, screened) |
