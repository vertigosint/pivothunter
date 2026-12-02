---
title: "RIPEstat"
sources: ["backend/tia/gateway/sources/ripestat/client.py", "backend/tia/gateway/sources/ripestat/normalise.py", "https://stat.ripe.net/docs/02.data-api/", "https://stat.ripe.net/docs/data-api/api-endpoints/routing-history/"]
verified_on: 2026-10-30
---

# RIPEstat

RIPE NCC's Data API covers routing (from RIS collectors) and registry data for all regions, not
only the RIPE region.

## The four calls TIA uses

| Call | Input | Gives |
|---|---|---|
| `network_info` | IP | routed prefix + origin ASN(s); unrouted IPs come back empty |
| `as_overview` | ASN (`AS<n>`) | holder name, announced or not, IANA block |
| `prefix_overview` | prefix | announcing ASN(s) with holders, announced or not |
| `routing_history` | IP or prefix | each (prefix, origin ASN) with first/last seen and segment count |

`routing_history` is not offered for an ASN: one AS can return hundreds of kilobytes.

## Reading routing history

- A long, continuous announcement by one ASN is the normal case.
- A **short announcement by a different ASN** (days or weeks) may be a route leak or hijack: the
  recorded 193.0.0.0/21 example shows AS15962 announcing 192.0.0.0/3 in August 2020. Worth noting,
  not proof of malice.
- Only routes seen by at least 10 RIS full-feed peers are returned.

## Fair use (from the docs)

No request cap, but register a `sourceapp` (setting `TIA_RIPESTAT_SOURCEAPP`) above about 1,000
requests a day, and stay under 8 concurrent requests per IP (TIA sends them one at a time).

## Quirks

- ASNs come back as strings in `network_info` and as integers in `prefix_overview`; TIA
  normalises both to `AS<n>`.
- Holder names are chosen by resource holders: untrusted text, kept out of entity values.
