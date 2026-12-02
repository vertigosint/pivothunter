---
title: "CenQL fields allowlisted by the TIA Censys renderer"
sources: ["https://docs.censys.com/docs/censys-query-language", "https://docs.censys.com/reference/v3-globaldata-search-query", "https://docs.censys.com/reference/v3-globaldata-asset-host"]
verified_on: 2026-11-01
---

# CenQL fields allowlisted by the TIA Censys renderer

Field names checked against the Censys Query Language doc and the live v3 host resource
(2026-11-01). Values are rendered by per-field validators in
`backend/tia/gateway/sources/censys/client.py`: text is always double-quoted and quotes,
backslashes and control characters are **refused** (CenQL has escape sequences; refusing is
safer). Clauses join with `and`; `neq` renders as `not (field: value)`; `in` renders a set
`field: {a, b}` (only `host.services.port`).

| Field | Value type | Fills from entity |
|---|---|---|
| `host.ip` | IP or CIDR (quoted) | ipv4, ipv6, netblock |
| `host.autonomous_system.asn` | AS number, bare int | asn |
| `host.services.port` | port, or set `{80, 443}` | — |
| `host.services.protocol` | text, e.g. `"HTTP"` | — |
| `host.services.cert.fingerprint_sha256` | 64-hex, quoted | x509_certificate (its SHA-256 value) |
| `host.dns.names` | domain, quoted | domain |
| `host.location.country_code` | ISO alpha-2, quoted | — |
| `cert.fingerprint_sha256` | 64-hex, quoted | x509_certificate |
| `cert.names` | domain, quoted | domain |
| `cert.parsed.subject_dn` / `cert.parsed.issuer_dn` | DN text, quoted | — |
| `cert.parsed.serial_number` | decimal, quoted | cert_serial |

Live query validation of each field needs an organization (paid) plan — a free PAT gets 403 on
search (verified 2026-11-01). `TODO(verify)` each field with one search once such a key exists,
along with the search-hit envelope (`result.hits[]`, `result.total_hits`, `result.next_page_token`).

Not allowlisted yet: JA3/JA4/JARM (`host.services.tls…`, Adversary Investigation module, paid;
`TODO(verify)` exact field path), favicons (`host.services.endpoints.http.favicons.hash_sha256`,
sha256 — not TIA's mmh3), web properties (`web.…`).
