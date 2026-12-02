---
title: "Shodan filters for infrastructure pivots"
sources: ["https://www.shodan.io/search/filters", "skills/pivot-atlas/references/tls-certificate.md", "skills/analyst-notes/references/methodology-and-techniques.md"]
verified_on: 2026-10-30
---

# Shodan filters for infrastructure pivots

Filter names below exist on the official filter reference (checked 2026-10-30). The planner never
writes Shodan syntax: it picks a field and a validated value, and the Shodan renderer (T1.17)
escapes it. Any filter makes `search` cost a credit; `count` stays free.

## By artifact

| Pivot on | Filter | Notes |
|---|---|---|
| TLS certificate hash | `ssl.cert.fingerprint` | **SHA-1 only** (verified live: SHA-256 returns 0 hits). TIA keys certificates by SHA-256 and stores the SHA-1 in `attributes.sha1` |
| Certificate serial | `ssl.cert.serial` | **decimal** integer, as in the banner (crt.sh gives hex: convert) |
| Certificate subject / issuer CN | `ssl.cert.subject.cn`, `ssl.cert.issuer.cn` | |
| JARM | `ssl.jarm` | weak alone (see `infra-pivoting`) |
| JA3S | `ssl.ja3s` | |
| HTML body | `http.html_hash` | analyst example: `http.html_hash:-2091072850` |
| Page title | `http.title` (also `http.title_hash`) | weak alone |
| Favicon | `http.favicon.hash` | |
| Header set | `http.headers_hash` | |
| Server banner | `http.server_hash`, `product`, `version` | |
| SSH | `ssh.hassh`; host key via `ssh` banner search | analyst note: check both the SSH banner hash and the key fingerprint when port 22 is open |
| Network constraint | `asn`, `org`, `net`, `port`, `country` | use as constraints, not as pivots |
| Name | `hostname`, `domain` | |

Not available: `before` / `after` do not appear on the current filter reference
(`TODO(verify)` before relying on date filters).

## Facets

`count` and `search` accept `facets=field[:N]` (e.g. `org`, `asn`, `country`, `port`,
`ssl.cert.issuer.cn`) to summarise results. Use them to decide whether a pivot is noise before
spending credits.
