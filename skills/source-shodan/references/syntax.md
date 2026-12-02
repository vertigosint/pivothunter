---
title: "Shodan query syntax cheat sheet"
author: coding-agent  # analyst asked the agent to build it (2026-11-05, HR-26); analyst added the filter list and examples
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-26)
hr: HR-26
reviewed_by: vertigosint
reviewed_on: 2026-11-05
sources: ["https://www.shodan.io/search/filters", "https://www.shodan.io/search/examples", "https://help.shodan.io/the-basics/search-query-fundamentals", "https://book.shodan.io/getting-started/query-syntax/", "https://blog.shodan.io/understanding-the-shodan-search-query-syntax/"]
verified_on: 2026-11-05  # official pages (filter reference + examples supplied by the analyst) + live /shodan/host/count probes (free)
---

# Shodan query syntax

Every query is checked by TIA before it is sent (ADR-0006): it is parsed, each filter must be on
TIA's allowlist, each value goes through a validator, and the query is re-rendered. Write it the
way you would in the Shodan UI.

## Grammar

| Rule | Example | Source |
|---|---|---|
| A filter is `name:value`, with no space around the colon | `port:7443` | help center, book |
| A simple value needs no quotes; a value with spaces or punctuation goes in double quotes | `product:Apache`, `ssl.cert.issuer.cn:"Pwn3rs Striked"` | examples, help center |
| Terms separated by spaces are AND-ed | `ssl:"Mythic" port:7443` | book |
| Comma-separated values of one filter are OR-ed | `port:22,3333`, `hostname:google.com,facebook.com` | examples |
| Numeric comparison, also in a comma list | `port:>65000`, `port:>1024,<6000` | book |
| `-` before a filter excludes it, including a whole comma list | `ssh -port:22`, `ssl.version:sslv2 -ssl.version:tlsv1,tlsv1.2,tlsv1.3` | examples, live probe |
| A bare word or quoted phrase is a full-text search of the banner's `data` only (the raw response: headers, FTP/SSH greeting…) | `"Server: NetDNA-cache/2.2"`, `"220 pyftpdlib based ftpd ready."` | help center, blog |
| The official examples use protocol words (`ssh`, `HTTP`) as bare words. They are **full text**, not a protocol filter: `ssl.cert.subject.cn:google.com -HTTP` still keeps 4,040 services on 443 | `ssh port:22,3333` | examples + live probe |
| Booleans are `true` / `false` | `has_screenshot:true` | examples |
| Filter names and text values are case-insensitive | `Product:"openssh"` ≈ `product:"OpenSSH"` | live probe |

There is **no escape sequence** inside quotes. TIA always quotes text values and refuses a value
that contains `"`, `\` or a control character.

## Filters for infrastructure pivots

All of these names appear on the official filter reference (checked 2026-11-05). **On TIA today**
means the composite-query allowlist accepts it now (T2.18.d shipped them 2026-11-05, each verified
live with a free count; see `backend/tia/engine/query_native.py`).

| Filter | Value | Example | On TIA today |
|---|---|---|---|
| full text (no filter) | quoted phrase | `"X-Havoc: true"` | yes (T2.18.d: the `text` pseudo-field) |
| `ssl` | text searched over the whole certificate (O, OU, CN, issuer…) | `ssl:"Internet Widgits Pty Ltd"` | yes (T2.18.b: `cert_org` tokens, `shodan.cert_org_to_hosts`) |
| `ssl.cert.subject.cn` / `ssl.cert.issuer.cn` | text; a domain also matches its wildcard certificate (`google.com` finds `*.google.com`) | `ssl.cert.subject.cn:"WIN-JG1E0O7FSBS"` | yes |
| `ssl.cert.fingerprint` | **SHA-1** hex | | yes |
| `ssl.cert.serial` | **decimal** integer | | yes |
| `ssl.cert.pubkey.bits`, `ssl.cert.pubkey.type`, `ssl.cert.alg`, `ssl.cert.expired`, `ssl.cert.extension`, `ssl.chain_count` | number / text / bool | `ssl.cert.pubkey.bits:2048` | yes (T2.18.d) |
| `ssl.version`, `ssl.alpn`, `ssl.cipher.name`, `ssl.cipher.bits`, `ssl.cipher.version` | text / number | `ssl.version:tlsv1.3`, `ssl.alpn:h2` | yes (T2.18.d) |
| `ssl.jarm` | 62 hex | | yes |
| `ssl.ja3s` | 32 hex | | yes |
| `http.favicon.hash` | mmh3, signed int | `http.favicon.hash:-859291042` | yes |
| `http.html_hash`, `http.headers_hash`, `http.server_hash`, `http.title_hash` | signed int | `http.headers_hash:-870841360` | yes |
| `http.dom_hash`, `http.robots_hash` | signed int | | yes (T2.18.d) |
| `http.html` | text in the body | `http.html:"Mythic"` | yes (T2.18.d) |
| `http.title` | text | `http.title:"Mythic"` | yes |
| `http.status` | number | `http.status:404` | yes (T2.18.d) |
| `http.component`, `http.component_category`, `http.waf`, `http.securitytxt` | text | `http.component:bootstrap` | yes (T2.18.d) |
| `hash` | banner hash, signed int (any service: SSH, FTP, HTTP…) | `hash:<int>` | yes (T2.18.b: `banner_hash` of non-HTTP services, `shodan.banner_hash_to_hosts`) |
| `ssh.hassh`, `ssh.type` | 32 hex / key type | | `ssh.hassh` yes |
| `product`, `version`, `os`, `cpe` | text | `product:"OpenSSH"` | `product` yes |
| `asn`, `org`, `isp`, `net`, `ip`, `port`, `country` | typed | `asn:AS20473`, `net:203.0.113.0/24` | `asn`, `org`, `net`, `port`, `country` yes |
| `hostname`, `domain` | domain | `hostname:google.com,facebook.com` | `hostname` yes |
| `cloud.provider`, `cloud.region`, `cloud.service` | text | | yes (T2.18.d) |
| `google_analytics`, `google_tag_manager`, `google_ads`, `meta_pixel`, `tiktok_pixel`, `x_pixel` | full tracking ID (a prefix returns 0) | | no (an ID shared across sites is a strong pivot; `TODO(verify)` exact ID format with a known site) |
| `has_ssl`, `has_ipv6`, `has_screenshot`, `has_vuln` | `true` / `false` | `has_screenshot:true` | yes (T2.18.d) |
| `screenshot.hash`, `screenshot.label` | int / text | `screenshot.label:ics` | not planned |
| `tag`, `vuln` | restricted to higher API plans | `vuln:CVE-2014-0160` | no |

Other sections of the reference are not useful for infrastructure pivots: location (`city`,
`region`, `state`, `postal`, `geo`), `device`, `link`, `scan`, `shodan.module`, `asset`, `all`,
Bitcoin (`bitcoin.*`), NTP (`ntp.*`), SNMP (`snmp.*`) and Telnet (`telnet.*`).

**Not a filter:** there is no `ssl.cert.subject.o` or `ssl.cert.issuer.o`. To search a
certificate's O, use `ssl:"<org>"`.

## Facets (free with `count`)

Live probe 2026-11-05: `count` facets work on `http.headers_hash`, `http.html_hash`, `hash`,
`ssl.cert.subject.cn`, `ssl.cert.issuer.cn`, `http.favicon.hash`, `ssl.jarm` and `http.title`,
as well as `org`, `asn`, `country`, `port` and `product`. Syntax: `facets=name:N`. TIA's
allowlist (T2.18.b): `org`, `asn`, `country`, `port`, `product`, `ssl.cert.issuer.cn`,
`ssl.cert.subject.cn`, `ssl.jarm`, `http.headers_hash`, `http.html_hash`, `hash`.

## Patterns that work

- **Text discovery, then hash.** Start from a text clause (`"Server: X"`, `http.html:"…"`) with
  `count` and facet on `http.headers_hash` / `http.html_hash`. Then search on the dominant hash,
  which is typed and stable (reflex 8).
- **AND weak features until the count is reviewable** (about 10–50), recounting after each
  clause. Example, the Mythic course case: `ssl:"Mythic"` gives 1,344, adding `port:7443` gives
  66.
- **Exclude what a facet shows is shared**: `-org:"<CDN>"`, `-http.status:200`.
- **Off-port services**: a protocol word plus an excluded default port finds services moved off
  their usual port (`ssh -port:22`: 28.8 M, mostly 2222). Add a typed clause (`ssh.hassh`,
  `hash`, `asn`) before it is useful. A certificate on mail ports (25, 143) rather than 443 is
  another lead (`ssl.cert.subject.cn:<domain> -HTTP`, then facet on `port`).
- **Relax one clause at a time** when only known nodes come back (reflex 11).
- **Check prevalence first:** `ssl.cert.subject.cn:"WIN-JG1E0O7FSBS"` matches 1,682 hosts (a
  default RDP-style hostname), so it needs another clause.

## Pitfalls

- **An unknown or misspelt filter is not an error.** Shodan returns `total: 0`, as for
  `ssl.cert.subject.o:"…"` and `foo:bar` (live probe). Distrust a 0 on a new filter.
- A bare word is full text, not a filter. `HTTP` alone matches 389 M services and `ssh` 47 M
  (live probe), so always add a typed clause.
- Tracking-ID filters (`google_analytics`…) need the full ID: a prefix (`UA-`) returns 0.
- Certificate fingerprint = SHA-1 (a SHA-256 returns 0). Serial = decimal (crt.sh shows hex).
- `count` is free. `search` with any filter costs 1 query credit, plus 1 per 100 results past
  page 1.
- Full text only covers the banner `data`. An org name or a country in plain text does not
  search those fields.
- `before:` / `after:` are not on the current filter reference: do not rely on date filters.
