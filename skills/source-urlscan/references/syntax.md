---
title: "urlscan.io query syntax cheat sheet"
author: coding-agent  # analyst asked the agent to build it (2026-11-05, HR-26); analyst supplied the official "Help & Examples" text
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-26)
hr: HR-26
reviewed_by: vertigosint
reviewed_on: 2026-11-05
sources: ["https://docs.urlscan.io/pages/search-api-reference", "https://docs.urlscan.io/apis/urlscan-openapi/search", "https://urlscan.io/search/"]  # + the search page's "Help & Examples" panel, supplied by the analyst 2026-11-05
verified_on: 2026-11-05  # official field reference + Help & Examples + live searches with the analyst's free key (size=1)
---

# urlscan.io query syntax

urlscan search is an **Elasticsearch query string** over past scans. TIA parses, validates and
re-renders every query (ADR-0006). TIA only searches; it never submits a scan.

**What TIA accepts (T2.18.g, query-string subset):** `field:value` / `field:"quoted value"`,
`AND` between terms (juxtaposition is AND too), `NOT field:value`, OR groups inside one field
`field:("a" OR "b")`, and `field:@E12` entity references in the planner. Operators must be
**UPPER-CASE** — lower-case `and`/`or`/`not` are search terms for urlscan and silently return 0,
so TIA refuses them. TIA also refuses a top-level `OR`, top-level parentheses, bare terms
without a field, `field:*` presence, wildcards/regex/fuzzy, and unknown or mis-cased fields
(field names are case-sensitive). Values are always double-quoted on the canonical render, so
reserved characters inside them need no escaping.

## How search behaves (official Help)

- Results are filtered, not scored, and sorted newest first.
- Everything is indexed **lower case**, even though the API returns values with their original
  case.
- **Field names are case-sensitive**, and a field name cannot contain a wildcard.
- **Domain fields index every parent domain.** `domain:google.com` also finds
  `www.google.com`.
- Searches count against your Search API quota, so always use the API key.

## Grammar

| Rule | Example | Source |
|---|---|---|
| `field:value`; always name the field | `page.domain:"example.com"` | Help |
| Default operator between terms is AND | `page.asn:AS24940 date:>now-7d` | Help |
| `AND`, `OR`, `NOT` in **upper case**, grouped with `( )` | `domain:paypal.com AND NOT page.domain:paypal.com` | Help, live probe |
| OR inside one field | `page.domain:(foo.com OR bar.com)` | Help |
| Reserved characters must be escaped with `\` when unquoted: `+ - = && \|\| > < ! ( ) { } [ ] ^ " ~ * ? : \ /` | `page.ip:148.251.0.0\/16` | Help |
| Relative date | `date:>now-7d`, `date:>now-1y`, `date:>now-1M` | Help |
| Date range (`TO`), inclusive | `date:[2020-01-01 TO 2020-02-01]`, `date:[2018 TO 2019]` | Help |
| Field is present | `page.ip:*` | Help |
| Prefix wildcard on a `.keyword` field | `page.url.keyword:https\:\/\/www.paypal.com\/*` | Help |
| Fuzzy match `~` | `page.domain:(paypal.com~ AND NOT paypal.com)` | Help |
| Regex `/…/`, **anchored** to the whole token (implicit `^…$`): add `.*` for a substring | `page.domain:(/payp.*/ AND NOT paypal.com)` | Help |
| Leading wildcards and regex only on supported fields and only when signed in (API key) | | Help, live probe |

TIA always double-quotes a value, so reserved characters inside it need no escaping. TIA
refuses `"`, `\` and control characters inside a value. Wildcard, fuzzy and regex are not on
TIA's allowlist yet (T2.18.d).

## Fields for infrastructure pivots (free plan)

| Field | What | Example |
|---|---|---|
| `page.domain`, `page.apexDomain`, `page.url` | final page after redirects | `page.apexDomain:"example.com"` |
| `task.url`, `task.domain` | URL as submitted | |
| `domain`, `ip`, `asn`, `asnname`, `country`, `server` | **any** resource contacted during the scan | `domain:paypal.com AND NOT page.domain:paypal.com` |
| `page.ip`, `page.asn` (with `AS` prefix), `page.asnname`, `page.country`, `page.ptr` | network of the final page | `page.asn:AS24940 OR page.asnname:hetzner` |
| `page.server` | HTTP `Server` header of the page | `page.server:"NetDNA-cache/2.2"` |
| `page.title` | page title | `page.title:"Mythic"` |
| `page.status`, `page.mimeType` | | `page.status:404` |
| `page.tlsIssuer`, `page.tlsValidDays`, `page.tlsAgeDays` | page certificate | |
| `page.domainAgeDays`, `page.apexDomainAgeDays` | young domains | `page.apexDomainAgeDays:<30` |
| `hash` | SHA-256 of **any** resource downloaded during the scan (script, image, CSS) | `hash:<sha256>` |
| `filename` | requested URL / path of any sub-request | `filename:"wp-content/uploads/"` |
| `files.sha256`, `files.filename` | downloaded files | |
| `date` | scan time | `date:>now-7d` |

Professional plans add `dom.hash`, `text.content`, `content.*`, `links.*`, `verdicts.*` and
others. The free key cannot use them.

## Patterns that work

- **Kit resource hash.** Take the SHA-256 of a distinctive resource on a known phishing or C2
  page, then search `hash:"<sha256>"` to find every scan that loaded it.
- **Embedded, not hosted.** `domain:<d> AND NOT page.domain:<d>` lists sites that load
  something from `<d>` without being `<d>`. Use it to find a kit's or C2's victims or
  front-ends.
- **Path pivot, in the page or in any sub-request:**
  `(page.url:"<path>" OR filename:"<path>") AND date:>now-1M`.
- **Subnet minus the known node:** `page.ip:(203.0.113.0\/24 AND NOT 203.0.113.10)` finds
  neighbours of a known server.
- **Lookalike domains:** fuzzy (`<brand>.com~`) or anchored regex (`/<brand>.*/`), excluding the
  legitimate domain.
- **Hoster:** `page.asn:AS<n> OR page.asnname:<name>` (the ASN needs its `AS` prefix).
- **Recent only.** Add `AND date:>now-90d` to stay on live infrastructure.

## Pitfalls

- **Lower-case `and` / `or` are not operators.** They become search terms, and with the default
  AND the query silently returns 0 (live probe).
- **Mixing `OR` and `AND` without brackets is ambiguous** in Elasticsearch query strings.
  Always bracket the OR group.
- **A regex is anchored:** `/payp/` does not match `paypal.com`, but `/payp.*/` does.
- **An unknown field, or one your plan does not allow, answers 403** "Your current plan does not
  allow you to search field …".
- **`total` stops at 10,000.** Treat 10,000 as "too broad", not as a count.
- **The free plan searches the last 365 days** (`search_date_limit_days`).
- **`domain` / `ip` match any contacted resource**, so a CDN or analytics domain links unrelated
  scans. Use `page.*` to mean "the site itself".
