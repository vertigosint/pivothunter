---
title: "Censys (CenQL) query syntax cheat sheet"
author: coding-agent  # analyst asked the agent to build it (2026-11-05, HR-26); analyst supplied the official example queries
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-26)
hr: HR-26
reviewed_by: vertigosint
reviewed_on: 2026-11-05
sources: ["https://docs.censys.com/docs/censys-query-language"]  # + the Platform search UI "Example Queries" list, supplied by the analyst 2026-11-05
verified_on: 2026-11-05  # official doc + official example queries; the free PAT cannot search (403); the analyst confirmed two fields in the platform
---

# Censys query syntax (CenQL, Platform v3)

TIA parses, validates and re-renders every query (ADR-0006). **Search needs an organization
(paid) plan.** The analyst's free PAT can only look up hosts and certificates. Field paths below
come from the official doc and the platform's own example queries, but none was run live.

**What TIA accepts (T2.18.f, AND/NOT subset):** `field: value` (contains), `field = "value"`
(exact; numbers quoted), `and` between clauses (juxtaposition is AND too), `not field: value`
and the canonical `not (field: value)`, sets `field:{80, 443}` on set fields, quoted full-text
terms (`'…'`, `"…"`, backticks), and `field:@E12` entity references in the planner. TIA refuses
`or`, regex `=~`, comparisons, nested `field: (…)`, bare unquoted full-text words and unknown
fields (the refusal names the allowed ones). The canonical render always writes explicit `and`.

## Grammar (official CenQL doc)

| Rule | Example |
|---|---|
| `field: value`: case-insensitive, **tokenised containment** (tokens in order) | `host.services.cert.names: "example.com"` (contains) |
| `field = value`: **exact**, case-sensitive for strings | `host.services.cert.names = "example.com"` (exactly) |
| `field =~ "regex"`: matches any part of the value; `^`/`$` only at the ends; backslashes doubled inside quotes | `host.services.cert.parsed.subject.common_name =~ ".*\\.onion"` |
| `<`, `>`, `<=`, `>=` on numbers, dates, IPs, strings; numbers and dates are quoted | `web.endpoints: (http.status_code >= "200" and http.status_code <= "204")` |
| Numbers are quoted in the examples | `host.services.port = "22"` |
| `field: *` means any non-zero value | |
| `and`, `or`, `not` (case-insensitive). Precedence is not documented, so **always use parentheses** | `(a and b) or (c and d)` |
| Set of values | `not host.services: (not port: {80, 443})` |
| **Nested match**: all criteria on the **same** object (service, endpoint, header) | `host.services: (port = "22" and protocol = "SSH")` |
| Nesting goes several levels deep (a header is a key/value object) | `host.services.endpoints: (http.status_code = 302 and http.headers: (key = "Location" and value: "google.com"))` |
| Full text: a bare quoted term searches every field | `"example.com"` |
| Quotes: `'…'` or `"…"` (escapes allowed) or backticks (no escapes) | |
| A CIDR on `host.ip` must be quoted | `host.ip: "1.1.1.0/24"` |

## Two datasets

- **`host.*`**: an IP and its services. This is the infrastructure pivot space.
- **`web.*`**: web properties (name + port), with endpoints, TLS chain, labels and software.
  This is useful when the actor hides behind shared hosting or a CDN.

## Fields for infrastructure pivots (from the official examples)

| Pivot on | Field | Example |
|---|---|---|
| IP / subnet | `host.ip` | `host.ip: "1.1.1.0/24"` |
| AS number | `host.autonomous_system.asn` | `host.autonomous_system.asn = "13335"` (the official example writes the number into `.name`, see *Pitfalls*) |
| AS name | `host.autonomous_system.name` | `host.autonomous_system.name: "cloudflare"` |
| Country / city / province | `host.location.country` (name), `.country_code` (ISO alpha-2), `.city`, `.province` | `host.location.country = "Canada"`, `host.location.country_code: "CA"` |
| Port / protocol | `host.services.port`, `host.services.protocol` | `host.services: (port = "22" and protocol = "SSH")` |
| Software, OS | `host.services.software.vendor`, `.product`; `host.operating_system.product` | `host.services.software.product = "gsoap"` |
| HTML title | `host.services.endpoints.http.html_title` | `= "Welcome to nginx!"` |
| HTML body (text) | `host.services.endpoints.http.body` | `=` exact, `:` contains, `=~` regex |
| Body hash | `host.services.endpoints.http.body_hash_sha1` | 40-hex SHA-1 (not Shodan's mmh3 `http.html_hash`) |
| HTTP status | `host.services.endpoints.http.status_code` | `= "200"` |
| HTTP header | `host.services.endpoints.http.headers: (key = "…" and value: "…")` | `(key = "Server" and value: "NetDNA-cache/2.2")` |
| Cert names (SAN/CN) | `host.services.cert.names` | `: "example.com"` |
| Cert subject / issuer DN | `host.services.cert.parsed.subject_dn`, `.issuer_dn` | `= "localhost"` |
| Cert subject / issuer CN | `host.services.cert.parsed.subject.common_name`, `.issuer.common_name` | `= "WIN-JG1E0O7FSBS"` |
| Wildcard certificates | `host.services.cert.parsed.subject.common_name =~ "^\\*\\."` | CN starting with `*.` |
| TLS certificate fingerprint | `host.services.cert.fingerprint_sha256` (TIA) or `host.services.tls.fingerprint_sha256` (example) | 64 hex; both confirmed by the analyst |
| Labels | `host.services.labels.value` | `OPEN_DIRECTORY`, `LOGIN_PAGE`, `WAF`, `WEB_SERVER`, `PROXY_SERVER`, `HONEYPOT`, `VOIP`, `MEDICAL` |
| Web property header | `web.endpoints.http.headers: (key: "…" and value: "…")` | `(key: "X-Powered-By" and value: "PHP/5.6")` |
| Web property TLS chain | `web.tls.presented_chain.issuer_dn` | |
| Web property software / labels | `web.software.product`, `.vendor`; `web.labels.value` | |

Still `TODO(verify)` on the platform data definitions, because they are not in the examples:
- JARM / JA4X;
- SSH host-key fingerprint;
- raw service banner;
- certificate subject O.

## Fields TIA allowlists today

See `cenql-fields.md`. Two of them looked inconsistent with the official examples. **The analyst
confirmed on 2026-11-05, in the platform, that both work:**
- **`host.services.cert.fingerprint_sha256`** (TIA) works. The example's
  `host.services.tls.fingerprint_sha256` also exists.
- **`host.location.country_code`** (TIA, ISO alpha-2) works, alongside `host.location.country`
  (full name).

## Patterns that work

- **Use the nested form** whenever two features must sit on the same service (a port and its
  certificate, a status and a header). Plain `and` can match two different services of the host.
- **Header pivot**: a header name and value in one nested clause, for example a C2's custom
  `Server` value. Censys can search header text directly, unlike Shodan, where it is a
  full-text phrase.
- **Redirect pivot**: status 302 plus a `Location` header containing the decoy site (from the
  official example). This matches the course reflex on redirectors.
- **Exact host profile**: "only ports 80 and 443 open" is
  `host.services.port: "80" and host.services.port: "443" and not host.services: (not port: {80, 443})`.
  A strict port set is a cheap template fingerprint.
- **Use `=` for a known exact value** (a CN token, a header value) and `:` for discovery.
- **Labels as a filter**: `OPEN_DIRECTORY` ANDed with an AS or certificate clause finds exposed
  staging servers (course *Open directories* method).

## Pitfalls

- **Every search costs 1 credit**, and TIA asks for credit confirmation. The free PAT cannot
  search at all.
- **One official example puts an AS number into `host.autonomous_system.name`.** Use
  `host.autonomous_system.asn` for the number.
- **`:` on certificate names uses a subdomain analyser.** For a partial name, use `=~`.
- **In a regex inside double quotes, write `\\.` for a literal dot.**
- **Aliases (`product`, `vendor`…) do not work inside nested queries.** Write the full path.
- **Hashes differ from Shodan:** Censys body hash is SHA-1 and its favicon hash is SHA-256, so
  a Shodan mmh3 value will not match.
