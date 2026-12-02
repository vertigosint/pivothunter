---
name: source-zoomeye
description: ZoomEye - what it is good and bad at, the cost model (one point per record returned, no free count; the analyst's key holds about 1,020,000 points), the probe-first policy, the search syntax (`=` contains, `==` exact, `&&`, `!=`, quoted values) and the fields TIA allowlists (certificate fingerprint is the SHA-1, `iconhash` takes Shodan's mmh3), the endpoints TIA uses, and the transforms that call it. Consult before planning any ZoomEye transform.
review_status: draft  # written by the coding agent 2026-11-28 (T2.23); waits for the analyst (review queue)
hr: HR-10
sources: ["https://www.zoomeye.ai/help"]
verified_on: 2026-11-28  # help centre (Search Syntax, API Usage) and live calls with the analyst's key
---

# ZoomEye

ZoomEye (Knownsec) scans IPv4, IPv6 and web assets (domain names) and keeps the **latest scan of
each service** (an IP or a name on a port): banner, raw HTTP header, title, TLS certificate as
text, JARM, JA3S, ASN and hoster. A fourth independent scan next to Shodan, Censys and Netlas,
strong on Asian networks; web assets show which names were served from an IP.

## Good at / bad at

- **Good:** a large allowance (one point per record; the analyst's key: 20,000 points plus
  1,000,000 ZoomEye points, 2026-11-28); certificate-by-SHA-1, JARM, favicon mmh3 (same hash as
  Shodan's), exact subject / issuer CN and exact Server header searches; names served on an IP
  (`domain` of a web asset); a `honeypot` flag per record.
- **Bad:** **no free count**: every answer that returns records is charged (`pagesize: 0` returns
  and charges 10), so TIA probes with one record. The certificate is OpenSSL text with **no
  fingerprint**, so ZoomEye results add no `x509_certificate` (subject and issuer DNs stay
  untrusted text on the service). `header.server.name` came back empty on records whose header
  had a Server line: TIA reads the Server line from the raw header. **An unknown field counts 0
  without an error**: a typo looks like "no hit". On this key, the Professional-plan hashes
  (`iconhash_md5`, `body_hash`, `header_hash`) are not returned (the API calls the plan
  "Community"). Strict rate limit: two requests a second apart answered 429.

## How TIA spends it (analyst 2026-11-28, "Auto, daily cap", caps above Shodan's)

- Every transform **probes** with one record (at most 1 point; the answer carries the total). A
  total of 1 is the whole answer. With 1 < total <= 100 (the fan-out, analyst 2026-11-28) it
  searches exactly that many records (one point each). Above 100, only the total stays on the
  input entity.
- Each pivot is recorded at 2 requests against `zoomeye_daily_request_budget` (default 400 = 200
  pivots a day, at most about 20,000 points; config, ANALYST TUNING); the client also refuses a page when the last answer's
  `billing.remaining` is below its cost.
- **A broad pivot costs one point, so probing is cheap**: use ZoomEye to corroborate a Shodan or
  Netlas lead (same JARM + issuer CN on another scanner) and to read names served on an IP.

## Endpoints TIA uses

| Endpoint | TIA op | Notes |
|---|---|---|
| `POST /v2/search` `{qbase64, page: 1, pagesize, fields, sub_type: all}` | `op=probe` (pagesize 1), `op=search` (pagesize = total) | `code: 60000` on success; `total`; `billing {charged, remaining}` |
| `POST /v2/userinfo` | Settings › Sources › Test | free; TIA reads the plan and the points only (never the username, e-mail or phone it also returns) |

Never used: on-demand scanning (it reaches the target: active), data export, the bug-bounty
search, the vulnerability database, ZoomEyeGPT. The key travels in the `API-KEY` header; a 401
body echoes part of the key, so TIA never reads it out.

## Search syntax and the fields TIA allowlists

`field="value"` contains (case-insensitive) for text, equality for hashes and numbers;
`field=="value"` exact and case-sensitive; `&&` and; `!=` not; `||` or and `( )` grouping exist
but TIA does not render them. Values are always quoted (TIA refuses quotes and backslashes rather
than escaping them). TIA renders every query itself from typed clauses.

| Field | Kind | Checked live 2026-11-28 (count > 0) |
|---|---|---|
| `ip`, `domain` (name and subdomains), `hostname`, `port`, `asn` | values | yes |
| `ssl.jarm` | 62 hex | yes |
| `ssl.cert.fingerprint` | **SHA-1** (the SHA-256 of the same certificate counted 0) | yes |
| `ssl.cert.subject.cn`, `ssl.cert.issuer.cn` | text, `==` in TIA's transforms | yes |
| `iconhash` | Shodan's mmh3 integer, or an MD5 | yes (both) |
| `http.header.server` | text, `==` in TIA's transforms | yes |
| `cidr`, `country`, `title` | documented | TODO(verify) |

## Transforms (catalog/transforms/zoomeye.yaml, all passive, all planned by the agent)

| Transform | Input | Field |
|---|---|---|
| `zoomeye.ip_services` / `zoomeye.ipv6_services` | ipv4 / ipv6 | `ip` |
| `zoomeye.domain_services` | domain | `domain` |
| `zoomeye.cert_to_hosts` | x509_certificate (needs its SHA-1) | `ssl.cert.fingerprint` |
| `zoomeye.jarm_to_hosts` | jarm | `ssl.jarm` |
| `zoomeye.favicon_to_hosts` | favicon_mmh3 | `iconhash` |
| `zoomeye.cert_cn_to_hosts` / `zoomeye.cert_issuer_cn_to_hosts` | cert_cn | `ssl.cert.subject.cn==` / `ssl.cert.issuer.cn==` |
| `zoomeye.http_header_to_hosts` | http_header `Server: …` only | `http.header.server==` |

Records of one IP fold into one host. `rdns` is the hoster's reverse DNS and never becomes a
domain (ADR-0009). Free text (titles, banners, certificate DNs, ISP and organisation names) stays
under `attributes.untrusted`, clipped and screened; only validated values become entities.
