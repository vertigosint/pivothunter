---
name: source-netlas
description: Netlas - what it is good and bad at, the free key's limits (50 requests a day, a count is one; a search costs a coin per result out of 2,500 a month and carries no total; certificate fields need a paid plan), the endpoints TIA uses, the Lucene fields the renderer allowlists, and the transforms that call it. Consult before planning any Netlas transform or composite query.
review_status: draft  # written by the coding agent 2026-11-21 (T2.22); waits for the analyst (review queue)
hr: HR-10
sources: ["https://cdn.netlas.io/netlas-openapi-3.0.json", "https://docs.netlas.io/automation/", "https://docs.netlas.io/knowledge-base/field-reference/responses/", "https://netlas.io/pricing"]
verified_on: 2026-11-21  # OpenAPI, field reference and live calls with the analyst's free key
---

# Netlas

Netlas scans the Internet, by IP and by domain name, and keeps each **response** (one service on
one port and URI) as a document: banner, TLS certificate, JARM, HTTP title, headers and body
hash. A third independent scan next to Shodan and Censys; it also scans **domain names**, so a
search on an IP shows which names were served from it.

## Good at / bad at

- **Good:** a free **count** of any query (1 request, no coin), so a pivot can be judged before
  anything is spent; JARM, body SHA-256 and exact Server header searches; names scanned on an IP
  (`host` of a `host_type: domain` document).
- **Bad:** **50 requests a day** on a free key, counts included; a search returns no total and
  costs 1 coin per document (2,500 a month); **certificate fields answer 403 on a free key**
  (checked live 2026-11-21, and the refused request still counts), so no certificate pivot; the
  favicon is a SHA-256, not Shodan's mmh3, so a Shodan favicon does not pivot here. A shared IP
  has thousands of documents (8.8.8.8: 27,864): counted, never searched.

## How TIA spends it (analyst 2026-11-21, "Count, then search")

- Every transform counts first; it searches only when 0 < total <= 20 (one page). A broad pivot
  costs 1 request and no coin; a useful one 2 requests and at most 20 coins.
- Each pivot is recorded at its worst case (2 requests) against `netlas_daily_request_budget`
  (default 40 a day, config, ANALYST TUNING), so about 10 requests stay for the analyst; the
  live counter (`/users/profile_data/`, free) is read first.
- **Spend requests on pivots that can be narrow:** a body SHA-256, an unusual Server value, a
  framework's JARM on a rare port. An IP of a shared hoster or a common Server value (nginx)
  only returns a count.

## Endpoints TIA uses

| Endpoint | TIA op | Notes |
|---|---|---|
| `GET /api/responses_count/?q=` | `op=count` | `{"count": n}`, exact under 1,000 |
| `GET /api/responses/?q=&start=0` | `op=search` | up to 20 documents, no total; only after a count |
| `GET /api/users/profile_data/` | quota check | free; also Settings › Sources › Test |

Never used: `/api/scanner/` (it starts scans that reach the target: active, refused by design),
downloads, facets, the host summary, WHOIS and certificate collections.

## Query syntax (Lucene) and the fields TIA allowlists

`field:value`, clauses joined with `AND`, `NOT` in front of a clause, `field:(a OR b)` for a set.
Operators are UPPER-CASE (lower-case `and` is a search term). TIA renders every query itself;
native queries are parsed first (no top-level `OR`, wildcards or ranges yet).

| Field | Kind | Checked |
|---|---|---|
| `ip` (quoted), `host` (domain, quoted), `port`, `geo.country`, `whois.asn.number` | values, sets allowed | live counts > 0 |
| `jarm`, `http.body_sha256` | hex | live counts > 0 |
| `http.favicon.hash_sha256` | hex | field reference only (TODO(verify)) |
| `http.headers.server` | text, quoted | live count > 0 |
| `http.title` (phrase), `http.title.keyword` (whole title, exact), `http.body` (full text) | text, quoted | `http.title.keyword` live; the others from the field reference |

Live check (2026-11-21): `ip:"8.8.8.8" AND whois.asn.number:15169 AND geo.country:US AND port:443`
counted 27,863; an unknown field counts 0 without an error, which is why every field is checked
with a count above 0.

## Transforms (catalog/transforms/netlas.yaml, all passive, all planned by the agent)

| Transform | Input | Field |
|---|---|---|
| `netlas.ip_responses` / `netlas.ipv6_responses` | ipv4 / ipv6 | `ip` |
| `netlas.domain_responses` | domain | `host` |
| `netlas.jarm_to_hosts` | jarm | `jarm` |
| `netlas.body_hash_to_hosts` | http_body_hash `sha256:` only | `http.body_sha256` |
| `netlas.http_header_to_hosts` | http_header `Server: …` only | `http.headers.server` (exact value) |

Documents of one IP fold into one host. Free text (titles, AS names, certificate DNs) stays
under `attributes.untrusted`, clipped and screened; only validated values become entities.
