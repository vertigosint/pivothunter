---
name: source-virustotal
description: VirusTotal (API v3, public key) - what it is good and bad at, the analyst's key limits (1 request a day, 31 a month, read live), the read-only calls TIA makes (domain, IP and file reports, passive DNS, and since ADR-0015 file pivots in one request), which relationships a public key may read, and how sandbox noise is filtered. Consult before suggesting any VirusTotal transform; the agent never plans them.
review_status: draft  # written by the coding agent 2026-11-28 (T2.02); waits for the analyst (review queue)
hr: HR-10
sources: ["https://docs.virustotal.com/reference/public-vs-premium-api", "https://docs.virustotal.com/reference/files", "https://docs.virustotal.com/reference/domains-object", "https://docs.virustotal.com/reference/ip-object", "https://docs.virustotal.com/reference/relationships"]
verified_on: 2026-11-28  # official docs read in the analyst's browser and one live call (WannaCry)
---

# VirusTotal

VirusTotal holds verdicts from about 70 engines, sandbox behaviour and passive DNS for files,
domains, IPs and URLs. For infrastructure hunting its value is the **link between a sample and
its network**: what a file contacted in a sandbox, and which files talk to a domain or an IP.

## Good at / bad at

- **Good:** file -> contacted domains, IPs and URLs; file -> parent (executed it), dropped and
  bundled files; domain / IP -> files that communicate with it or name it; passive DNS.
- **Bad:** the analyst's key allows **1 request a day, 31 a month** (`overall_quotas`, read live
  2026-11-28; the documented public allowance is 500 a day): every VirusTotal pivot is manual and
  costs the day. No Intelligence search, no YARA. Embedded, in-the-wild, memory-pattern and
  similar-file relationships, and `downloaded_files`, are **Enterprise only**. Sandbox data is
  noisy: contacted domains include OS telemetry (msn, akamai, OCSP/CRL hosts) and reverse
  lookups.

## How TIA spends it

- Manual only (`planner: never`, analyst 2026-11-21); each transform is one request
  (`quota_requests: 1`), the live quota is read first (free) and `virustotal_daily_limit` backs
  it up. A spent quota skips the pivot (retryable). Results are cached 6 hours.
- GET only: TIA never uploads a file, submits a URL or asks for a rescan (all visible to the
  adversary).
- **Pick the one pivot that answers the question**: a hash -> `virustotal.file_relationships`
  gives the report and five relationships at once; a domain or an IP ->
  `virustotal.domain_files` / `virustotal.ip_files` gives its report and its files.

## Calls

| Transform | Request | Gives |
|---|---|---|
| `virustotal.file_report` | `GET /files/{hash}` | verdicts, names (untrusted), type, first submission |
| `virustotal.file_relationships` | `GET /files/{hash}?relationships=contacted_domains,contacted_ips,contacted_urls,execution_parents,dropped_files,bundled_files` | the report plus the first 20 descriptors of each |
| `virustotal.domain_report` / `virustotal.ip_report` | `GET /domains/{d}`, `/ip_addresses/{ip}` | verdicts, DNS records, certificate, JARM, AS |
| `virustotal.domain_files` / `virustotal.ip_files` | the same with `?relationships=communicating_files,referrer_files` | the report plus the files |
| `virustotal.domain_resolutions` / `virustotal.ip_resolutions` | `/resolutions?limit=40` | passive DNS |

## Graph (ADR-0015)

- `communicates_with`: file -> domain / IP / URL (contacted in a sandbox).
- `references`: file -> domain / IP that its content names (`referrer_files`; not contacted).
- `file_related` with `kind`: `executed` (parent -> sample), `dropped` (sample -> file),
  `bundled` (sample -> file inside it).
- Per relationship, the seed carries `vt_relationships.<name>`: `returned`, `more` when
  VirusTotal has a next page, `sandbox_artefacts` when entries were dropped.
- **Dropped as sandbox artefacts:** loopback and private addresses (the sandbox's network, e.g.
  `127.0.0.1`, `192.168.122.1` on WannaCry) and `*.in-addr.arpa` / `*.ip6.arpa` names.
- A URL becomes an entity only when the descriptor carries its text (a URL object's id is a
  hash). Verdicts are third-party opinions: attributes (`attributes.vt`), never a score.

Read a contacted domain with care: a sample's real C2 sits next to Microsoft, CDN and CA hosts.
Weigh it against the verdicts of the domain itself and against a second source before pivoting.
