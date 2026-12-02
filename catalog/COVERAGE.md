# Transform coverage vs Pivot Atlas (T1.12)

Each row is a pivot from `skills/pivot-atlas/references/` (upstream commit 37d69042). It maps to
the catalog transforms that cover it, or explains the gap and the source that would close it.
`tests/test_transforms.py` checks that every transform id in this table exists and that every
catalog transform appears here.

**Status (2026-11-08):** 46 transforms over RDAP, crt.sh, RIPEstat, Shodan (incl. the free passive DNS endpoints `/dns/resolve` + `/dns/domain/{d}`, T2.14), live DNS (DoH),
VirusTotal (read-only, public API: 4/min, 500/day, capped by `virustotal_daily_limit`), Censys
Platform v3 (T2.01: every action costs 1 credit; a free PAT can only look up hosts and
certificates — search answers 403 without an organization ID, verified live 2026-11-01),
urlscan.io (T2.04: search only, never a scan submission; 1,000 searches/day capped by
`urlscan_daily_search_budget`; the free account searches the last 365 days,
`search_date_limit_days`, verified live 2026-11-01) and ip-db.com (T2.15: `GET /check/{ip}`
lookup only — no `/report`, `/blacklist` or `/feed.txt`; 1,000 checks/day free per account,
local cap `ipdb_daily_request_budget`, provider 429 = retryable skip; planner-eligible per
analyst decision 2026-11-03). Docs + OpenAPI checked 2026-11-03; live call TODO(verify) once the
`ipdb` key is stored). T2.18.d (ADR-0006) added `shodan.http_header_to_hosts` (full-text phrase
on a cleared `http_header` token); T2.19.a added `shodan.cert_issuer_cn_to_hosts` (issuer CN token).
T2.21 (2026-11-21) added Modat Magnify: host lookups are free (uncounted, checked live), each
search spends one of the free key's 100 searches a month and returns at most 10 hosts, capped per day
by `modat_daily_search_budget`; the agent plans them all (analyst 2026-11-21). T2.22 added Netlas:
every transform counts first (1 request, no coin) and searches only within one page of 20
(analyst 2026-11-21); certificate fields need a paid plan (403 on the free key, checked live).

Gaps fall into three groups:
- **Waiting for keys:** Validin (pDNS, host responses) is pending HR-05.
- **Planned in Phase 2:** VirusTotal relationships beyond resolutions (communicating /
  referring files) once checked against the public API. Censys search transforms exist but
  need an organization (paid) plan to run.
- **Out of scope:** samples and clients belong to Workflow B.

| Pivot Atlas page | Pivot | TIA transform(s) | Gap / missing source |
|---|---|---|---|
| domain | Domains with similar names | – | needs a name-pattern search (Validin): T1.11; urlscan finds contacted domains, not name patterns |
| domain | IPs where a scanner saw this name served | `netlas.domain_responses`, `zoomeye.domain_services` (name and subdomains) | counted (ZoomEye: probed) first; a shared name is counted, not searched |
| domain | Scans that contacted it (redirect chains included) | `urlscan.domain_scans` | full scan details (lists/verdicts) need the Result API, not fetched: search only (T2.04) |
| domain | Scans of the site itself (final page on this domain) | `urlscan.page_domain_scans` | |
| domain | Domains with same TLD | – | not a pivot on its own (constraint only) |
| domain | Domains with same registrar | `rdap.domain_registration`, `virustotal.domain_report` | reverse registrar search needs Validin / WHOIS history |
| domain | Domains with similar registrant details | `rdap.domain_registration` | registrant data mostly redacted (GDPR); reverse search needs Validin |
| domain | Domains registered in same timeframe | `rdap.domain_registration` | dates are recorded; time-window search needs Validin |
| domain | Domain with same URL path | `urlscan.url_scans` (exact URL) | path-pattern search (`filename` wildcard) not in the catalog yet |
| domain | Certificates listing it as CN | `crtsh.domain_to_certs`, `crtsh.subdomains_via_certs` | |
| domain | Nameservers it uses | `rdap.domain_registration`, `virustotal.domain_report`, `shodan.domain_dns_records` (Shodan DNS DB, free); active only: `dns.domain_ns` | |
| domain | IP address to which it resolves | `shodan.domain_resolve` (Shodan's own DNS DB — free, no query credit, passive, verified live 2026-11-01), `virustotal.domain_report` (last DNS records); active only: `dns.domain_resolve` | live DNS is opt-in (`TIA_ACTIVE_TRANSFORMS`) |
| domain | IP addresses to which it previously resolved | `shodan.domain_dns_records` (A/AAAA with last_seen, free), `virustotal.domain_resolutions` | VT: latest 40 only; Validin pDNS for depth (T1.11) |
| domain | Samples that reference or query it | – | VirusTotal relationships (T2.02) |
| ip-address | Domains resolving to it | `shodan.ip_host` (PTR / hostnames), `censys.ip_host` (passive DNS names + PTR); active only: `dns.ip_ptr`, `dns.ipv6_ptr` | historical forward records need pDNS: `virustotal.ip_resolutions` |
| ip-address | Domains that previously resolved to it | `virustotal.ip_resolutions` | latest 40 only; Validin pDNS for depth (T1.11) |
| ip-address | Addresses in same ASN | `ripestat.ip_network`, `ripestat.ipv6_network`, `ripestat.asn_overview` | ASN is a constraint, not a pivot (infra-pivoting) |
| ip-address | Addresses with similar registration details | `ripestat.ip_network` | RIR WHOIS org search not built |
| ip-address | Addresses with historically similar registrant details | `ripestat.ip_routing_history`, `ripestat.prefix_routing_history` | routing history only |
| ip-address | Addresses with same open ports | `shodan.ip_host` | port-set search = composite query (T1.17) |
| ip-address | Clients connecting to / from it, same client fingerprint | – | needs traffic data (Workflow B / Falcon) |
| ip-address | User agents identifying it | – | out of scope for passive infra hunting |
| ip-address | Servers hosted by it | `shodan.ip_host`, `shodan.ipv6_host`, `censys.ip_host`, `censys.ipv6_host`, `modat.ip_host`, `modat.ipv6_host` (free), `netlas.ip_responses`, `netlas.ipv6_responses`, `zoomeye.ip_services`, `zoomeye.ipv6_services` | |
| ip-address | Hosts whose passive DNS names a domain | `censys.domain_to_hosts` | org plan needed (free PAT: 403 on search) |
| ip-address | Servers with same fingerprint (JARM) | `shodan.jarm_to_hosts` | JA4/JA4X live in Censys' Adversary Investigation module (paid): not reachable with the analyst's free PAT; TODO(verify) field path `host.services.tls` |
| ip-address | Servers with same title | – | title search = composite query (T1.17); titles are untrusted text |
| ip-address | Servers with same banner or headers | `shodan.headers_hash_to_hosts` | |
| ip-address | Servers with same favicon | `shodan.favicon_to_hosts`, `modat.favicon_to_hosts`, `zoomeye.favicon_to_hosts` | same mmh3 algorithm on all three (checked live 2026-11-21; ZoomEye's `iconhash` 2026-11-28) |
| ip-address | Servers with similar content | `shodan.body_hash_to_hosts` | exact body hash only; similarity search needs Validin / urlscan |
| ip-address | Scans that contacted this address | `urlscan.ipv4_scans`, `urlscan.ipv6_scans` | |
| ip-address | Reputation: abuse score, blacklist/DNSBL matches, network type (VPN/Tor/hosting), ASN, geo, abuse contact | `ipdb.ipv4_check`, `ipdb.ipv6_check` | `/blacklist` pool and `/feed.txt` not used (60/h; the feed only accepts `?key=` in the URL); `POST /report` never called |
| ip-address | Servers with same URL path | `urlscan.url_scans` | exact URL only; path-pattern search not in the catalog yet |
| asn | Scans that contacted this ASN | `urlscan.asn_scans` | huge fan-out, aggregated above the threshold |
| url | Scans of this exact URL | `urlscan.url_scans` | |
| ip-address | Certificates served by it | `shodan.ip_host`, `virustotal.ip_report` | |
| ip-address | Samples (reference / communicate / stored) | – | VirusTotal (T2.02) |
| tls-certificate | Servers serving it | `crtsh.cert_fingerprint` → `shodan.cert_to_hosts`; `censys.cert_sha256_to_hosts` (SHA-256, no SHA-1 needed); `modat.cert_to_hosts` (SHA-256); `zoomeye.cert_to_hosts` (SHA-1, live 2026-11-28) | Censys search needs an org (paid) plan; free PAT: Shodan only |
| tls-certificate | Domains matching its CN | `crtsh.domain_to_certs` | |
| tls-certificate | Certificates with same CN | `crtsh.domain_to_certs` | |
| tls-certificate | Certificate details and SANs | `censys.cert_lookup` | |
| tls-certificate | Certificates with similar subject details | `shodan.cert_cn_to_hosts` (subject CN token), `modat.cert_cn_to_hosts`, `zoomeye.cert_cn_to_hosts` (exact subject CN), `shodan.cert_org_to_hosts` (O token, Shodan `ssl` text) | T2.18.b (ADR-0006): CN/O become `cert_cn` / `cert_org` tokens once screened; Censys cert search (`cert.parsed.subject_dn`) still needs an org plan |
| tls-certificate | Certificates issued from the same machine (subject / issuer OU) | `shodan.cert_ou_to_hosts` (OU token, Shodan `ssl` text) | ADR-0008: mkcert writes `user@machine` in the OU; `ssl` full text verified live 2026-11-13 (free count). Censys OU not mapped yet (no verified field) |
| tls-certificate | Certificates registered with same CA | `shodan.cert_issuer_cn_to_hosts` (issuer CN token, offered only for tokens seen as an issuer), `modat.cert_issuer_cn_to_hosts`, `zoomeye.cert_issuer_cn_to_hosts` (exact issuer CN) | T2.19.a: useful for a private or self-made CA (mkcert); public CAs are hidden noise. Censys cert search still needs an org plan |
| tls-certificate | Certificates registered in the same timeframe | – | Censys cert search, org plan needed |
| fingerprints | Certificate hash | `crtsh.cert_fingerprint`, `shodan.cert_to_hosts` | |
| fingerprints | HTML response body hash | `shodan.body_hash_to_hosts` (mmh3), `modat.body_hash_to_hosts`, `netlas.body_hash_to_hosts` (SHA-256) | the two engines hash differently (checked live 2026-11-21): a value only matches its own scheme |
| fingerprints | JARM | `shodan.jarm_to_hosts`, `modat.jarm_to_hosts`, `netlas.jarm_to_hosts`, `zoomeye.jarm_to_hosts` | weak alone |
| fingerprints | JA4+ | – | Censys Adversary Investigation module (paid); TODO(verify) field path |
| fingerprints | HHHash | `shodan.headers_hash_to_hosts` | Shodan headers_hash is its own scheme, not HHHash |
| fingerprints | HASSH | – | Shodan has an ssh.hassh filter; transform pending an SSH-hassh entity type |
| fingerprints | Banner hash (SSH, FTP and other non-HTTP services) | `shodan.banner_hash_to_hosts` | T2.18.b: `banner_hash` from Shodan's banner `hash`; HTTP banners skipped (their Date header changes the hash on every scan) |
| fingerprints | HTTP header value (e.g. `Server: NetDNA-cache/2.2`) | `netlas.http_header_to_hosts`, `zoomeye.http_header_to_hosts` (exact Server value), `shodan.http_header_to_hosts` (T2.18.d: a cleared `http_header` token is searched as a Shodan full-text phrase — the text pseudo-field, free count first; live-verified 2026-11-05) | native queries (T2.18.d) also express it as a quoted full-text phrase; the header stack still reduces to `shodan.headers_hash_to_hosts` via the headers_hash facet (reflex 8) |
| fingerprints | File hash | `virustotal.file_report`, `urlscan.file_hash_scans` (SHA-256 of a downloaded file) | VT: verdicts and names only (never uploads); urlscan needs the SHA-256 |
| fingerprints | File hash -> what it contacted, its parents, dropped and bundled files | `virustotal.file_relationships` | ADR-0015: one request (report + first 20 descriptors per relationship); embedded / in-the-wild relationships are VT Enterprise only |
| domain | Files that communicate with it or name it | `virustotal.domain_files` | ADR-0015: `communicating_files`, `referrer_files` (public API); `downloaded_files` is Enterprise only |
| ip-address | Files that communicate with it or name it | `virustotal.ip_files` | ADR-0015: as `virustotal.domain_files` |
| fingerprints | IP address feature vector | – | not available in MVP sources |
