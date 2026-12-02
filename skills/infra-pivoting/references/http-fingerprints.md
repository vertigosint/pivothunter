---
title: "HTTP and TLS server fingerprints"
sources: ["skills/pivot-atlas/references/fingerprints.md", "skills/pivot-atlas/references/ip-address.md", "skills/analyst-notes/references/methodology-and-techniques.md", "skills/analyst-notes/references/challenge-octopus-c2.md", "skills/analyst-notes/references/challenge-mythic-c2.md"]
verified_on: 2026-10-30
---

# HTTP and TLS server fingerprints

Fingerprints describe **how a server was set up**. Operators reuse setups (templates, kits, C2
defaults) across servers, so fingerprints survive IP and domain changes.

## Fingerprints and what they capture

| Fingerprint | Captures | Typical strength |
|---|---|---|
| HTML body hash | exact response body | strong on custom pages, noise on defaults |
| Favicon hash | the site icon | strong on custom icons |
| HTML title | page title string | weak alone |
| Header set / order (HHHash), `Server` banner | web server stack and config | weak alone, strong for C2-specific values |
| JARM | active TLS handshake behaviour of the server | weak alone (shared by the same TLS stack) |
| JA4S / JA4X | TLS server hello / how the cert was generated | medium; JA4X can point to a tool |
| SSH host key / HASSH | SSH server key / algorithms | host key reuse is strong |

## How to use them

1. Start from the seed server's **most specific** fingerprint (body hash, favicon, unusual
   header), not from the title or JARM.
2. If the fingerprint is common, **add constraints**: port, ASN or hosting provider, certificate
   issuer, title. One composite query beats several broad expansions.
3. For known C2 frameworks, read their defaults (responses, headers, certs) and build the
   fingerprint from them, then test it for over-matching. (`analyst-notes` challenge-mythic-c2,
   challenge-octopus-c2)
4. A full server stack string (e.g. a specific Apache + OpenSSL + PHP version line) can tie an
   actor's servers together when combined with the hosting ASN. (`analyst-notes`
   methodology-and-techniques)

## Traps

- Default pages (web server welcome pages, parked pages, CDN errors, login pages of common
  products) share body hash, title and favicon with countless benign servers.
- JARM alone groups every server using the same TLS library and configuration.
- Values change with software updates: compare within a time window.
