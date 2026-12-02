---
title: "Pivoting from a domain"
sources: ["skills/pivot-atlas/references/domain.md", "skills/analyst-notes/references/case-nation-state-actors.md"]
verified_on: 2026-10-30
---

# Pivoting from a domain

## First, classify the domain

- **Registrable domain or a subdomain of a shared service?** Pivots on the parent of a free
  subdomain service, dynamic DNS provider or cloud platform domain describe the provider, not the
  actor. Pivot on the full name and on what it resolves to instead.
- **Parked or sinkholed?** Then registration and DNS data describe the parking or sinkhole
  operator. See `fp-traps`.

## Pivots, best first

1. **Certificates listing it** (Certificate Transparency, `crtsh`): reveals sibling SANs and
   subdomains, issuance dates and the CA. Rare SAN combinations are strong.
2. **Resolution history** (passive DNS): IPs it pointed to, with dates. Then pivot from those IPs
   (`ip`), keeping time windows aligned.
3. **Registration** (`rdap`): registrar, creation date, nameservers. Real registrant data is
   strong; redacted data is not. (`whois-registration`)
4. **Nameservers and MX**: strong when self-hosted or rare. (`dns-ns-mx`)
5. **Naming pattern**: campaigns often reuse a scheme (brand + generic word, typosquats,
   sequential names). Combine with registrar and registration window.
6. **URL paths and page content**: shared kit paths or files across domains (urlscan-style data).

## Traps

- Most registrant data is redacted: do not treat "same privacy service" as a link.
- Popular registrars and default nameservers are shared by millions of domains.
- A domain re-registered after expiry has a new owner: check registration dates.

## TIA sources

- Available: `rdap` (registrar, nameservers), `crtsh` (certificates and SANs).
- With keys (HR-05): Validin (passive DNS, host responses); later VirusTotal, SecurityTrails,
  urlscan (Phase 2).
