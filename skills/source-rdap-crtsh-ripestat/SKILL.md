---
name: source-rdap-crtsh-ripestat
description: The three free TIA sources - RDAP (domain registration), crt.sh (Certificate Transparency) and RIPEstat (routing, ASN, prefix history) - what each answers, its limits and quirks. Consult before choosing a transform on them.
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-10, queue #4)
reviewed_by: vertigosint
reviewed_on: 2026-11-05
hr: HR-10
sources: ["backend/tia/gateway/sources/rdap/", "backend/tia/gateway/sources/crtsh/client.py", "backend/tia/gateway/sources/ripestat/client.py", "https://stat.ripe.net/docs/02.data-api/", "https://crt.sh/", "https://data.iana.org/rdap/dns.json"]
verified_on: 2026-10-30
---

# Free sources: RDAP, crt.sh, RIPEstat

No API key, no credit cost: use them first, before keyed sources. All three are passive.

## Which source answers which question

| Question | Source | TIA call |
|---|---|---|
| Who registered this domain, when, with which registrar and nameservers? | RDAP | `rdap` domain lookup |
| Which certificates were issued for this domain / its subdomains? | crt.sh | `crtsh` (`include_subdomains`) |
| Which other names share a certificate with it (SANs)? | crt.sh | `crtsh` |
| Which prefix and ASN announce this IP today? | RIPEstat | `ripestat` `network_info` |
| Who holds this ASN, is it announced? | RIPEstat | `ripestat` `as_overview` |
| Which ASNs announced this IP or prefix over time, and when? | RIPEstat | `ripestat` `routing_history` |

## Core rules

1. **crt.sh shows issuance, not deployment.** A certificate in CT was issued; it says nothing about
   which server presents it. Use a scanner (Shodan) for "where is it served".
2. **crt.sh has no fingerprints.** Rows carry id, serial, issuer, names and validity only. Pivot on
   serial + issuer, or ask for the fingerprint transform for the few certs worth it.
3. **RDAP data is mostly redacted.** Registrar, dates and nameservers are reliable; registrant
   details usually are not available.
4. **Routing history needs a time window.** Compare the announcement dates with the seed's
   activity before linking an IP to an ASN's past.
5. **Large results are truncated.** crt.sh keeps at most 500 certificates and RIPEstat at most 200
   prefix-origin pairs per call; the seed entity says when results were truncated: refine instead.

## References

| Reference | Content |
|---|---|
| `rdap` | Fields TIA extracts, bootstrap, limits |
| `crtsh` | Query options, row fields, quirks |
| `ripestat` | The four calls, field types, fair-use rules |
