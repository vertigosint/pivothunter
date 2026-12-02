---
title: "RDAP"
sources: ["backend/tia/gateway/sources/rdap/", "https://data.iana.org/rdap/dns.json", "https://www.rfc-editor.org/rfc/rfc9083"]
verified_on: 2026-10-30
---

# RDAP

RDAP is the structured, JSON successor of WHOIS (RFC 9083). TIA finds the right registry server
for a TLD through the IANA bootstrap file, then queries `/domain/<name>` there.

## What TIA extracts

- the domain (`ldhName`), validated;
- **nameservers** → `nameserver` entities with `uses_nameserver` edges (hosts validated);
- the **registrar** (display name, clipped and injection-screened) and its **IANA registrar ID**
  → `registrar` entity with a `registered_with` edge.

## Limits

- Registrant details are redacted for most gTLDs; TIA does not extract them yet.
- Some ccTLDs have no RDAP service in the IANA bootstrap: the lookup fails for those TLDs.
- Registration events (creation, expiry dates) are in the RDAP payload but not yet normalised:
  T1.12 should add them for the "registered in the same timeframe" pivot.
- The registrar name is free text from the registry: untrusted, never used as an instruction.
