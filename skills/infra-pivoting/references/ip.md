---
title: "Pivoting from an IP address"
sources: ["skills/pivot-atlas/references/ip-address.md", "skills/analyst-notes/references/methodology-and-techniques.md"]
verified_on: 2026-10-30
---

# Pivoting from an IP address

## First, classify the IP

Before any expansion, decide what kind of address it is. This decides everything else.

- **Shared front-end** (CDN, cloud load balancer, shared hosting): pivots on the IP itself are
  noise. Pivot on what the server *presents* (certificate, page, headers) instead. See `fp-traps`.
- **Dedicated server** (VPS, small hoster, residential): IP-level pivots are meaningful.
- **Routing context**: get the prefix and origin ASN (`ripestat` network_info) and the routing
  history (`ripestat` routing_history) to know who announced it and when.

## Pivots, best first

1. **Services it presents**: certificate served, SSH host key, favicon, body hash, title, headers,
   JARM/JA4S. These describe the *operator's setup* and survive IP changes. (`certificate`,
   `http-fingerprints`)
2. **Domains resolving to it (passive DNS)**: current and historical. Strong on a dedicated IP
   with few domains; noise on shared hosting. Always keep the first/last seen dates and only link
   domains whose window overlaps the seed's activity.
3. **Neighbours**: same netblock or ASN with similar services. Weak alone; useful for small or
   bulletproof-style providers. (`asn-hosting`)
4. **Same open-port set**: weak alone, useful in a composite query.

## Traps

- IPs are **reassigned**: a domain that resolved there two years ago may belong to someone else.
- Cloud IPs rotate quickly; prefer service fingerprints over the address.
- Tor exits, VPN and proxy endpoints carry traffic from many actors.

## TIA sources

- Available: `ripestat` (prefix, ASN, routing history).
- With keys (HR-05): Shodan (services, banners, certs, favicon, JARM), Validin (passive DNS,
  host responses).
