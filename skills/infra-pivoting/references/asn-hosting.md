---
title: "ASN, netblock and hosting-provider pivots"
sources: ["skills/pivot-atlas/references/ip-address.md", "skills/pivot-atlas/references/tips.md", "skills/analyst-notes/references/methodology-and-techniques.md"]
verified_on: 2026-10-30
---

# ASN, netblock and hosting-provider pivots

## When the network matters

- **Small or niche ASN**: few addresses, so "same ASN" is already selective. Prioritise it over
  common service features. (`pivot-atlas` tips#focus-on-rarity)
- **Resilient or bulletproof-style hosting**: actors pick providers that are slow to act on abuse.
  Use the provider as a *constraint* in a composite query (provider + redirect behaviour + OS),
  as in the analyst's hypothesis-refinement example. (`analyst-notes` methodology-and-techniques)
- **Large cloud and ISP ASNs**: never a pivot on their own; only a filter.

## Routing history

`ripestat` routing_history gives, per prefix, which ASNs announced it and when. Use it to:

- check that an IP belonged to the same network during the seed's activity window;
- spot short-lived or unusual announcements (route leaks, hijacks) around the activity.

## Netblock neighbours

Addresses next to a malicious server in a small allocation, with similar services, can be part of
the same rented block. Weak on its own: confirm with a service fingerprint.

## Traps

- "Bulletproof" is a reputation, not a fact in a data source: do not label a provider without a
  cited source.
- Cloud providers recycle IPs quickly; a neighbour today may be a different customer tomorrow.
