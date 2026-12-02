---
title: "Nameserver and mail-server pivots"
sources: ["skills/pivot-atlas/references/domain.md"]
verified_on: 2026-10-30
---

# Nameserver and mail-server pivots

## Nameservers

- **Self-hosted or rare nameservers** (an actor-run NS, or a small provider used by few domains)
  are strong: list the other domains using them.
- **Large DNS providers and registrar default NS** are shared by huge numbers of domains:
  never expand them.
- A **change** of nameserver at the same time on several domains can tie them together.

## Mail servers (MX)

- Same rules: a dedicated MX shared by few domains is a link; a big mail provider is not.
- Phishing domains often have no MX or a default one: absence is not a signal by itself.

## Traps

- Parking providers set their own NS on parked domains (see `fp-traps`).
- Sinkholed domains switch to the sinkhole operator's NS.

## TIA sources

- Available: `rdap` (nameservers in the registration).
- With keys (HR-05): Validin (DNS history); later SecurityTrails (Phase 2).
