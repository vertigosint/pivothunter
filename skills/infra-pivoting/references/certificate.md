---
title: "Pivoting on TLS certificates"
sources: ["skills/pivot-atlas/references/tls-certificate.md", "skills/pivot-atlas/references/fingerprints.md", "skills/analyst-notes/references/challenge-volt-typhoon-kv-botnet.md"]
verified_on: 2026-10-30
---

# Pivoting on TLS certificates

## What to extract

- **Fingerprint** (SHA-256 or SHA-1): exact identity of the certificate. Pivoting needs only this
  string. `crtsh` rows do not include it; get it from a scanner (servers presenting the cert) or
  an on-demand fingerprint transform for the few certs worth pivoting on (T1.12).
- **Serial number + issuer**: identifies the certificate without the fingerprint.
- **Subject and issuer DN**: custom or odd values (fake organisation, typos, unusual country or
  locality) are strong; framework defaults are not.
- **SANs**: rare combinations of names are strong; the full SAN list of a CDN cert is noise.
- **Validity window**: certificates issued in a burst around the same time can belong together.
- **CA**: weak alone; useful combined with names and timing.

## Two different questions

1. **Which servers present this certificate?** (scan data: Shodan, later Censys). Reuse on a few
   unrelated hosts is a strong link; on hundreds it is a default or shared cert.
2. **Which other certificates look like it?** (Certificate Transparency: `crtsh`): same CN,
   similar subject, same CA in the same timeframe.

## Patterns worth knowing

- Default certificates of offensive tools (for example the Cobalt Strike default self-signed
  cert) identify careless operators. (`pivot-atlas` tls-certificate)
- Self-signed certs with random-looking CNs reused across a botnet (the analyst's Volt Typhoon
  KV-botnet challenge pairs a JARM with a recurring `CN=` value).
- Let's Encrypt is **not** noise by itself; a free cert is still specific to its names. Its
  *fan-out* (many certs per name, many names per cert on platforms) is what creates noise.

## Private and development CAs

Operators often run their own CA (mkcert, an `openssl` CA script, a C2 framework's built-in CA),
sometimes because the implant trusts only that CA. Such a CA writes its creator's names into
every certificate it signs. (Worked case: `docs/research/hunt-tradertraitor-roofdeck.md`, where
mkcert's issuer `user@host` linked 13 C2 servers.)

- **Pivot on the issuer.** Distinct leaf certificates under one issuer mean one CA key reused
  across servers. The digest marks such a token `role=issuer`: query the issuer filter, never the
  subject filter, with it. Each leaf's fingerprint finds about one host, so a certificate-hash
  pivot that stays small is expected, not a dead end.
- **Authority Key Identifier.** When a source shows it, it is the CA key itself: the strongest
  link, and it survives a renamed CA. A distinct leaf under the same key is a new issuance, not
  a copied certificate (a sinkhole or a replay would not hold the CA key).
- **Not in CT.** Certificate Transparency logs only publicly trusted CAs: never search `crtsh`
  for a private-CA certificate. Use CT for the operator's domains that also carry a public
  certificate (for example a domain behind a CDN).
- **SAN names are written by the operator.** They are strong domain leads; `localhost` and
  private addresses in a SAN point to a lab or test certificate.
- **Timing.** Leaves issued in the same minute were generated together; a fresh leaf often
  precedes the server's use by days or weeks.

## Traps

- Shared-hosting and CDN certificates list thousands of unrelated customer names.
- The generic part of a development CA (`O=mkcert development CA`, a framework's default
  organisation) matches every developer using the tool: only the creator-specific part is a
  pivot.
- Precertificate and leaf entries duplicate each other in CT (`crtsh` deduplicates by default).
