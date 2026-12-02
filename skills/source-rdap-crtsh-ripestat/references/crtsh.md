---
title: "crt.sh (Certificate Transparency)"
sources: ["backend/tia/gateway/sources/crtsh/client.py", "backend/tia/gateway/sources/crtsh/normalise.py", "https://crt.sh/"]
verified_on: 2026-10-30
---

# crt.sh (Certificate Transparency)

crt.sh indexes the public Certificate Transparency logs. It has no formal API: TIA uses the web
search with `output=json` (fields and options verified against live responses on 2026-10-29).

## Options

| Option | Effect | Default |
|---|---|---|
| `include_subdomains` | searches `%.<domain>` (all subdomains) | off |
| `exclude_expired` | drops expired certificates | off (history matters for hunting) |
| `deduplicate` | collapses precertificate + leaf pairs | on |

## Row fields

`id` (crt.sh id), `issuer_ca_id`, `issuer_name`, `common_name`, `name_value` (SANs, one per line),
`not_before`, `not_after`, `serial_number`, `result_count`. No fingerprint, no entry timestamp.

## What TIA builds

- `x509_certificate` entities valued `crtsh:<id>` with serial, issuer CA id and validity;
- `domain` entities for valid SAN/CN names (wildcards flagged), `email` entities for e-mail SANs;
- `cert_san_contains` edges carrying the certificate validity window.

Issuer and CN text are kept as untrusted attributes and screened for injection.

## Quirks

- The service is slow and often overloaded: TIA caches 24 h, waits 2 s between calls and retries
  transient failures. Do not plan many crt.sh calls in one wave.
- Popular domains return thousands of certificates: results stop at 500 and the seed entity is
  marked `truncated`. Use `exclude_expired` or a narrower name.
- `name_value` contains junk (spaces, e-mail addresses, odd labels): invalid names are dropped and
  counted in `skipped_names`.
