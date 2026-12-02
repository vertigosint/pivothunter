---
title: "Composite Shodan patterns"
sources: ["skills/analyst-notes/references/methodology-and-techniques.md", "skills/analyst-notes/references/challenge-octopus-c2.md", "skills/analyst-notes/references/challenge-mythic-c2.md", "skills/pivot-atlas/references/tips.md"]
verified_on: 2026-10-30
---

# Composite Shodan patterns

Patterns the analyst uses, expressed as composite-query clauses (field + validated value). They
illustrate *which features to combine*, not literal queries.

## Hypothesis refinement (analyst-notes methodology)

Add one hypothesis-backed constraint at a time and recount:

1. redirect behaviour (HTTP 302 to a default site) →
2. + hosting organisation (`org`, resilient provider) →
3. + server stack (`product` / banner, OS) →
4. check each remaining host elsewhere (VirusTotal) before linking.

## C2 framework fingerprint

From the framework's code or docs, take the default response features (status, headers,
body hash, certificate) and combine them: e.g. a C2-specific `Server` header value + its
`http.html_hash`, then count to test for over-matching. (`analyst-notes` challenge-octopus-c2,
challenge-mythic-c2)

## Exclusions

Pair inclusions with exclusions when a feature is mostly shared (Pivot Atlas tips: *use both
inclusion and exclusion*): e.g. exclude the dominant CDN organisation found by a facet.

## Server stack + ASN

A full version string (web server + OpenSSL + PHP) on a small hosting ASN can group an actor's
servers deployed from the same template. (`analyst-notes` methodology, Kimsuky example)
