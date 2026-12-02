---
title: "False-positive traps and when to stop"
sources: ["skills/pivot-atlas/references/tips.md", "skills/analyst-notes/references/tooling.md", "CODING_AGENT_PROMPT.md §6.4 rule 3"]
verified_on: 2026-10-30
---

# False-positive traps and when to stop

TIA filters known noise deterministically before the planner sees results (noise lists in
`config/noise/`, T1.13, analyst-maintained under HR-08). This reference is for the cases those
lists do not catch.

## Shared infrastructure

| Trap | Why it misleads | What to do |
|---|---|---|
| CDN / cloud front-ends | one IP serves thousands of customers | pivot on what the server presents, not the IP |
| Shared web hosting | passive DNS lists unrelated tenants | treat the IP as a fan-out node |
| Parking pages | identical page, NS and sometimes cert across many domains | drop parking-provider pivots |
| Sinkholes | researchers take over malicious domains | the sinkhole operator is not the actor |
| Default pages and certs | web server, appliance and framework defaults | require a custom feature |
| Free subdomain / dynamic DNS services (No-IP names such as `*.servehttp.com`, `*.sytes.net`) | the parent domain is the provider | pivot on the full name only |
| Hoster reverse DNS and auto-generated host names (`dedicated.<hoster>`, cPanel `a-b-c-d.cprapid.com`) | the hoster names every customer's server alike | never a link; only the IP an auto-generated name encodes is a lead |
| Framework default responses (FastAPI's `{"detail":"Not Found"}` 404, a stock nginx page) | every app on that framework answers the same | corroboration only |
| Fingerprints of the tool, not the operator (JA4X of a tool's stock certificates, JARM of a default TLS stack) | identical for every user of the tool | corroboration only |
| Recurring netblock or hoster across a cluster | legitimate tenants share the same /24 | rank candidates with it, never include them on it |
| Privacy-protected registration | same privacy contact for millions | never a link |

## Signals that a pivot is noisy

- The result count exceeds the transform's fan-out threshold.
- Results span many unrelated ASNs, countries and registration years with no other common
  feature.
- The feature is a known default (see the strength table in `SKILL.md`).

## Use facet analysis

Before trusting a count, group results by ASN, country, port, organisation or product (Shodan
facets, when available). A single dominant bucket that is a CDN or hoster means noise; a small,
consistent bucket means signal. (`analyst-notes` tooling)

## When to stop

Stop expanding a branch when the last pivot was noisy or empty, when results stop overlapping the
seed's time window, or when the budget is reached. Record why: an explained stop is a result.
