---
title: How TIA writes and uses Athar rules
---

# TIA conventions

- **Code writes every rule**; no model writes YAML or a query. A model proposes typed choices (which fingerprint, which facet value), code builds the rule, checks it and converts it.
- `author: autohunter`; the case's TLP as a `tlp.<level>` tag; `identifies.category` `offensive-tool` for a framework, `c2` for a cluster, unless the analyst sets it.
- **Framework rules** (code analysis): one family rule, one alternative per file (`1 of sel_*`), plus `core` and port variants.
- **Run outcome rules**: one rule per service of a scored cluster, from the ports the sources recorded.
- **Tests** are built by code: a `match` sample from the values, a `no_match` near miss per value, checked against the whole rule.
- **Hunt signatures** (`hunt_agent@v3`): each condition names a fingerprint of the brief (by reference, `@E12`) or a typed facet value; code derives the Athar condition, picks the engine (Shodan first for its free count; ZoomEye when Shodan cannot take the signature whole, has no credit left, already searched it, or holds the fingerprint on the cluster's hosts only) and runs it as a query step.
- Public rules of the pinned release, for the analyst to read: https://github.com/Athar-HQ/Athar/tree/v0.5.0/rules (DRL 1.1: keep the author, the link and the licence). They are never given to an agent.
