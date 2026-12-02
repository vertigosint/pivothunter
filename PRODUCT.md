# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Threat-intelligence analysts and hunters, alone or in a small team, on their own self-hosted instance. They use the tool for long sessions at a desk monitor, next to other consoles (VirusTotal, Shodan, Censys, OpenCTI). They are experts: they know pivots, TLP, ICD 203 and the Admiralty scale, and they want density and precision, not hand-holding.

## Product Purpose

PivotHunter is a self-hosted, agentic workbench for adversary-infrastructure hunting. It covers three use cases:
- **Pivot.** Starting from seed IOCs, an agent pivots across passive sources and produces a pivot graph, clusters with a rule-computed confidence, a cited assessment, Athar rules and STIX exports.
- **Framework.** From the public source code of an offensive framework, it derives the Athar rules that find its servers.
- **Trends.** It follows how many servers the validated rules of chosen frameworks match over time.

Success means the analyst reaches a defensible cluster assessment faster. The analyst must be able to verify every pivot ("how we got here").

## Positioning

The agent shows its reasoning live: every pivot comes with its rationale, cost, fan-out and strength, the analyst can steer or veto, and the analyst's own expertise packs guide the agent. Everything runs locally; keys and data stay on the analyst's machine.

## Operating Context

- **Workflow:** create a case (title, TLP 2.0, tags), paste the seed IOCs (defanged text from reports or tickets), launch a manual, assisted or autonomous run, watch the graph grow, then review the assessment and export.
- **Inspirations named in the spec:** Maltego (entity palette, typed icons, context-menu transforms, property panel) and VirusTotal Graph (clean exploration, expand on click).

## Capabilities and Constraints

- **Stack:** React 19, TypeScript, Vite, Tailwind 4, TanStack Query, Cytoscape.js for the graph; served same-origin through nginx.
- **Security:** strict CSP (no inline scripts, no remote images), every untrusted string rendered as text, never as HTML. The local access-token login is exchanged for a session cookie, with CSRF double-submit.
- **UI language:** English (confirmed).
- **Licence:** Apache-2.0, hosted on GitHub.

## Brand Commitments

- **Name:** PivotHunter (analyst's choice 2026-12-02: a name that says what the tool does). Codename `tia` in the code. Wordmark "Pivot" in ink and "Hunter" in the trace colour. Mark: a lens over a trail of traces leaving by a pivot edge to the next node (`docs/assets/pivothunter-mark.svg`), in the `trace` yellow.
- **Visual direction chosen by the analyst:** "analysis instrument". It is dense and precise, monospace type for indicators, and color reserved for meaning (entity types, TLP, state).
- **Default theme:** dark, for long desk sessions. A light theme stays available.

## Evidence on Hand

No real case data in the repo. Demonstration data must be clearly synthetic (RFC 5737 / 2606 ranges and example domains). Never invent customer names, threat-actor attributions or benchmarks.

## Product Principles

1. **Provenance over prose:** every fact shows its source, when it was retrieved, and why the agent fetched it.
2. **Density with hierarchy:** an expert screen, but the next action is always obvious.
3. **Untrusted data looks untrusted:** attacker-controlled strings are visually quarantined and never interpreted.
4. **The analyst stays in command:** the agent proposes, the analyst approves.

## Accessibility & Inclusion

Keyboard-operable throughout, WCAG 2.2 AA contrast in both themes, and no information conveyed by color alone (TLP and entity types also carry labels).
