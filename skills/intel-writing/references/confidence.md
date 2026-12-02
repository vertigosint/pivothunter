---
title: "Justifying analytic confidence"
sources: ["https://archive.dni.gov/files/documents/ICD/ICD-203.pdf", "CODING_AGENT_PROMPT.md §6.5", "skills/infra-pivoting/SKILL.md"]
verified_on: 2026-10-30
---

# Justifying analytic confidence

ICD 203: confidence rests on the logic and evidence behind a judgment, including the quantity and
quality of sources. In TIA the level is computed by the rule engine (T1.21, analyst-tuned under
HR-14); this reference is about **explaining** it.

## What each level means here

| Level | Typical basis |
|---|---|
| **High** | several strong, independent links (different pivot types and sources), consistent time windows, no shared-infrastructure doubt |
| **Moderate** | at least one strong link plus corroboration, or several medium links that agree; some gaps |
| **Low** | single source or single pivot type, weak or noisy links, or major gaps |

## Wording

- "**High** confidence: the certificate reuse [E:4], the shared SSH host key [E:9] and the
  overlapping registration window [E:15] come from three independent pivots and two sources."
- "**Low** confidence: the link rests only on a JARM match [E:7], which many unrelated servers
  share."

## Arguing for a different level

You may propose one level up or down. State the reason in one sentence, tied to evidence (e.g. a
strong link the rules under-weight, or a shared-hosting doubt they missed). The analyst sees the
computed and the proposed level side by side.
