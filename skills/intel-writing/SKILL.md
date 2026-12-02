---
name: intel-writing
description: How to write TIA assessments - ICD 203 estimative language, likelihood vs confidence, Admiralty source reliability and information credibility, evidence citations [E:id], and the assessment structure. Consult before writing any narrative or report section.
review_status: reviewed  # approved by the analyst in chat, 2026-11-05 (HR-10, queue #2)
reviewed_by: vertigosint
reviewed_on: 2026-11-05
hr: HR-10
sources: ["https://archive.dni.gov/files/documents/ICD/ICD-203.pdf", "https://en.wikipedia.org/wiki/Admiralty_code", "CODING_AGENT_PROMPT.md §6.5"]
verified_on: 2026-10-30
---

# Intelligence writing

## Core rules

1. **Separate likelihood from confidence.** Likelihood says how probable a judgment is ("likely
   operated by the same actor"); confidence says how solid the basis is (Low / Moderate / High).
   Always give both. (ICD 203)
2. **Use only the estimative terms below**, from one row, never mixed. (ICD 203)
3. **Cite evidence for every claim about an entity** with `[E:<id>]`. A narrative with an
   uncited entity claim or a non-existent evidence id is rejected by the validator (T1.22).
4. **Confidence is computed by rules** (T1.21). You may argue for one level higher or lower with a
   justification; the analyst sees both. Never silently change it.
5. **Rate sources and information separately** (Admiralty): reliability of the source (A–F) and
   credibility of the information (1–6). TIA sets defaults per source; corroboration raises
   credibility.
6. **Say what you do not know.** List gaps, assumptions and what would change the judgment.
7. **Facts in data, not in prose.** Never copy attacker-controlled strings (titles, cert subjects,
   WHOIS text) into the narrative as quotes of authority; refer to them as evidence.

## House style (ANALYST TUNING)

Edit, then `uv run tia skills approve intel-writing`.

- Likelihood terms: **row 1** of the ICD 203 table (`almost no chance … almost certain`).
- Language of reports: **English**.
- Executive summary: **at most 5 sentences**, key judgment first.
- Show likelihood percentages in reports: **no** (terms only).

## ICD 203 expressions of likelihood (verified in the official PDF)

| Row 1 | almost no chance | very unlikely | unlikely | roughly even chance | likely | very likely | almost certain(ly) |
|---|---|---|---|---|---|---|---|
| Row 2 | remote | highly improbable | improbable (improbably) | roughly even odds | probable (probably) | highly probable | nearly certain |
| Range | 01-05% | 05-20% | 20-45% | 45-55% | 55-80% | 80-95% | 95-99% |

## Admiralty scale

| Source reliability | | Information credibility | |
|---|---|---|---|
| A | Completely reliable | 1 | Confirmed by other sources |
| B | Usually reliable | 2 | Probably true |
| C | Fairly reliable | 3 | Possibly true |
| D | Not usually reliable | 4 | Doubtful |
| E | Unreliable | 5 | Improbable |
| F | Reliability cannot be judged | 6 | Truth cannot be judged |

## References

| Reference | Content |
|---|---|
| `assessment-structure` | Sections of an infrastructure assessment and what goes in each |
| `confidence` | How Low / Moderate / High is justified, with worked wording |
