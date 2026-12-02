---
title: "Infrastructure assessment structure"
sources: ["CODING_AGENT_PROMPT.md §6.6", "https://archive.dni.gov/files/documents/ICD/ICD-203.pdf"]
verified_on: 2026-10-30
---

# Infrastructure assessment structure

The default report template (`infra_assessment`, T1.22) follows these sections. Write each one
from the graph and its evidence; the template inserts tables (entities, signatures) itself.

## 1. Summary

Key judgment first, with likelihood and confidence: "The 14 servers in cluster C1 are **likely**
operated by the same actor (**Moderate** confidence) [E:12][E:31]." Then scope (seeds, time window,
TLP) in one sentence.

## 2. Clusters

One paragraph per cluster: what ties it together (the strongest links, with their type and time
window), size, hosting pattern, and the judgment about it.

## 3. Key pivots

The few pivots that produced the result, in order: seed → feature → findings, and why each was
considered strong. Mention pivots that were noisy or empty when they matter for the conclusion.

## 4. Confidence and source reliability

The computed confidence per cluster and any argued deviation (one level, justified). The sources
used with their Admiralty reliability, and which judgments rest on a single source.

## 5. Gaps and caveats

Missing sources (no key, quota exhausted), time-window limits, shared-infrastructure doubts,
assumptions. ICD 203 asks to explain how uncertainties affect the judgment.

## 6. Recommended next steps

Concrete actions: pivots worth paying for, continuous-hunting signatures to deploy, sources to
add, questions for the analyst.
