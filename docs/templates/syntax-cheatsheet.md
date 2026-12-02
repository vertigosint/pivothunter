---
# Copy this file to skills/source-<tool>/references/syntax.md (HR-26, ADR-0006 decision 2).
# Public syntax only: no employer material, no TLP:AMBER content, no API key.
title: "<Tool> query syntax cheat sheet"
author: analyst
sources: ["<official syntax/filter page URL>"]
verified_on: YYYY-MM-DD
---

# <Tool> query syntax

## Grammar

How a query is built: field form (`field:value`, `field="value"`), quoting, negation, AND/OR,
lists, wildcards or regex, case sensitivity, what has no escape sequence.

## Filters I use for pivots

| Filter | Value type | Example | Notes (cost, pitfalls, noise) |
|---|---|---|---|
| `ssl.cert.subject.cn` | text, quoted | `ssl.cert.subject.cn:"WIN-JG1E0O7FSBS"` | |

## Patterns that work

One line of purpose, then the query. For example: "combine two weak fingerprints",
"text discovery, then facet to a hash".

## Pitfalls

Format traps (hash formats, decimal vs hex), filters that need a paid plan, known false
positives.
