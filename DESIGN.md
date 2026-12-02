---
name: PivotHunter
description: Analysis instrument for adversary infrastructure hunting, dark by default.
colors:
  ground: "#0c0f11"
  panel: "#12161a"
  panel-raised: "#181d22"
  seam: "#262d33"
  seam-strong: "#36404a"
  ink: "#dce2e5"
  ink-muted: "#8d989f"
  ink-faint: "#7a858c"
  trace: "#e6cf4a"
  trace-ink: "#14120a"
  danger: "#ff6b5e"
  ok: "#7fd17a"
  warn: "#f0a35c"
  hue-net: "#5cc8e0"
  hue-dns: "#7fd17a"
  hue-url: "#82a8f7"
  hue-tls: "#b993f2"
  hue-asn: "#f0a35c"
  hue-fp: "#ef86b5"
  hue-who: "#cbb88e"
  hue-misc: "#9aa5ac"
  syn-key: "#82a8f7"
  syn-field: "#5cc8e0"
  syn-modifier: "#ef86b5"
  syn-string: "#cbb88e"
  syn-number: "#b993f2"
  tlp-ground: "#000000"
  tlp-red: "#ff2b2b"
  tlp-amber: "#ffc000"
  tlp-green: "#33ff00"
  tlp-clear: "#ffffff"
typography:
  heading:
    fontFamily: "Barlow, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.25
  section:
    fontFamily: "Barlow, ui-sans-serif, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 600
    lineHeight: 1.4
  body:
    fontFamily: "Barlow, ui-sans-serif, system-ui, sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.45
  label-caps:
    fontFamily: "Barlow, ui-sans-serif, system-ui, sans-serif"
    fontSize: "0.6875rem"
    fontWeight: 600
    letterSpacing: "0.08em"
  indicator:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.45
  code-tag:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "0.6875rem"
    fontWeight: 500
rounded:
  tag: "2px"
  control: "3px"
spacing:
  row: "4px"
  tight: "8px"
  panel-x: "16px"
  header-x: "20px"
components:
  button-primary:
    backgroundColor: "{colors.trace}"
    textColor: "{colors.trace-ink}"
    rounded: "{rounded.control}"
    height: "32px"
    padding: "0 12px"
  button-outline:
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    height: "32px"
    padding: "0 12px"
  button-quiet:
    textColor: "{colors.ink-muted}"
    rounded: "{rounded.control}"
    height: "28px"
    padding: "0 8px"
  input:
    backgroundColor: "{colors.ground}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    height: "32px"
    padding: "0 8px"
  tlp-badge:
    backgroundColor: "{colors.tlp-ground}"
    typography: "{typography.code-tag}"
    rounded: "{rounded.tag}"
    height: "20px"
  type-code:
    typography: "{typography.code-tag}"
    rounded: "{rounded.tag}"
    height: "20px"
    width: "40px"
---

# Design System: PivotHunter

## Overview

PivotHunter reads like a spectrum analyzer pointed at adversary infrastructure: a calibrated, dark instrument screen where traces, markers and readouts carry exact values. The analyst uses it for long sessions at a desk, next to other consoles. The screen is dense, quiet, and precise, and color is spent only on meaning.

Panels tile the viewport edge to edge and persist; navigation changes panel contents, never the layout. There are no cards and no shadows: 1px seams separate regions. Dark is the default theme. The light theme mirrors every token.

## Colors

### Primary
- **Trace** (`trace`): the only accent. Use it for the primary action, current selection (a 1px inset trace line plus `trace-soft` fill), focus rings, text selection, the caret, and the strongest readout figure. It is never decorative.

### Neutral
- `ground` sits under inputs and readouts; `panel` holds the working surfaces; `panel-raised` marks hover and the open creation form.
- `seam` and `seam-strong` are the only dividers.
- `ink`, `ink-muted` and `ink-faint` form the text ramp. All three reach at least 4.5:1 on `panel` and `ground` in both themes.

### Entity types
Each of the 26 entity types (`frontend/src/lib/entities.ts`, mirroring `backend/tia/graph/vocabulary.py`) has its own **code** (DOM, IP4, CRT…), **lucide icon** and **colour**.
- **Colour:** 25 hues evenly spaced at 14.4° and visited 7 slots at a time, so types that often sit side by side are about 100° apart. Comma-syntax `hsl()` (Cytoscape cannot parse the CSS4 form): 75% 71% on dark, 72% 25% on light. Every type is at least 5:1 against panel and ground in both themes.
- **Graph shape:** still encodes the family (round for network, diamond for TLS, hexagon for fingerprints, square for DNS…).

### Named Rules
- **The Code Rule.** A hue never carries meaning alone. Every entity shows its type code, every TLP its full label, and every state a word.
- **The FIRST Rule.** TLP badges follow the FIRST TLP 2.0 spec: colored label text on black, in every theme.
- **Semantic only.** `danger`, `ok` and `warn` mark errors, success and caveats (non-routable, truncated). They never appear as decoration.

## Typography

- **Text size** is user-selectable (S 100%, M 112.5% default, L 125%) through the root font size, so rem-based spacing scales with it; graph labels read the same factor.
- **Barlow** sets every label, heading and body line. Its DIN-like proportions give the instrument-panel voice.
- **JetBrains Mono** is reserved for indicators, hashes, counts, timestamps and type codes, which is to say data, never decoration.
- Both faces are self-hosted through `@fontsource` (the CSP forbids remote fonts). Tabular numerals are on globally.

### Hierarchy
Case title (1.25rem/600), then section titles (0.875rem/600), then body (0.9375rem), then small-caps labels (0.6875rem/600, +0.08em) for table heads and quarantine. The scale is fixed rem, never fluid.

## Layout

- **Shell:** a 36px status rail sits above a 20rem case index and the workspace. Below `md`, the index stacks above the workspace, capped at 14rem.
- **Case detail:** the header (title, TLP, status, tags; softkeys on the right edge) sits above two panes: seed intake (2fr) and indicators (3fr). The panes sit side by side from `xl` and stack below that.
- **Graticule:** the 24px grid appears only where data is plotted or awaited: the intake readout, the type spectrum and the empty indicator field. It never appears on chrome, login or general empty states.

## Elevation & Depth

None. Depth is expressed by tone (`ground` < `panel` < `panel-raised`) and by 1px seams. No shadows exist except the 1px inset trace line on the selected list row.

## Shapes

- Corners are nearly square: 2px for tags and badges, 3px for controls.
- Rows are separated by full-width seams, with no zebra striping.

## Components

### Buttons
- **Primary:** a trace fill used once per pane, for the decisive action ("Import 7 seeds", "Create case", "Sign in").
- **Outline:** hairline `seam-strong` edge, for secondary keys.
- **Quiet:** text only, for icon actions and Cancel.
- **States:** disabled renders at 45% opacity with a `title` saying why (for example "Run agent" until the engine exists).

### Inputs / Fields
Inputs sit on `ground` with a `seam-strong` edge that turns trace on focus and `danger` on `aria-invalid`. Selects reuse the same control class.

### Navigation
The case index is a list of full-width buttons. The current case gets `aria-current`, a `trace-soft` fill and the inset trace line. A status filter and the New key sit in the index header. Case creation happens inline in the index, never in a modal.

### Seed readout (signature)
Live parse of pasted text, debounced at 350 ms:
- **Stat line:** detected (shown in trace), new, in case, repeats, rejected.
- **One row per indicator:** type code, mono value (abbreviated in the middle, full value in `title`), plus `non-routable` and `in case` flags.
- **Quarantine:** rejected tokens, rendered as plain text, never interpreted.

Each new parse plays one sweep: a 1px trace line crossing the readout in 520 ms with exponential ease-out, while rows settle in 220 ms. Both are skipped under `prefers-reduced-motion`.

### Rules workspace (T2.32)
The Rules tab tiles two panes: the list of the case's rules on `panel`, and the selected rule.
- **List row:** the rule's short name, then its field conditions in mono (the rule's own keys, `http.title|contains`), then one line of origin facts and the engine strip. A condition no other listed rule holds is `ink`; a shared one is `ink-faint`. The current row takes the navigation's `trace-soft` fill and inset trace line.
- **Engine strip:** six two-letter codes in a fixed order. Fidelity is a hue plus a form: bold for exact, a strike for unsupported; the words are in the title and in the detail.
- **Detail:** the rule's text and every engine's query side by side from a wide pane, stacked below it. **Validate** is the pane's one primary action; while editing, the save key takes it.
- The panes follow their container's width (container queries), not the viewport: the case index and the text size both change the room they get.

### Rule text (YAML view and editor)
Rule text sits on `ground` in mono at 0.75rem with line numbers in `ink-faint`. Syntax colours are five tokens of their own (`syn-key`, `syn-field`, `syn-modifier`, `syn-string`, `syn-number`): a hue names a token class and never a state, so `ok`, `warn` and `danger` stay out of code. Top-level keys are semibold and fold; `tests` starts folded. The editor is the same view under a transparent textarea, in one box that grows with the text. Both are plain React text nodes: no HTML, no injected style (CSP).

### Type spectrum
One vertical line per entity type, its height set by that type's share of the case, with the count above and the code below in the family hue. Clicking a line filters the table (`aria-pressed`).

## Do's and Don'ts

### Do:
- Do render every attacker-controlled string as text, in mono, clipped with the full value in `title`.
- Do give every disabled control a reason.
- Do keep one primary (trace) action per pane.
- Do pair every hue with a code or word.

### Don't:
- Don't add cards, drop shadows, gradients or glows.
- Don't use the graticule as a page background.
- Don't use mono for prose or labels.
- Don't use modals for creation or editing: edit inline.
- Don't load remote fonts, images or scripts (CSP).
