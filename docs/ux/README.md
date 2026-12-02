# TIA UX spec (T1.23)

Status: **draft, HR-13**. The analyst reviews it at v0.1 (review queue). The cases screens are built (T1.24.b). The graph, live run and settings screens are specified here and get built in T1.25–T1.27.

The visual system is in [`DESIGN.md`](../../DESIGN.md) and the product context in [`PRODUCT.md`](../../PRODUCT.md). This file covers layout and interaction only.

## Principles

1. **Instrument, not dashboard.** Panels tile the screen and persist, divided by 1px seams. Navigation swaps panel contents, never the layout.
2. **Every fact has provenance.** Hover or select shows its source, transform, time and the agent's rationale.
3. **Untrusted strings look untrusted.** Attacker-controlled text is shown in mono, clipped, never interpreted. Injection hits are marked `⚑ possible LLM-targeted content` as an intel signal.
4. **The analyst steers.** Every agent step can be paused, vetoed or redirected from the panel where it appears.
5. **Color is never the only signal.** Entity types carry a 3-letter code and TLP carries its full label.

## Shell (built)

```
┌ TIA │ ● API online ─────────────────────────────── ☀ │ ⇥ Sign out ┐  status rail 36px
├──────────────────┬─────────────────────────────────────────────────┤
│ Cases 3  [Open▾][+New]│ Case title ✎                [TLP▾][Status▾]│[▶ Run agent] │  header + softkeys
│ ▌Phishing kit…  30 oct│ TLP:AMBER  OPEN  phishing · demo  opened …   │
│  TLP:AMBER phishing   ├──────────────────────┬──────────────────────────┤
│ Volt-like KV    29 oct│ Seed intake          │ Indicators 7     [Filter] │
│  TLP:RED  kv          │ ┌ paste ─────────┐   │  2   1   1   1   1   1    │  type spectrum
│                       │ └────────────────┘   │  │   │   │   │   │   │    │
│                       │ 7 detected 7 new …   │ IP4 URL HSH EML NET ASN   │
│                       │ URL https://…        │ TYPE VALUE   ORIGIN ADDED │
│                       │ IP4 198.51.100.23 nr │ URL  https…  seed   …     │
│                       │ Quarantine: …        │ …                         │
│                       │ Ctrl+Enter [Import 7]│                           │
└───────────────────────┴──────────────────────┴───────────────────────────┘
```

- **Cases:** inline creation in the index (title, TLP (default AMBER), tags). Esc cancels; Enter creates and opens the case.
- **Header:** the title (✎ to rename inline) and the tags are edited in place. TLP and status apply immediately; each change is audited server-side.
- **Seed intake:** a live preview, debounced at 350 ms, through `POST /iocs/parse` (nothing is stored). Ctrl+Enter or the primary key imports. The readout tells new seeds from those already in the case, flags non-routable ranges, and lists rejected tokens in quarantine.
- **Indicators:** a type spectrum that filters on click (`aria-pressed`), a text filter, a copy button per row, and a seed/pivot origin column.

## Graph workspace (T1.25)

The case detail gains a **Graph | Table** switch. The table is the view built today; the graph is the default once pivots exist.

```
┌ header ……………………………………………………………………… [Graph|Table] [▶ Run] ┐
├ palette ┬──────────────────── canvas (graticule) ──────────┬ inspector ┤
│ DOM  12 │          ○ CRT ab12…                             │ DOM        │
│ IP4   8 │        ╱  ╲ cert_san_contains                    │ evil.ex…   │
│ CRT   3 │  ◉ DOM ──── ◇ IP4 ── ▢ ASN64500                  │ ─────────  │
│ ASN   2 │  (seed)  resolves_to                             │ Provenance │
│ ……      │                                                  │ crt.sh · … │
│ Filters │   [fit] [layout ▾] [export PNG/SVG]   1,000 n ●  │ How we got │
│ source  │                                                  │ here: path │
│ time    │                                                  │ Transforms │
│ strength│                                                  │ ▸ RDAP     │
└─────────┴──────────────────────────────────────────────────┴────────────┘
```

- **Palette (left, 14rem):** entity types with counts, the same codes and hues as the spectrum. Clicking a type selects all its nodes; Shift adds to the selection. Below it sit the filters: source (checkboxes), time window (two-handle range over first/last seen), and minimum strength (stepped slider: weak/medium/strong, per the infra-pivoting pack).
- **Canvas:** Cytoscape.js on `ground` with the graticule.
  - **Nodes:** each node carries its type code inside a shape per family: circle for network, square for ASN, diamond for TLS, hexagon for fingerprints. Seeds get a double ring. The selected node gets the trace ring.
  - **Edges:** 1px seam color. Hovering an edge shows the relationship, source, first/last seen and transform. Edge thickness encodes strength (1 / 1.5 / 2px) and weak edges are dashed, so the encoding never relies on hue alone.
- **Expand / collapse (VT Graph):** double-clicking a node expands its neighbours from the cache (no new query). A neighbourhood above 25 nodes collapses into a counter node `+143 IP4` that can be opened on demand. The agent's clusters can be collapsed into one cluster node.
- **Context menu (Maltego):** right-click a node to list the transforms available for its type. Each entry shows its source, estimated cost (credits) and whether a key is missing (grayed, with the reason). Running a transform animates new nodes the same way as in the live panel (§ live run). Multi-select then right-click runs the transform on the whole selection, after a confirmation that shows the total cost.
- **Inspector (right, 22rem):** the selected entity's value (mono, copyable), type, attributes, and **Provenance**: one line per observation (source, transform, query as sent with secrets stripped, retrieved_at). **How we got here** shows the seed → … → node path, each hop clickable. Injection flags appear here.
- **Performance:** 1,000 nodes must stay smooth. Labels are hidden below a zoom threshold, the layout is computed in a worker (fcose), and edge hover uses no shadows.
- **Keyboard:** Tab and arrows move between neighbours, Enter selects, `E` expands, `C` opens the context menu, `F` fits the view, `/` filters.

### Full window (T1.23.a, HR-13 change 1, 2026-11-10)

- **Full window** (toolbar button, or `Shift+F`) lets the graph cover the whole application window, top bar and case list included. `Esc` or the same button leaves it; an open pivot menu takes `Esc` first.
- The filters/clusters panel (left) and the inspector/runs panel (right) leave the layout and **slide in when the cursor reaches the window edge** (an 8px strip, tinted on hover). They slide away when the cursor leaves them.
- Each panel has a **pin** in its header (and a twin toggle in the toolbar for keyboard users). A pinned panel is docked beside the canvas again. Pins are remembered per browser (`localStorage`, a convenience only).
- A hidden panel is `inert`, so Tab never lands in it; focusing into a revealed panel keeps it open. The motion is a 150ms slide, removed under `prefers-reduced-motion`.
- The inspector is available in full window at every width (in the normal layout it still needs `xl`).

## Live run panel (T1.26)

When a run is active, the inspector becomes a **Run** column (tabbed with Inspector). The graph stays visible: the run happens *on* the graph.

```
┌ Run · assisted · wave 3/6 ─────────────── [⏸ Pause] [■ Stop] ┐
│ Budget  credits ▮▮▮▮▮▯▯▯ 41/80   LLM $0.62/$2.00   waves 3/6   │  gauges (mono figures)
│ Hypothesis  "Same operator reuses a self-signed cert…"  Mod.  │  hypothesis card
├ waterfall: one band per wave, newest on top ──────────────────┤
│ 14:02:11 PLAN  CRT ab12… via Censys: hosts with this cert      │
│          why: self-signed, low prevalence · est. 1 credit      │  [veto] [edit]
│ 14:02:12 EXEC  censys hosts cert.fingerprint=ab12…            │
│ 14:02:13 RESULT +4 IP4 +1 ASN · fan-out 4 · strength strong    │
│ 14:02:13 SKIP  DOM cdn.example · fan-out 12,400 > 500 (noise)  │
│ 14:02:14 SKILL infra-pivoting#certificate                       │
│ 14:02:15 ⚑ cert subject contains LLM-directed text (quarantined)│
└───────────────────────────────────────────────────────────────┘
```

- **Waterfall feed:** the events (`wave_started`, `pivot_planned`, `pivot_executing`, `pivot_result`, `pivot_skipped`, `skill_consulted`, `injection_flagged`, `budget_update`, …) are written in plain language. Each wave is a band; time runs top-down with the newest wave on top, as on a spectrum waterfall. The verb column (PLAN/EXEC/RESULT/SKIP) is set in label caps and the figures in mono.
- **Cross-highlight:** hovering an event highlights the involved nodes and edges on the canvas; selecting a node filters the feed to its events.
- **Graph growth:** nodes from `pivot_result` appear from their parent with a 220 ms settle. The trace sweep from the readout is reused, once per wave. Motion is skipped under reduced motion.
- **Steering:** a `pivot_planned` event in assisted mode waits for **Approve / Veto / Edit**. Pause halts after the current pivot. Every steering action is audited. The planner's rationale is always visible.
- **Gauges:** credits per source, LLM cost, waves and wall time, each with figure / limit. Amber from 80%, red at the limit; the run pauses itself when a limit is reached.
- **Replay:** a finished run can be replayed from its persisted events with a scrubber (play, step, speed 1×/4×). The graph rebuilds wave by wave.
- **Latency:** an event shows up in under 1 s (SSE, no polling).

### Run outcome (T1.30, HR-13 change 2, 2026-11-10)

When a run ends (the live feed's last `run_completed`, or a finished run picked in the list), an
**Outcome** card sits above the feed: each scored cluster (*Cluster identified: N hosts, M members,
K new in this run*, confidence from the rules) and the **potential hunting rule** built from the
traits its hosts share, in Shodan, Censys, FOFA, VirusTotal and urlscan syntax. Per tool: the
rule as plain text with a copy button; *partial* when the tool has no field for one trait; a
free Shodan **Count**; **Save as signature** for Shodan, Censys and urlscan (validated, nothing
runs). A tool with no field says so (urlscan indexes pages, not server fingerprints).

## Settings (T1.27)

This is a single page with sections, not a modal:
- **API keys:** one row per source with status `set` / `missing` (never the value), a **Test connection** button and the remaining quota. Keys themselves are still entered with `tia secrets set` (see the README); the UI never receives or returns a key.
- **LLM:** the provider and model, plus a banner reminding the analyst they are responsible for their employer's AI policy.
- **Budget defaults** per run mode.
- **Skills:** packs with review status, integrity hash and approval state.

*Built 2026-11-10 (T1.27):* a **Settings** key in the top bar opens the page for every account; changing a default or a model preference takes an admin. Sources show `key set` / `no key` / `no key needed`, TIA's own counter (`used / limit this day|month`, from `api_calls`) and **Test connection**, a free check: Shodan `/api-info` (credits left and plan), urlscan `/api/v1/quotas` (searches left today), VirusTotal `overall_quotas`, Mistral and Anthropic model listing. Censys and ip-db have no verified free check, so their button stays disabled. **Language models:** the AI-policy banner, the providers with the same check, and per task the configured chain (a provider without a key is struck through) plus a **Preferred model** select: the router tries it first, then the chain, and the egress policy and run budget still apply. **Run budget defaults** feed the Agent and Playbook panels. Engine flags (`TIA_AGENT_ENGINE`, supervisor, active transforms) are shown read-only.

## States checklist (every screen)

| State | Treatment |
|-------|-----------|
| Loading | Skeleton rows matching the final layout; no centered spinner |
| Empty | A sentence explaining what the panel will contain and how to fill it |
| Error | The API message (`detail`) as text, plus a recovery hint (for 401, show sign-in again) |
| Disabled | 45% opacity with a `title` giving the reason |
| Untrusted | Mono, clipped, full value in `title`, never parsed as HTML |
| Reduced motion | No sweep, no settle, no animated growth |
