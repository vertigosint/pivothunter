# Report templates (HR-15, ANALYST TUNING)

Templates are Jinja2 files named `<id>.md.j2` (id: lower-case letters, digits, `_`). Add your own
next to the shipped ones (`infra_assessment`, the full report, and `infra_executive_summary`,
at most 5 sentences, key judgment first): it appears in the template list next to **Report**
under its id. They render in a
**sandboxed** Jinja2 environment: a template can read the variables below, loop, test and format;
it cannot reach Python internals, files or the network. A missing variable is an error, not an
empty string.

## Safety filters (always use them on case data)

| Filter | Use for | What it does |
|---|---|---|
| `md` | any inline value (names, types, tags) | escapes Markdown/HTML structure (links, images, tables, headings, raw HTML), collapses newlines |
| `defang` | indicators (domains, IPs, URLs) | `md`, then `example[.]com`, `192.0.2[.]1`, `hxxps[:]//` |
| `prose` | LLM text (summaries, narratives, gaps, steps) | `md` per paragraph, keeps `[E:12]` citations, defangs indicators |

Values come from third parties (often the adversary) and from the LLM. Printing one without a
filter lets it inject Markdown, for example a remote image that acts as a tracking pixel.

## Variables (`infra_*` templates)

| Variable | Content |
|---|---|
| `case` | `id`, `title`, `tlp` (CLEAR, GREEN, AMBER, AMBER+STRICT, RED), `tags` (list), `status` |
| `generated_at` | ISO 8601 time of the export |
| `tool` | `name`, `version` |
| `stats` | `entities`, `relationships`, `clusters`, `assessed` (counts), `types` (entity type → count) |
| `seeds` | list of entities (see *entity*) |
| `file_urls` | up to 20 URL entities whose path ends in a file extension worth naming (an executable, a script, an archive…: `FILE_URL_EXTENSIONS` in `tia/reports/context.py`, ANALYST TUNING), seeds first; each is an *entity* plus `extension` |
| `clusters` | list of *cluster*, largest first |
| `verdict` | the hunt outcome of a pivot case (T2.27, `tia/cases/verdict.py`, computed by code; `None` for other case kinds): `kind` (`pending`, `known_benign`, `no_infrastructure`, `registration_only`, `infrastructure`, `clusters`), `headline`, `explanation`, `next_step` (code-written text), `tone`, `lookups`, `seeds_total`, `seeds_unchecked`, `clusters`, `top_confidence`, `footprints` (footprint → seed count), `seeds` (list: `value`, `type`, `host` (a URL's host imported with it), `footprint` (`infrastructure`, `context_only`, `none`), `footprint_label`, `linked` (entity type → count), `lookups`, `checked`, `blocked`) |
| `open_leads` | what nobody tried yet in a pivot case (T2.31.b, `tia/engine/leads.py`, counted by code from the graph; `None` for other case kinds): `total`, `by_class` (`free`, `needs_credit`, `analyst_only`, `no_key` → count), `truncated` (count not listed), `leads` (up to 12: `kind` (`recommended`, `small_count`, `seed_lookup`), `kind_label`, `class`, `class_label` (code-written text), `entity_id`, `entity_type`, `value` (as the planner's digest shows it: a withheld text stays withheld), `transform_id`, `source`, `credits`, `shodan_hosts`, `case_hosts`, `why`, `declined` (the planner's own reason when the stop guard offered the lead and it said no: LLM text, pass it through `defang` or `prose`)) |
| `key_links` | up to 15 strongest links: `src`, `dst` (entities), `type`, `strength` (0–1), `band`, `credibility` (1–6), `reliability` (A–F), `sources` (list) |
| `sources` | `name`, `reliability`, `note`, `links` (links observed), `configured` (bool) |
| `unconfigured_sources` | names of sources without a key or disabled |

*entity*: `id`, `type`, `value`, `seed` (bool).

*cluster*: `id` (`C1`…), `key` (stable hash of the members), `size`, `confidence` (computed: low,
moderate, high), `metrics` (`strong_links`, `medium_links`, `pivot_families`, `source_groups`,
`noise_members`, `temporal_coherence`, `reliability`), `types` (type → count), `members` (up to
200 entities), `members_truncated` (count not listed), `seeds`, `has_outdated_assessment`,
`assessment` (none, or *assessment*).

*assessment* (latest accepted for these exact members): `summary`, `narrative`, `likelihood`
(ICD 203 row 1 term), `confidence_computed`, `confidence_llm` (argued, at most one level away),
`justification`, `gaps` (list), `next_steps` (list), `decisive` and `generic` (lists of `id`, `why`:
what the assessment judges ties the cluster, and what it judges generic), `alternative` (T2.31.k;
none, or `explanation` and `rule_out`: the best explanation that is not one operator and the
passive observation that would rule it out; LLM text checked by the validator, to pass through
`prose`), `warnings` (validator warnings), `models`,
`prompt`, `written_at`, `evidence` (cited items: `id` like `E:3`, `line`).
