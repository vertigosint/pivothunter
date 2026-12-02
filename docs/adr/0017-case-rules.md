# ADR-0017: case rules (proposed by TIA, validated by the analyst) replace signatures

- Status: **accepted** (decisions 1–4 and the go taken by the analyst in chat on 2026-11-30:
  "Go, step by step"; the hunt step and the Shodan query panel are kept)
- Date: 2026-11-30
- Task: T2.29 · Related: ADR-0016 (Athar rules), ADR-0013 (trend snapshots), ADR-0008
  (framework code analysis), ADR-0012 (case kinds), T2.07 (signatures, superseded)

## Context

The analyst, 2026-11-30, on the **Signatures** tab: "Notre outil n'a pas vocation à faire le
hunting lui-même. Il a seulement vocation à faciliter la génération de règles donc cet onglet est
peut-être inutile. Ce qu'on pourrait avoir à la place c'est uniquement la règle finale, proposée
automatiquement par notre outil et celle validée par l'analyste."

Today (T2.07, T2.25.e) a signature is a free-form saved query (Shodan, Censys, urlscan, Modat,
Netlas, ZoomEye), a VirusTotal Livehunt YARA or an Athar rule, which the analyst may recount,
**run** (a query run that imports hosts) and save from several places (Outcome card, Frameworks
tab, Athar card). Nothing schedules them. Trend snapshots (ADR-0013) read the saved Shodan
signatures of framework cases. On 2026-11-30 the stack held one signature in all (UAT-12643,
`shodan_query`, "C1 Shodan rule").

## Decisions

Analyst choices in chat, 2026-11-30:

1. **How many rules:** as many as TIA proposes for the case. Each rule TIA proposes (an Athar
   rule: a framework family rule and its variants, a cluster's rule) can be validated, edited or
   dismissed on its own.
2. **Trends** read the **validated** rules of their framework cases (their Shodan render). A
   framework with no validated rule shows "no rule yet".
3. **Free count kept** as a validation aid: Shodan's `/count` (no credit) on each rendered
   query, to judge a rule's breadth (huntable, wide, too broad). No search, no host imported.
4. **Signatures removed:** the tab, the routes, the signature runs and the `signatures` table;
   the one existing signature is migrated (converted to Athar, stored as a validated rule).

Design (agent, for review):

- **Table `case_rules`:** `case_id`, `origin` (`code_analysis`, `cluster`, `migrated`),
  `origin_ref` (run id and rule id, or cluster key), `proposal_key` (stable: the same proposal
  from a re-read is not duplicated), `name`, `proposed_yaml` (built by code, never edited),
  `status` (`proposed`, `validated`, `dismissed`, `superseded`), `validated_yaml` (the analyst's
  text, parsed and verified by `tia.athar` before it is stored), `validated_by`, `validated_at`,
  `version`, `counts` (last free counts per rendered query).
- **Proposals are written by code** at the end of a code analysis (`tia.athar.produce.
  framework_rules`) and when a pivot case's outcome is read (`attach_to_outcome`, one per
  cluster). A newer analysis marks the older proposals of the same origin `superseded`; a
  validated rule is never touched by a new proposal. The LLM never writes a rule (spec §9.2).
- **Validation:** accept as is, or edit the YAML then validate. The text goes through the Athar
  loader and `verify` (as `athar_rule` signatures did, T2.25.e) and is rendered per engine by
  `tia.athar.convert`. Audited (who, when, the SHA of the text). Edits make a new version.
- **Tab "Rules"** (pivot and framework cases; a trends case keeps its own view): per rule, the
  proposal and the validated text side by side, the engine renders, the free count, export
  (YAML, copy per engine). No Run button. *Laid out by T2.32 (2026-12-01) as a list and a
  detail: the list shows what each rule matches (`tia.athar.summary`, a typed reading of the
  rule's own text) and where it comes from (`context`); the detail shows the text and every
  engine's query. The Frameworks tab names an analysis's rules and opens them there. Nothing in
  this decision changes: the summary is a view, proposals stay computed on read, and the only
  network call is still Shodan's free count.*
- **Amended by T2.33 (analyst 2026-12-01).** Asked "Pourquoi le comptage se fait sur Shodan et
  pas sur le moteur préféré choisi par l'analyste ?", then "Ok pour le comptage sur le moteur
  préféré, construis-le. Il doit être optionnel pas automatique." Decision 3 becomes: *the
  free Shodan count stays the default validation aid; the analyst may ask for the count of one
  other engine, by picking it in the Rules tab for that count.*
  - **Why Shodan stays the default:** it is the only count that costs nothing. Netlas counts
    for one request of its daily cap (no coin); ZoomEye has no count, a one-record probe costs
    a request and a point when it has a result; Modat has no count and no page under 10 hosts
    (one search of the month, up to 10 of the month's results); Censys has no count (one
    credit a search, and a free token cannot search at all: 403, verified 2026-11-01).
  - **Optional, never automatic:** no listing, validation, proposal or run counts on a paid
    engine. The agent's preferred provider (T2.26) is named in the picker and is not the
    default: it is a run setting, and a count spends the analyst's quota.
  - **What is sent:** one request per alternative of the rule (a DNF branch, at most
    `MAX_BRANCHES`), built from the converter's typed clauses by the source client. The joined
    OR text an engine's view shows is never sent: the clients take clauses, not text.
  - **Guards:** the provider's live quota and the daily cap of `EngineDeps.daily_quotas` before
    the first request; each request written to `api_calls` (`rules.count`) before it leaves;
    Modat and Censys behind `confirm_credits`; audited with the text's SHA.
  - **Only totals:** what a probe or a search returns besides its total is dropped. No entity,
    no event, nothing to a prompt or a planner. A validated rule keeps each engine's count
    (`case_rules.counts.engines`, JSON, no migration); a new text erases them all.
  - **Superset renders (ANALYST TUNING, queue #94):** proposed to the analyst as "never counted
    on a superset". Building it showed that TIA's own proposals pair two hashes of one
    certificate (SHA-256 and SHA-1) or favicon, and that Shodan, ZoomEye and Netlas index one
    of the two: most proposals are a superset there, and the strict rule left them
    uncountable. Built instead: a superset render is counted and labelled an **upper bound**
    ("at most N"), in the confirmation and on the result. `COUNT_SUPERSET = False` in
    `tia/rules/counting.py` restores the strict rule.
  - **Not rated:** `rate_breadth` reads Shodan totals (its thresholds are Shodan's). Another
    engine's total is shown as a number in that engine's unit (responses, records, hosts) and
    orders the list only when the analyst picks "Narrowest on" that engine.
  - **Settled 2026-12-01 (queue #94).** The analyst delegated the three open points ("agis
    comme le ferait un expert dans le domaine de la threat intel et du devsecops"); all three
    stay as built. Superset renders are counted as an upper bound: a small bound is
    conclusive, and the label keeps it from being read as the rule's number. Shodan is picked
    at every opening and the choice is not remembered: the default is the state that spends
    nothing (a single Netlas or ZoomEye count has no confirmation). Other engines' totals are
    not rated: their units (responses, records per service) and coverage differ from Shodan's
    hosts, and no threshold is guessed; per-engine thresholds may come from real cases.
- **Trends:** `trend_snapshot_heuristics.signature_id` becomes `rule_id` (no foreign key, history
  kept); a snapshot reads `case_rules` with `status = validated`.
- **Removed:** `tia/infra/signatures/`, `signature_routes.py`, `SignaturesPanel.tsx`, the "save
  as signature" buttons, `create_query_run(signature_id=…)` and `_record_signature_hits`,
  `CaseAction` signature rows; tests `test_signatures.py`, `test_signature_runs.py`,
  `test_athar_signatures.py` are replaced by `test_case_rules.py` (with the analyst's approval,
  given by decision 4).

## Kept (analyst, 2026-11-30: "Keep it" for both)

- The **pivot agent's hunt step** (`hunt_agent`, T2.17.d, LangGraph engine) searches Shodan with
  a cluster's fingerprints to find more servers. It serves the investigation, not continuous
  hunting; it stays.
- The **Shodan query panel** of the graph view (count free, search 1 credit, hosts imported) is
  a manual pivot tool; it stays.

## Consequences

- One place for "the rule this case produced", in one format (Athar), validated by a human.
- Losing: free-form rules typed by hand in a native syntax (an analyst rule is written as Athar
  YAML instead, or converted from a native query on import), YARA Livehunt (never runnable on
  the analyst's key), re-running a rule from TIA.
- Migration `0014_case_rules`: create the table, migrate signatures (query types converted with
  `detection_from_triples`, `athar_rule` kept as is, YARA dropped and counted in the log), rename
  the trends column, drop `signatures`.
