# ADR-0013: trends cases and their snapshots across framework cases

- Status: proposed. The analyst asked for the feature in chat on 2026-11-16 ("on prévoit un
  Dashboard de tendances avec des visualisations"), set the Shodan cap the same day ("on peut
  plafonner les crédits Shodan à 10 dans un premier temps") and asked to start it on 2026-11-17
  ("Commence le dashboard de tendances."). The design choices are in the review queue (#58).
- Revised 2026-11-17, after the analyst saw the first build (a global *Trends* page over marked
  heuristics): "Il faudrait plutôt créer un case, sélectionner le type (tendances), sélectionner
  les frameworks qu'on veut dans l'analyse et ensuite cela affiche le dashboard [...] pouvoir
  filtrer sur un framework". Then, asked in chat: rules = "Signatures enregistrées seules";
  framework list = "Modifiable"; the global page and the test cases = "Tout supprimer".
- Date: 2026-11-17
- Task: T1.38 · Related: ADR-0012 (case kinds), ADR-0008 (framework code analysis), ADR-0007
  (indicative signals), ADR-0006 (composite queries)

## Context

A framework case (ADR-0012) turns a public repository into hunting rules. After many such
analyses, the analyst wants to see where the matching hosts live: which hosters, ASNs, ports,
countries, network types and certificate issuers come back across frameworks, and how this moves
over time. This is a cross-case view. Nothing in TIA reads several cases at once today.

The constraints:
- Shodan searches cost credits: at most 10 per snapshot (analyst, 2026-11-16).
- `host/count` with facets and `host/{ip}` are free. This was verified live and is cited in the
  Shodan client docstring.
- ip-db.com `/check` allows 1,000 requests a day on a free key (cited in the ip-db client).
- Framework and pivot cases stay apart (ADR-0012), so hosts seen in a snapshot must never become
  entities of a case.

## Decisions

1. **A trends case: a third case kind that lists framework cases.**
   - `cases.kind` gains `trends` (ADR-0012, amended). The analyst creates a trends case, picks the
     framework cases to compare, and the case shows the dashboard. Nothing else enters it: no
     seeds, no code analysis, no signature or query of its own (`CaseAction.TRENDS` is its only
     action, and `HUNT` covers signatures and queries for the two other kinds).
   - The list is the table `trend_case_frameworks` (trends case, framework case). It stays
     editable; each snapshot records the list it read (`params.case_ids`), so its figures never
     change afterwards. Setting the list is audited with the ids added and removed.
   - A framework case joins only when its TLP is at most the trends case's: a reader of the
     trends case never sees figures from a case marked above it. If the trends case's TLP is
     lowered later, a snapshot leaves the cases above it out and the estimate says how many.
   - **The rules read are every saved `shodan_query` signature of the listed cases** (analyst:
     saved signatures only, no separate marking). Censys search needs an organisation ID on a free
     PAT (T2.01), and the other engines have no free count.
   - The body is parsed by `parse_query_body` and re-rendered (ADR-0006) when the snapshot runs,
     never sent as stored. A clause bound to an `entity_id` resolves in its own case only.
   - Deleting a framework case removes it from the lists; past snapshots keep its title. Deleting
     a trends case deletes its snapshots.

2. **A snapshot is its own job, not a case run.**
   - A snapshot belongs to its trends case (`trend_snapshots.case_id`), but it is not a run: a
     run's case is the case it writes to, and a snapshot writes to no case. Its rows also read
     several other cases. Folding it into `runs` would change every run consumer (`RunOut`, the
     SSE stream, `recover_orphaned_runs`, the UI) for nothing.
   - It gets the table `trend_snapshots` and a small state machine:
     `queued → running → completed | failed`.
   - A cancelled worker job leaves it `failed` with its partial results, never `running`. The
     orphan recovery covers this table too.
   - Progress and the plain-language messages are stored on the row as counts and catalog text.
   - Start and end are audited with the credit use, on the trends case.
   - It is an ARQ job like the others: no cron, started by the analyst. One snapshot runs at a
     time across all trends cases, so the credit cap holds globally.

3. **What a snapshot reads.**
   - **Cases:** the framework cases the trends case lists, never above its TLP. Each case's TLP is
     recorded with the snapshot. The dashboard shows the snapshot's highest TLP.
   - **Facets (free):** per rule, one `host/count` with up to 5 facets (Shodan's limit,
     enforced by `render_facets`). The default set is `asn`, `org`, `port`, `country` and
     `ssl.cert.issuer.cn`, all in the client's live-checked `FACETS`, with the top 20 values.
     Set in `config/trends.yaml` (ANALYST TUNING).
   - **Baseline (free):** one broad count per facet family gives each value an expected share;
     `lift` = the value's share among the rule's hosts divided by its baseline share. Both
     are in `config/trends.yaml` (ANALYST TUNING). Verified live on 2026-11-17 with free counts
     carrying all five facets:
     - `http.status:200` (74.8 M hosts) for `asn`, `org`, `country` and `port`;
     - `has_ssl:true` (99.7 M hosts) for `ssl.cert.issuer.cn`.

     A filtered query skews its own facet: `port:443` answers only port 443. So the `port`
     baseline is never a port query. The baseline keeps the top 100 values (Shodan's facet
     maximum), and a value outside them gets no lift (shown as unknown, never as infinite).
     Shodan answers ASNs as `as16509`; code normalises that to `AS16509`.
   - **IPs:**
     - first, the IP entities already in each framework case graph, which cost nothing;
     - then a one-page Shodan search only when `0 < total <= 100` and the total differs from the
       last completed snapshot that searched this rule (in any trends case: a rule two trends
       cases share is searched once while its total holds);
     - a larger set keeps its facets only. It is never sampled.
   - **Credits:**
     - at most `shodan_search_credits: 10` per snapshot (`config/trends.yaml`, ANALYST TUNING);
     - checked before the first search against the live balance (`/api-info`, free: the Settings
       account check) and the client's monthly budget;
     - rules past the cap keep their facets and known IPs, and the snapshot lists them as
       `capped`;
     - the estimate (`POST /cases/{id}/trends/estimate`, free) shows the worst case before the
       analyst confirms with `confirm_credits`.

4. **Metadata per unique IP, deduplicated across rules.**
   - Order: RIPEstat (free) gives the origin ASN and the routed prefix, plus the ASN holder from
     `as-overview`, cached per ASN. Then ip-db.com `/check` gives the network type, country,
     ASN name and reputation label.
   - Shodan `host/{ip}` is not called in v1. ip-db.com already gives the country and ASN name,
     and the facets give the Shodan org. A host lookup also costs up to four free hostname
     counts at one request per second.
   - Censys would be an opt-in fallback (every lookup spends a credit). It is not built in v1.
   - Every field keeps its source and date, and nothing reaches the hosts themselves: both
     sources are passive.
   - The global table `ip_metadata` (ip, source, fields, fetched_at) caches results for 7 days
     (`config/trends.yaml`). A snapshot re-reads a source only for stale or missing rows.
   - ip-db.com is capped per snapshot below its daily pool (`ipdb_per_snapshot: 500`). IPs past
     the cap are listed as `pending` and filled by the next snapshot.

5. **Storage.**
   - `trend_snapshot_heuristics`: per rule, its case, the signature, the commits analysed
     in the case, the total, the top facet values, and whether it was searched or capped.
   - `trend_hosts`: per snapshot, an IP and the rules that matched it.
   - Snapshots are kept until an admin deletes one.
   - The dashboard figures are pure functions of these rows: computed on read, never by an LLM.
     They are labelled indicative (ADR-0007).
   - The IPs never become graph entities, and never reach a planner or a prompt.

6. **Dashboard (the trends case's only tab).**
   - Above it: the frameworks compared (*Edit list*), the snapshot picker and *New snapshot*.
   - **Filter:** *All frameworks* or one framework. One framework narrows every figure, the
     tables, the CSV and the lines (`?framework=<case id>`); the framework list and each
     framework's colour stay the snapshot's (fixed order by title, `--series-n` slots, never
     cycled: past eight, neutral grey).
   - KPI tiles: frameworks, rules read, hosts counted (Shodan totals), values in common, IPs
     listed, IPs shared.
   - **What these frameworks have in common** (all frameworks only): every top value in two or
     more frameworks across the five facets, with each framework's share of its own hosts and the
     lift. Ranked by frameworks, then by the smallest share in one of them, then by lift.
   - *Where the hosts sit*: one facet at a time (hosters, ASNs, countries, ports, issuers), the
     share of counted hosts, which frameworks show it and the lift.
   - Listed IPs (a sample: rules within one page): network type per framework, ASNs, countries,
     the shared IPs, the full table and the CSV.
   - Lines across snapshots: frameworks per value (all), or the value's share (one framework).
   - The rules read, with their result.
   - Two populations stay apart and are labelled so: counted hosts (Shodan facets) and listed IPs.

## Consequences

- No LLM is involved, and no agent tool reaches the trend routes.
- **Third-party text** (`org`, `asnName`, the RIPEstat holder, issuer CNs) is clipped and run
  through `is_injection_suspect`. It is shown as plain text only, and a flagged value is marked.
- **CSV export:** a cell starting with `=`, `+`, `-`, `@`, tab or CR gets a leading `'`. The file
  is served as `text/csv` with `Content-Disposition: attachment`.
- **Spend:** a snapshot spends at most 10 Shodan credits, and only after explicit confirmation.
  ip-db.com requests are capped below the daily pool. Censys is not called.
- **Trade-off:** a framework whose rule matches more than 100 hosts shows facets but no IP-level
  metadata (network type, reputation). This is deliberate: the alternative is sampling, which
  would mislead, or paging, which would spend credits.
- **Trade-off:** the analyst saves the rules to compare as signatures in each framework case
  first. A candidate rule of an analysis is not read until it is saved (analyst: saved
  signatures only).
- **Frozen contract changed, additively:** `CaseKind` gains `trends`, and the routes under
  `/cases/{id}/trends` are added. A trends case refuses signatures and queries (409). Nothing
  existing changes shape.
- **Superseded in the same task (never pushed):** the first build marked heuristics on
  signatures (`signatures.heuristic_at`) and showed a global *Trends* page. Both are gone.
