# PivotHunter user guide (v0.1)

PivotHunter helps a threat-intelligence analyst map adversary infrastructure from a few seed indicators,
using passive sources only. You paste seeds into a case, pivot by hand or let a budgeted agent
pivot for you, and get a scored graph and clusters. Each cluster gets a confidence level
computed by rules, an LLM assessment that cites its evidence, hunting rules in each tool's
syntax, and a TLP-marked report.

It runs on your machine. Nothing leaves it except the queries you allow to the sources and the
LLM calls the egress policy permits.

## 1. Install and start (once)

Prerequisite: Docker with Compose v2. Nothing else is needed to run PivotHunter; [`uv`](https://docs.astral.sh/uv/)
is only for the command line outside Docker.

```bash
git clone https://github.com/vertigosint/pivothunter.git && cd pivothunter
docker compose up -d --build --wait   # api, worker, web, postgres, redis; everything on 127.0.0.1
docker compose logs api | grep "Access token"
```

Open <http://localhost:8080>.

- **First run:** with no account yet, the page asks you to create the first administrator. It
  also asks for the access token the API printed at start (the command above): reaching the
  page is not enough to claim the administrator account. That token changes at every API restart
  until you store one (`docker compose exec api tia auth token`).
- **Keys:** an administrator sets them in **Settings › API keys** (section 2). A Mistral or
  Anthropic key runs the agent; Shodan is the next most useful.
- **After that:** sign in with your account. To add an analyst, go to **Users** (top bar, admin
  only). Optionally, turn on TOTP for an account.
- **Ports:** if 8080 or 8000 are taken, copy `.env.example` to `.env` and change
  `TIA_WEB_PORT` / `TIA_API_PORT`. `.env` never holds a key.
- **Break-glass:** `docker compose exec api tia auth --help`.
- **Optional imports:** the [Pivot Atlas](https://gopivot.ing) handbook is not shipped (its
  repository publishes no licence); `docker compose exec api tia skills sync pivot-atlas` cannot
  write into the read-only image, so run `uv run tia skills sync pivot-atlas` in `backend/`,
  review it, `uv run tia skills approve pivot-atlas`, and rebuild. Your own methodology notes go
  through `tia skills import` (section 5).

A key changed with the CLI (`uv run tia secrets set <name>` in `backend/`) is picked up by the
next run too.

## 2. Keys and what each one costs

Keys live in `secrets/<name>` (git-ignored) and never in `.env`. The **Settings** page lists
every source and whether its key is set, never its value. A free **Test** button checks a key
against the provider's account endpoint.

**Setting a key from the UI (admin accounts).** Settings › **API keys** › *Set* (or *Replace*,
*Remove*): paste the key, re-enter your password (and your authenticator code if you use one),
*Save key*. The key is sent once and never shown again, not even masked; the list only says
whether it is set, when and by whom ("set outside the app" when it came from the CLI or a
file). The next run uses it, with no restart. A wrong password counts toward your account's
lockout, and at most 10 changes are accepted per 10 minutes. The login token stays a command
(`tia auth token`). Type keys only on `localhost` or over HTTPS: the form warns otherwise.

| Source | Key | Cost and how PivotHunter protects it |
|---|---|---|
| RDAP, crt.sh, RIPEstat | none | free |
| Shodan | `shodan` | about 100 query credits per month. A count is free, and a search costs 1 credit. PivotHunter counts first and searches only a small result. |
| Censys | `censys` | 1 credit for every action; a free account can look up hosts, not search. A Censys query run asks you to tick *confirm credits*. |
| urlscan.io | `urlscan` | search only, never a scan submission; capped locally per UTC day |
| VirusTotal | `virustotal` | free key: 1 request per day; manual pivots only, the agent never plans them |
| ip-db.com | `ipdb` | daily cap (1,000) |
| Validin | `validin` | optional, not wired yet: the client is built once a key gives one real response to check the fields against (T1.11) |
| Mistral | `mistral` | the default LLM. One agent run costs about $0.10 to $0.30, and one cluster assessment about $0.03. |
| Anthropic | `anthropic` | optional second provider |
| GitHub | `github` | optional. Framework code analysis reads public repositories. Without a key you get 60 requests an hour, about two analyses; with a fine-grained token (public repositories, read-only) you get 5,000. |

Each run has a budget: LLM dollars, Shodan + Censys credits (one shared pool, 2 per agent run by
default), waves and pivots. You can see and change the defaults in **Settings → Budgets**. A run stops before it would exceed its budget. It never stops
after.

The **Agent run** panel also has a **Preferred search provider** (the one where you have the
most quota: Shodan, Censys, ZoomEye, Netlas, Modat or urlscan; only providers with a key are
listed) and a **Max per provider for this run** for Censys (credits), ZoomEye, Netlas, Modat,
urlscan and ip-db (requests). Each row shows what is left today (or this month). The planner
gets the preferred provider's pivots first and is told your choice; a provider whose budget for
the run is spent is no longer offered, and a step that would exceed it is skipped before
anything is sent. Empty means the provider's daily or monthly cap only, as before. The free
trait counts before each wave and the hunt signatures stay on Shodan. To start every agent
run with the same choice, an admin sets it in **Settings → Budgets** (*Agent: search
providers*); each run can still change it. If the default provider loses its key, both pages
flag it and a run started with it is refused until you pick another one.

## 3. The workflow

### Create a case and add seeds

1. **New case** at the top of the case list opens a dialog. Choose its kind first; it cannot be
   changed later:
   - **Pivot / hunting**: you start from indicators and follow their infrastructure (this
     section and the next ones);
   - **Framework analysis**: you start from a public GitHub repository (see *Learn a framework's
     fingerprints from its code*). This kind of case takes no indicators and runs no pivot, and a
     pivot case never reads GitHub.

   Then give a title, a TLP level and tags. The case list shows each case's kind and can filter
   on it.
2. **Indicators** tab: paste anything. Defanged values (`hxxp://`, `[.]`), free text and one
   indicator per line all work. The preview shows what was detected. Private, reserved and noisy
   values go to quarantine. Then **Import**. A URL brings its host (domain or IP) as a seed of its
   own, so the free enrichment checks who registered it, where it resolves and its certificates.
3. **MISP warning lists** (read live from GitHub; your seeds are checked locally and never
   sent): a seed on a list gets a badge.
   - *MISP · pivots blocked*: the value is very unlikely to be an indicator (a public DNS
     resolver such as 8.8.8.8, a CRL server, the hash of an empty file…). It is imported and
     flagged, but no pivot runs from it, by hand or by the agent.
   - *MISP · warning*: shared infrastructure (Tor exit, scanner, URL shortener, top site…). Pivots
     run as usual.

   Hover a badge for the lists. If a blocked value really is an indicator (an open resolver that
   is also a botnet node, say), select it in the graph, open **MISP warning lists** in the
   inspector and **Lift the block…** with a reason. The lift is recorded in the audit log and
   **Restore the block** puts it back. Which lists block or warn is set in
   `config/noise/warninglists.yaml` (a rebuild applies a change). The lists themselves are read
   from https://github.com/MISP/misp-warninglists every 6 hours: **Settings › Warning lists**
   shows the commit in use and the last check, and an admin can **Check now**. If GitHub cannot
   be reached, the last lists read keep being used; before the first read, the seed intake says
   that its seeds were not checked. On the host: `uv run tia noise warninglists [--refresh]
   [--check-eval]`.

### Pivot by hand

Open the **Graph** tab and right-click an entity: the menu lists the transforms that accept its
type. For each one, it shows the cost and whether it is passive or active.

- **Active** transforms, such as live DNS, can reach the adversary's servers. They are greyed out
  unless `TIA_ACTIVE_TRANSFORMS=true` is set.
- Every pivot goes through the noise filter, which tags CDNs, clouds, sinkholes and public CAs. A
  wide result is aggregated on the input entity (`pivot_stats`) instead of flooding the graph.
- **Shodan query** (toolbar): write typed clauses or native Shodan syntax. The count is free.
  The search then costs 1 credit.

### Let the agent pivot

**Agent** (toolbar): set the budgets and an optional hint for the planner, then start. The run
works in two steps:

1. A free enrichment pass over the seeds. The same free lookups then run once on what the
   seeds revealed (`TIA_AGENT_TIER2_ENRICHMENT`, on by default; `false` turns it off), for instance the IP
   a seed domain resolves to: at most 15 entities, hosts first, never one hop further. The cap,
   the types and the lookups to leave out are in `catalog/playbooks/enrichment.yaml` (`tier2`).
   The planner then starts from a richer graph and keeps its steps for the pivots that need a
   judgment.
2. Planned waves. Each wave is a few pivots the LLM chooses from what the graph shows.

The run ends with its **open leads**: the pivots nobody ran, counted by rules from the graph (a
list of what is left, not a judgment of its worth). There are three kinds: a pivot the digest
recommends, a trait Shodan counts on a few more hosts than the case holds and that was never
searched, and a seed's lookup never run. Each one says who can run it: *free*, *needs a
credit*, *analyst only* (VirusTotal, active lookups: the agent never plans them) or *no key*.
The list is under the run's outcome in the Runs panel and in both reports.

With `TIA_AGENT_PLANNER_CONTEXT=6` (off by default, being measured) the planner remembers the
whole run instead of its last wave: it reads a journal of every step (what ran, on which
entity, what came back, and the verdict it gave), its own previous hypothesis, and in the digest
which entity is tied to which (`links:`) and which ones the scoring rules group
(`cluster=C2/5`: an id and a size, never a confidence level).

When the planner wants to stop while one of those leads is still within its reach, PivotHunter asks it
once more, with the list: it plans them, or says why not, and its reason is shown next to the
lead. This costs one planner call at most per run, inside the run's LLM budget;
`TIA_AGENT_STOP_GUARD=false` turns it off.

While it runs, you can:

- **Pause**, **Resume** or **Stop** it.
- Veto, pin or exclude an entity.
- Give a hint for the next wave, or raise the budget.

The agent runs urlscan pivots on its own, within the daily search budget. Censys host and
certificate lookups (1 credit each, within the monthly budget) run without approval; Censys
searches need a paid organization plan (a free token gets 403), so the agent never plans them and
you can still run them by hand. Text from
the sources reaches the LLM only after screening (ADR-0006). Anything that looks like an
injection is withheld and flagged.

**Playbook** (toolbar) runs a fixed sequence of catalog transforms with no LLM. Its result is
predictable and its cost is known in advance.

### Read the result

- **Hunt outcome** (the strip above the graph): what the seeds led to, computed by rules from
  what the sources returned, never by a model. It is indicative: a passive source only knows
  what it indexed.
  - *Linked infrastructure found: true positive*: the seeds lead to infrastructure grouped in
    clusters (their assessments say how strongly);
  - *Infrastructure found, no cluster: real indicator*: hosts, certificates or scans, but no
    strong link yet;
  - *Registered, nothing served: weak indicator*: registration or routing data only (a parked
    or unused domain);
  - *No infrastructure found: likely false positive*: no source ties the seeds to anything; do
    not block or hunt on them without other evidence;
  - *Known benign or shared: false positive*: every seed is on a blocking MISP warning list;
  - *Not hunted yet*: nothing has run.

  **Per seed** lists what each seed (a URL with its host) is linked to and how many lookups ran
  on it. Both reports open with the same outcome.
- **Run panel** (right): the live feed of every step and its cost, and a replay once the run has
  finished. The **Outcome** card shows the latest finished run, or the one you pick in *Run to
  show*. It lists:
  - each scored cluster;
  - a candidate hunting rule in Shodan, Censys, FOFA, VirusTotal and urlscan syntax, with copy
    and a free Shodan count (validate it in the **Rules** tab). A private CA's issuer CN makes the rule on its
    own. The Shodan rule is counted for free: *huntable* (100 hosts at most), *wide* (add a
    trait), or *too broad* (a shared template, not one operator).
- **Clusters** (left): groups of entities joined by strong links that agree in time. Their
  confidence (low, moderate or high) is computed from the graph and `config/scoring.yaml`.
  It is an **indicative signal**: rules cannot tell a framework's default page from an
  operator's own CA. The assessment gives the judgment (below). A domain under another domain
  of the case is linked to it (*subdomain of*): the link joins clusters but adds no confidence.
- **Certificate OU.** mkcert writes the `user@machine` that issued a certificate in its OU; PivotHunter
  keeps it as a *Certificate OU* entity, pivotable on Shodan (count first).
- **Assessments.** An agent run ends by assessing its clusters of moderate confidence or above,
  on the run's LLM budget. Planning stops early enough to keep about $0.10 of that budget for
  them (the run then says so and completes). For any other cluster, **Assess** it yourself; until then a report
  says *Not assessed yet*:
  - **Writing:** the LLM writes from a numbered evidence pack, and every claim cites `[E:n]`.
  - **Checking:** a validator rejects a draft that names an indicator without citing it or
    invents one. A rejected draft gets one repair attempt, and if that fails it never reaches a
    report.
  - **Reading it:** click a citation to highlight the evidence in the graph.
  - **Alternative explanation** (`TIA_ASSESSMENT_ALTERNATIVE`, on by default; `false` turns it off): the
    assessment also argues the best reading that is not one adversary running it all (one
    hoster, one kit, infrastructure that is not the adversary's such as a sinkhole, different
    tenants over time, a common default) and says what would rule it out. It is checked like the rest: cited
    evidence only, and a passive check.
- **Inspector** (right): an entity's attributes and observations (which source, when). Text
  taken from a source is shown as untrusted.

### Tell the agent how it did (feedback and the library)

The agent learns from your verdicts, through a **library** of examples and corrections that the
next runs read when their case looks like this one.

- **Rate each rule** in the Outcome card: 👍, or 👎 with what was wrong: *generic trait*,
  *wrong field* (pick the clause when the rule has several) or *too broad*, and an optional note
  on what to do instead.
- **Review the run** (bottom of the Outcome card): *complete*, *partial* or *wrong*, what went
  wrong (*missed pivot*, *useless pivot*, *wrong assessment*), the decisive trait and a note. With
  *Save to the library*, a run that went right becomes an **example**; a reason becomes a
  **correction**.
- **An indicator the run missed:** paste it under the review, with the pivot that leads there.
- **Label a node** in the Inspector: *Confirmed*, *Unrelated* (no more pivots from it in this
  case) or *Generic trait* (never pivoted on or used in a rule again, in any case).

What happens next:

- Code applies what it can at once: a generic trait leaves the rules and the agent's options, a
  wrong field leaves that tool's rules.
- Before each wave, a run reads, from the library:
  - every correction about a value its case holds (this very infrastructure);
  - up to 3 other entries from a **similar situation**, for example certificates from a private
    or mkcert CA, a `user@machine` name in a certificate, or hosts behind a CDN. A new mkcert
    operator with another machine name meets your TraderTraitor example.
  The code picks them, not the model, and the feed shows each one it read and why.
- Entries are listed, and can be withdrawn, under **Lessons › Approved** (admin). They never
  carry the case's values as text; deleting the case removes those values from them.
- The eval never reads the library, so its cases stay a fair test of the agent.

### The case's rules: PivotHunter proposes, you validate

PivotHunter writes hunting rules; it does not hunt with them (the hunting happens in the engines). The
**Rules** tab of a pivot or framework case holds what the case produces (ADR-0017):

- **Proposed by PivotHunter:** the Athar rules PivotHunter builds by code from the case's latest code analysis
  of each repository (a family rule and its variants) or from its clusters (one rule per
  service). They follow the case: a new analysis or a new cluster changes them. Each says where
  it comes from.
- **The list (left) tells the rules apart.** Each row shows what the rule matches: its field
  conditions as the rule writes them (`http.title|contains`, `tls.cert.sha256`…), with the
  conditions no other listed rule holds first and brighter; a value shared with other rules is
  dimmed (hover it to see with how many). Under them: the cluster the rule comes from with its
  computed confidence and its hosts, and a strip of six engine codes (`SH ZE CE MO NE FO`),
  bold green for an exact render, struck through when the engine cannot express the rule.
- **Count on the engine you hunt with (optional).** **Count on** lists the engines that have
  an API key; Shodan is picked every time you open the tab, because its count is the only free
  one. Your preferred search provider (Settings) is marked in the list; it is never picked for
  you. Pick another engine and **Count** and **Count all** count there instead: the line under
  the picker says what each query costs and what is left of today's cap. Netlas spends one
  request per query (no coin), ZoomEye one request (and one point when the query has a
  result), Modat one search of the month and up to 10 of the month's results, Censys one
  credit (a free Censys token cannot search: PivotHunter tells you so). **Count all** on such an engine
  first shows the number of queries and asks you to confirm; a single count on Modat or Censys
  does too. A rule with several alternatives is counted one alternative at a time (one request
  each). When the engine's query is broader than the rule (fidelity *superset*: the engine
  does not index one of the rule's fields), the count reads **at most N**: an upper bound,
  conclusive when it is small. The result shows under the engine's queries and on the row,
  in the engine's own unit (hosts, responses, records); **Narrowest on** then orders by the
  picked engine. Nothing is counted on these engines unless you ask.
- **Find the rules worth your time.** **Count all** counts every listed rule on Shodan for free
  (no credit, about a second per query); each row then shows its hosts and a reading
  (*huntable*, *wide*, *too broad*, *no host today*). The **Suggested order** puts first the
  rules that pass the Athar checks, then the huntable ones, and last the ones that match
  nothing today or everything; four other orders sort by one fact each. It orders facts: it is
  indicative, not a verdict. A proposal's count is kept until you reload the page; a validated
  rule's count is kept with the rule.
- **The detail (right) is the rule.** Its Athar text as an editor shows it (line numbers,
  colours, blocks you can fold; `tests` starts folded), and next to it **every engine's query at
  once** with its fidelity, its notes and, on Shodan, its count. **Copy** a query, **Copy all**
  of them, copy the YAML or download the `.yml`. Use the up and down arrow keys in the list to
  walk through the rules.
- **Validate** a proposal as is, or **Edit** it and validate your version: the editor colours
  the text as you type, **Check** renders the queries of your version without saving, **Check
  and count** counts them too. **Dismiss** one you do not want (restore it from *Dismissed*).
  **Bring a rule** to paste your own. Every text is checked like `athar verify` before it is
  saved; a rule with an error is refused.
- **Validated:** each rule with its version, when it was validated, PivotHunter's proposal under an
  edited one, and **Count**. **Withdraw** undoes a validation (the proposal comes back) or
  deletes a rule you brought.
- Trends cases read the validated rules of the framework cases they compare.
- The signatures of earlier versions became validated rules (converted to Athar); a YARA rule,
  which cannot be converted, is kept as dismissed with its text.

### One rule for every engine: Athar

[Athar](https://github.com/Athar-HQ/Athar) describes a service fingerprint once, in YAML (the
`detection` grammar of Sigma), and PivotHunter renders it for each engine. PivotHunter pins the release
`v0.5.0` (ADR-0016).

- **Where you see it.** The **Rules** tab is the reference: every rule of the case, its text
  and its queries (see above). The Frameworks tab names the rules an analysis produced (one
  family rule, one alternative per file, plus its variants), says whether each is proposed,
  validated or dismissed, and opens it in the Rules tab; the same values as one query per file
  and engine (VirusTotal and urlscan included) are folded under *Queries per file*. The Outcome
  card of a run shows a cluster's rules (one per service) with the rules per engine underneath.
- **The rules per engine come from Athar too.** Each one is the same trait choice, converted
  by PivotHunter for that engine, with its fidelity shown next to the engine's name. An engine uses only
  values it can take whole, so the next trait fills the slot of one it cannot express. On the
  Outcome card each engine shows the rule for the cluster's **main service** (the one holding its
  most durable trait). That is the rule your rating and your "wrong field" note apply to. The
  cluster's other services are in its Athar rules. VirusTotal and urlscan have no Athar backend
  and keep their own rules. A Censys or Modat rule on one service keeps its
  `host.services: ( … )` / `same_service( … )` group.
- **Fidelity.** `exact`: the same results; `approximate`: a looser operator (tokenised text);
  `superset`: a part the engine cannot express was dropped, so it finds more hosts; `partial`: an
  alternative is not covered on that engine (named); `unsupported`: nothing converts. Shodan
  cannot OR across filters, so an Athar rule becomes one Shodan query per alternative.
- **Use it.** Copy each engine's query into the engine: PivotHunter does not run rules (2026-11-30).
- **Import a rule.** **Rules › Bring your own rule** and paste the YAML (a public Athar rule
  works). It is checked like `athar verify`; a rule with an error is refused. Its text is a
  third party's: a field that reads like instructions is named on the card, and no agent ever
  reads an imported rule. Custom probes are kept in the rule but never sent: PivotHunter does not scan.
- **What a rule PivotHunter writes says:** `author: autohunter`, the case's TLP as a `tlp.<level>` tag,
  the category `offensive-tool` (a framework) or `c2` (a cluster).

### Learn a framework's fingerprints from its code

The **Frameworks** tab of a *framework analysis* case (the tab it opens on) turns the source code
of an offensive framework into candidate hunting rules. Nothing is pivoted, and no search or count
runs. To look further at a host a rule found, open a pivot case with that host as a seed.

1. Paste the URL of a public github.com repository, for example
   `https://github.com/owner/framework`. Optionally add a branch, a tag (`tags/v1.0`) or a
   commit, the number of files to read (40 at most) and an LLM budget (USD 0.50 by default;
   about $0.01 to $0.05 per analysis on Mistral Small). Without a GitHub key, GitHub allows 60
   requests an hour, about one analysis of 40 files.
2. The agent works in five steps:
   - it pins the commit and lists the files, without reading them;
   - it checks, from the repository's description, topics, README and top-level folders, that
     it is an offensive framework (C2, agentic pentest platform, red-team console, phishing
     kit). If it is not (a terminal, a library, an ordinary app), it stops there: no file is
     read and no rule is written, because rules built from an ordinary product would only find
     its legitimate users. The result says why; **Analyse anyway** runs the same commit in full
     if you disagree;
   - it picks the files likely to hold what the servers show by default, from their paths only,
     helped by examples of earlier frameworks you approved (approved eval cases, and the
     *code_path* lessons in **Lessons**: each finished analysis proposes some as drafts);
   - it reads them by their git SHA;
   - it keeps a value only if it appears verbatim at the lines the model cites.

   Favicons (including Next.js `app/icon.*`) and certificate files are read by code, never by
   a model. When the code writes a whole page as one string, code computes its SHA-256 (a
   Censys body-hash rule).
3. The result shows three things:
   - **Rules from this analysis**: the Athar family rule and its variants by name and state;
     **Open** shows one in the **Rules** tab, where you read, edit and validate it.
   - **Queries per file** (folded): a query per tool, each from **one file**, because a scanner
     matches one service at a time. Each can be copied or counted for free (Shodan). A *+ default port(s)* rule narrows the one above with the
     framework's own settings (its default ports, its `Server` header), often set in another
     file. A *Combination to verify* is made of default values that are only distinctive
     together: count it before you hunt with it.
   - **Values kept**, each with a link to its file and lines at the analysed commit, and its
     signals: *computed by code*, *generic*, *configurable default* (operators may change it).
   - What was left out, and why. A path or value that looks like an instruction to an AI model
     is dropped and counted, never shown.

The rules are indicative: open each value's lines before you hunt with it. The analysis is
passive towards the framework's servers, but GitHub sees the reads.

### See trends across frameworks

A **trends case** compares framework cases: where the hosts matching their rules live, what they
have in common, and how it moves over time.

1. In each framework case, validate the rules you trust (Rules tab). A trends case reads the
   Shodan queries of the validated rules of the cases it compares (one per alternative).
2. Create a case of kind **Trends across frameworks**, then tick the framework cases to compare
   and **Save the list**. A framework case marked above the trends case's TLP cannot join. Change
   the list at any time with **Edit list**; each snapshot keeps the list it was taken with.
3. **New snapshot** shows a free estimate. Tick **Spend up to N Shodan credits** and take it.
   Counts are free. A rule that matches at most 100 hosts spends one credit to list them, only
   when its total changed since its last search, and never more than 10 credits per snapshot
   (`config/trends.yaml`).
4. The dashboard appears when the snapshot completes. **All frameworks** or one framework
   narrows every figure:
   - tiles: frameworks, rules read, hosts counted, values in common, IPs listed, IPs shared;
   - **What these frameworks have in common**: hosters, ASNs, countries, ports and certificate
     issuers in the top values of two or more frameworks, with each framework's share of its
     own hosts and the **lift** against the internet baseline (×2 = twice as common as on the
     internet);
   - **Where the hosts sit**: one facet at a time, with which frameworks show each value;
   - the listed IPs (rules within one page): network type, ASNs, countries, shared IPs, the
     full table and a CSV export;
   - lines across snapshots and the rules read.

The figures are indicative: where these frameworks' hosts sit, not a verdict. Snapshot IPs never
join a case. To investigate one, open a pivot case with it as a seed. ip-db.com lookups are capped
per snapshot; IPs left without them are filled by the next snapshot (cached 7 days).

### Export

Graph toolbar:

- **Report:** opens a preview where you read, copy or download the Markdown. **Preview** shows
  it formatted (headings, tables, lists; links and images are shown as plain text, never
  followed or loaded); **Markdown** shows the source. The view you pick is remembered. It has TLP
  marking at the top and bottom, and every indicator is defanged. Choose the template:
  - *assessment:* the full report;
  - *executive summary:* five sentences at most, key judgment first.

  Add your own template under `templates/reports/` (see its README).
- **STIX 2.1:** checked with the official OASIS validator. Not yet tested on a live OpenCTI
  import.
- **CSV:** all entity types.
- **PNG / SVG:** the graph image.

## 4. Working in the graph

| Action | How |
|---|---|
| Fit to screen | `F` |
| Full window (graph only, panels slide in at the edges) | **Full window** or `Shift+F`; `Esc` leaves |
| Keep a panel open in full window | pin button next to it |
| Hide an entity type, filter by time or strength | left panel |
| Show public-CA certificate names (hidden by default) | counter at the bottom of the graph |
| Text size, light/dark theme | top bar |

## 5. Expertise packs

The agent reads method from `skills/`: how to pivot on infrastructure, each source's quirks and
query syntax, the Athar language and intelligence writing; your own notes and lessons when you
add them. **Settings → Packs** shows each pack's review state. A pack reaches the agent only when
it matches its lock: after reading a pack, run `uv run tia skills approve <pack>` (in
`backend/`) and rebuild. The packs shipped with PivotHunter come locked.

To import your own material, run `uv run tia skills import`. It is staged and scanned in
`skills-local/`, which is never committed; once you activate and approve it, it is your
methodology (data class `analyst_methodology`): by default only Mistral may read it, which you
can change in `config/egress_policy.yaml`. A pack you write yourself under `skills/` gets the same
class when its `sources` cite your notes, unless its front matter says `data_class: public_osint`.

## 6. Safety model in one paragraph

- **Untrusted data.** Everything a source returns is treated as hostile: the values are
  validated, and free text is clipped, screened for prompt injection and never rendered as HTML.
- **LLM output.** It never sets a computed score, cluster or confidence level. Its own judgment
  is shown as such, next to the computed signals, must cite its evidence (checked), and never
  triggers anything by itself (ADR-0007).
- **Queries.** A query is rebuilt from typed clauses, never from concatenated text.
- **Secrets.** Keys never appear in the UI, the logs or the database.
- **Audit.** Every paid call, export and sign-in is recorded.
- **Read more:** the details are in [`THREAT_MODEL.md`](THREAT_MODEL.md) and
  [`../SECURITY.md`](../SECURITY.md).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Back at the sign-in screen after restarting the stack | expected: sessions live in API memory. Sign in again. |
| A source shows `no-key` | an admin sets it in Settings › API keys (or `uv run tia secrets set <name>`); no restart |
| The UI looks out of date after an upgrade | `docker compose up -d --build`, then reload the page |
| A run stopped with "budget" | raise the budget in the run panel and **Resume** |
| A pivot was skipped with "quota" | the provider's live quota or the local daily cap is spent; try tomorrow |

Smoke check after an upgrade. It costs nothing: no run, no credit, no LLM call.

```bash
cd backend
TIA_SMOKE_USER=<user> TIA_SMOKE_PASSWORD=<password> \
  uv run --with playwright python ../scripts/smoke/smoke.py
```
