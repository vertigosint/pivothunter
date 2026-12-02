<p align="center">
  <img src="docs/assets/pivothunter-banner.svg" alt="PivotHunter: agentic adversary-infrastructure hunting, from IOCs to Athar rules" width="880">
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-0c0f11?labelColor=181d22&color=e6cf4a"></a>
  <img alt="Status: v0.1, early release" src="https://img.shields.io/badge/status-v0.1%20early%20release-0c0f11?labelColor=181d22&color=5cc8e0">
  <img alt="Self-hosted" src="https://img.shields.io/badge/deploy-self--hosted-0c0f11?labelColor=181d22&color=7fd17a">
  <a href="https://github.com/Athar-HQ/Athar"><img alt="Rules: Athar v0.5.0" src="https://img.shields.io/badge/rules-Athar%20v0.5.0-0c0f11?labelColor=181d22&color=b993f2"></a>
</p>

**PivotHunter** is a self-hosted, agentic workbench for **adversary-infrastructure hunting**. Give it the indicators of a campaign, an intrusion set
or an incident. An LLM agent pivots across passive Internet-scan, certificate and registration
sources, within a budget you set and under your steering. You get back:

1. **more of the adversary's infrastructure**, as a graph where every link carries its source,
   cost and strength, grouped into clusters with a rule-computed confidence and a cited
   assessment;
2. **the rules that find the rest of it**, written once as [Athar](https://github.com/Athar-HQ/Athar)
   service fingerprints and rendered for Shodan, Censys, ZoomEye, Modat, Netlas and FOFA, each
   with its free count and how faithfully the engine can express it.

PivotHunter also reads the **public source code of an offensive framework** (a C2, a phishing kit, an
agentic pentest console) and derives the rules that find its servers, and it can **track how
many of those servers are exposed** over time.

> Pivot on what the adversary left behind, hunt for the rest, and keep the rule that finds it.

## Three workflows

| Case kind | You give | PivotHunter returns |
|---|---|---|
| **Pivot** | seed IOCs from a report or an incident (pasted as you have them, defanged or not) | a scored pivot graph, clusters with a computed confidence, an LLM assessment that cites its evidence and argues the best alternative explanation, open leads nobody tried, proposed Athar rules, a TLP-marked report and a STIX 2.1 bundle |
| **Framework** | the URL of a public GitHub repository | the framework's fingerprints (titles, headers, certificates, favicons, ports), each value checked verbatim at the lines it was read from, and the Athar rules built from them |
| **Trends** | the framework cases to follow | snapshots of how many servers each validated rule matches, by country, hoster and port |

<p align="center">
  <img src="docs/assets/screenshot-framework-rules.jpg" alt="The Rules tab of a framework case: from the public Havoc repository, PivotHunter proposed an Athar rule on the X-Havoc response header, cited to the line of code it was read from, with each engine's fidelity" width="880">
  <br><sub>A framework case on the public Havoc repository: the <code>X-Havoc</code> header rule, read verbatim from <code>teamserver/pkg/handlers/http.go</code>, validated after a free Shodan count rated it huntable (44 hosts on 2026-12-01).</sub>
</p>

The agent proposes; **you validate**. PivotHunter does not run your rules as a hunting service: a rule is
counted (for free on Shodan, or on the engine you pick) and copied into the engine you choose.

## Why it is built this way

- **The agent shows its work.** Every pivot comes with its rationale, cost, fan-out and strength
  in a live feed. You can pause it, veto a step, pin or exclude an entity, give a hint or change
  the budget while it runs. When it stops, it lists the leads nobody tried and why.
- **Code computes, the model judges.** Link strength, clusters and confidence are pure functions
  of typed facts and of rules you can read (`config/scoring.yaml`). Before each planning wave,
  code counts the shared traits for free, so the planner reasons over facts, not guesses. The
  LLM writes the assessment from a numbered evidence pack, and a validator rejects any uncited
  claim or any indicator that is not in the evidence.
- **Untrusted data never steers the agent.** Certificate names, banners, page titles and WHOIS
  fields are attacker-controlled. They reach the planner only as short screened tokens inside a
  spotlighted data block, or not at all; queries are parsed into typed clauses and re-rendered,
  never concatenated. A prompt-injection corpus and hostile benchmark worlds test it in CI.
- **Passive and budget-aware.** Every pivot reads third-party data only; anything that could
  touch the adversary (live DNS) is off by default and never offered to the agent. Paid sources
  count before they search, search within one page, and stay under daily and monthly caps.
- **Athar-native rules.** Rules are written by code, never by the model, and the converter is
  checked against the official Athar CLI's recorded verdicts on the public rule set.
- **Yours.** It runs on your machine. Keys stay in `secrets/` and are write-only from the UI;
  an egress policy decides which data class may go to which LLM provider; every paid call and
  every export is audited.

## Quick start

Requirements: Docker with Compose v2. A [Mistral](https://console.mistral.ai) or
[Anthropic](https://console.anthropic.com) API key for the agent; a Shodan key is strongly
recommended (the free count alone makes most of the method work).

```bash
git clone https://github.com/vertigosint/pivothunter.git && cd pivothunter
docker compose up -d --build --wait
```

Open <http://localhost:8080>. On the first visit PivotHunter asks you to create the administrator
account and to prove you run this instance with the access token the API printed at start:

```bash
docker compose logs api | grep "Access token"
```

Then go to **Settings › API keys** and paste your keys (write-only: they are never shown again).
Everything listens on `127.0.0.1` only. Ports, if 8080 or 8000 are taken: copy `.env.example`
to `.env` and change `TIA_WEB_PORT` / `TIA_API_PORT`.

The **[user guide](docs/USER_GUIDE.md)** walks through a case from seeds to report, the cost of
each source and the safety model.

## Sources

Every source is optional: one without a key is shown as such and never offered to the agent.

| Source | Used for | Cost and how PivotHunter spends it |
|---|---|---|
| RDAP, crt.sh, RIPEstat | registration, certificates, routing | free |
| Shodan | hosts, services, fingerprints, passive DNS | a count is free; a search costs 1 credit and runs only on a small result |
| Censys | host and certificate lookups | 1 credit per action; searches need a paid plan and an explicit confirmation |
| ZoomEye, Modat, Netlas | searches on other scanners' views of the Internet | count or one-record probe first, then one page, within a daily cap |
| urlscan.io | pages, redirects, resources | search only, never a scan submission; daily cap |
| VirusTotal | resolutions, file relationships | manual only (a free key allows one request a day) |
| ip-db.com | IP context | daily cap |
| GitHub | framework code analysis | public repositories, read-only; a token raises the hourly limit |
| MISP warning lists | known-benign values (resolvers, CDNs, sinkholes…) | free, read from GitHub every 6 hours |
| Live DNS (DNS over HTTPS) | resolutions | **active**: off unless you enable it, manual pivots only |

LLM providers: Mistral and Anthropic (models, prices and fallbacks in `config/models.yaml`). A
typical agent run costs $0.05 to $0.30, a cluster assessment about $0.03, and a framework
analysis about $0.01 to $0.10.

## How it works

```mermaid
flowchart LR
    S[Seed IOCs] --> E[Free enrichment<br/>wave 0 + second hop]
    E --> C[Trait census<br/>free counts, by code]
    C --> P{{Planner LLM<br/>reads a screened digest}}
    P -->|catalog transforms,<br/>typed queries| X[Pivots<br/>noise filter · budget · quotas]
    X --> G[(Graph<br/>provenance)]
    G --> C
    G --> R[Scoring and clusters<br/>rules, not the LLM]
    R --> A{{Assessment LLM<br/>cited, validated}}
    R --> Q[Athar rules<br/>written by code]
    A --> O[Report · STIX 2.1]
    Q --> O
```

- **Engine.** A wave-based planner (plan, act, evaluate) with hard budgets, steering checkpoints
  and a stop guard; an optional LangGraph engine adds a hunt agent that proposes signatures which
  code validates, counts and runs. Prompts are versioned files pinned per engine, so a run is
  reproducible and a benchmark replay is byte for byte.
- **Knowledge.** Expertise packs (Markdown) give the agent pivoting tradecraft, each source's
  query syntax and the Athar language; a pack is served only when it matches its approval lock.
  Add your own methodology under `skills-local/` (`tia skills import`). Analyst feedback on
  rules and runs becomes a reference library that code matches to new cases.
- **Stack.** FastAPI, SQLAlchemy and Postgres, arq on Redis, React 19 and Cytoscape.js, served
  same-origin through nginx with a strict CSP. Local accounts with Argon2id and optional TOTP.

The design decisions are written down as [architecture decision records](docs/adr/), and the
[threat model](docs/THREAT_MODEL.md) covers STRIDE and the OWASP Top 10 for LLM applications.

## Benchmarks

Agent changes are judged on several live runs per benchmark case, in frozen worlds that answer
the real source clients, scored on recall, extra infrastructure, credits and LLM cost; CI
replays recorded decisions against a regression gate. The engine ships here (`tia eval`); the
maintainers' cases do not, so that they never leak into packs, prompts or training data. See
[`eval/README.md`](eval/README.md) to build your own.

## Status

v0.1 is an early release: the three workflows work end to end, and the defaults are tuned on a
handful of real cases. See the [roadmap](docs/ROADMAP.md) and the
[release notes](docs/releases/v0.1.0.md). Not built: OpenCTI push (the STIX export is validated
with the OASIS validator, not yet imported into OpenCTI), Validin (waiting for a documented
response shape).

## Contributing, security, licence

Contributions are welcome: read [`CONTRIBUTING.md`](CONTRIBUTING.md) (and
[`AGENTS.md`](AGENTS.md) if you work with a coding agent). Report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md). PivotHunter is licensed under the
[Apache License 2.0](LICENSE); third-party data keeps its own licence ([`NOTICE`](NOTICE)).

**Acknowledgements.** [Athar](https://github.com/Athar-HQ/Athar) for the rule format and its
public rules; [Pivot Atlas](https://gopivot.ing) for the pivoting handbook the agent can import;
the [MISP warning lists](https://github.com/MISP/misp-warninglists) and the
[CCADB](https://www.ccadb.org) for the noise filters.

The code base keeps its original codename, `tia`, in the Python package, the CLI and the
`TIA_*` settings.
