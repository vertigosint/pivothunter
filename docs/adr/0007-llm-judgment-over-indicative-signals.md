# ADR-0007: The LLM judges from collected facts; computed scores are indicative signals

- **Status:** accepted: the analyst set the direction and approved the plan on 2026-11-12 in chat
  ("Oui pars là-dessus").
- **Date:** 2026-11-12
- **Amends:** spec §9.2 rule 2 and §6.5 (deterministic verdicts), ADR-0006 *threat* section;
  AGENTS.md *Scoring*, *Assessments and reports*, *Decisive pivots by rule*.
- **Analyst direction (2026-11-12, in chat, after the TraderTraitor real case):**
  - "Il faut que ce soit le LLM qui réfléchisse en fonction des éléments collectés et des pivots
    et des résultats des requêtes API des différents outils."
  - "Il faut que le prompt envoyé au LLM soit vraiment très pertinent pour assurer du pivot
    pertinent. On peut donner un score mais cela doit être indicatif et pas figé. Car chaque
    situation sera spécifique."

## Context

On the analyst's TraderTraitor case (`ea8f4e9d`, 2026-11-12) the Shodan hunting rule was right
(the private mkcert CA's issuer CN, 2 hosts), but the report argued from the wrong evidence:

- the cluster was held by the generic FastAPI 404 body and header hashes (the body hash is
  shared by 306,833 Shodan hosts) scored *strong* 0.81;
- the decisive link, both certificates issued by the same private CA, was *weak* (the generic
  `shares_cert_cn` cap of 0.3) and never reached the assessment's evidence pack;
- the assessment therefore recommended searching Certificate Transparency for private
  certificates and re-enriching ASNs already in the graph.

Fixing this with more fixed rules (a cap exception for private issuers, a fan-out override)
would work for this case and fail on the next one. An analyst reads the same facts and judges:
who controls this trait (the operator, the hoster, a framework default)? How many hosts share
it? What did the case already show? The LLM can do that reading if it is given the facts.

## Decisions

### 1. Computed scores become indicative signals

`tia.scoring` is unchanged as code: link strength, credibility, clusters and the confidence
level stay pure functions of the graph and of `config/scoring.yaml`. What changes is their
place:

- the UI and the reports label them **computed signals (indicative)**;
- computed clusters remain the graph's grouping (what is assessed, what the Outcome card shows),
  not the final word on what belongs together;
- machine exports (STIX `confidence`) keep the computed level: an export must not change because
  of a model's reading.

### 2. The LLM states its own judgment, from cited facts

The cluster assessment (`cluster_assessment@v2`) writes, besides the narrative:

- `judgment`: its likelihood that the cluster is one operator's infrastructure
  (`almost certain` … `unlikely`, the existing scale);
- `decisive`: the evidence ids of the links or traits that really tie the cluster;
- `generic`: the evidence ids it considers generic (hoster, framework default, shared CA…),
  each with a one-line reason.

It may disagree with the computed strength, for example rate a 0.81 link as generic. The report
shows both side by side, and flags a disagreement. The evidence validator still rejects any
text that cites a missing id, names an indicator absent from the evidence, or names a case
entity without citing it; `decisive` and `generic` must be evidence ids.

### 3. The LLM gets the facts that make the judgment possible

Facts are collected and counted by code, never judged by code:

- **Trait census:** a free Shodan count (0 credit) for each shared fingerprint or token of the
  case that has none yet (body and header hashes, JARM, certificate CN/O, header values, banner
  hashes), a few per wave; stored as `shodan_count`.
- **Certificate facts:** the role of a certificate name (issuer or subject), whether the issuer
  is a public CA (CCADB list) or private, the hosts of the case behind it, and the certificate's
  SAN names (validated domains, `cert_san_contains`).
- The digest (planner) and the evidence pack (assessment) show these facts next to each entity
  or link. The evidence pack also carries the traits one hop behind the cluster's certificates
  (an issuer CN), so the decisive link can be cited.

### 4. The planner reasons before it pivots (`pivot_agent` v4)

The prompt asks, for each candidate pivot: who controls this trait, how many hosts share it,
what the case already shows, and which pivot can reveal the most operator-specific
infrastructure for the budget left. It gives a few worked examples from the analyst's cases and
asks for a one-sentence reason per step.

The decisive-pivot rule (`AgentSession.decisive_first`, HR-17) becomes a **recommendation** shown
in the digest (`recommended: a private CA's issuer CN`), which the planner may decline with a
reason. The forced rule stays in code behind `TIA_DECISIVE_RULE` (off by default) for the eval
and as a fallback.

## Security: what stays, what changes

The LLM reads attacker-controlled data (certificate names, banners, headers). With this ADR an
injection could, at worst, sway the judgment shown to the analyst. Controls:

- unchanged: the token gate and spotlighting (ADR-0006), typed planner steps validated server
  side, worst-case budgets, the egress policy, no generic fetch tool;
- the judgment must cite evidence ids that exist; the evidence pack shows values through the
  digest's gate, so withheld text and injection suspects never reach it;
- the computed signals stay next to the judgment, and a disagreement is flagged for the analyst;
- nothing is automated from the judgment: it triggers no pivot, no export, no block;
- the red-team corpus (`tests/security/injection/`) keeps asserting that an obeying mock LLM
  changes no computed verdict, tool call or export.

## Consequences

- Better reports when the facts are there; the quality now depends on the prompts, measured by
  the eval (several live runs per case, HR-16 cases).
- The census spends Shodan API calls (free, rate-limited to 1 request per second): a few per
  wave, capped in config.
- Spec §9.2 rule 2 now reads: computed signals come from rules and are never set by an LLM; the
  LLM's judgment is shown as such, cites its evidence, and is never acted on automatically.
