# ADR-0012: case kinds, pivot or framework

- Status: proposed. The analyst asked for the feature in chat on 2026-11-16: "on peut partir sur
  le type de cas à gérer au niveau de l'interface pour qu'à l'ouverture on choisisse si on
  pivote/hunting ou si on analyse un framework". The contract change is in the review queue (#57).
  Both choices of #57 confirmed by the analyst on 2026-11-17: "Oui je confirme les deux choix."
- Date: 2026-11-16
- Task: T1.37 · Related: ADR-0008 (framework code analysis), ADR-0006 (token gate), spec §9
- Amended 2026-11-17 by ADR-0013 (T1.38): a third kind, `trends` (see *Amendment* below).

## Context

A case could hold everything at once: seed indicators, pivots, the agent, and code analyses of
public repositories (T1.32). Two different jobs ended up in one container.

- **Pivot (hunting):** start from indicators and follow their infrastructure.
- **Framework analysis:** read a public repository and derive hunting rules from its code.

The analyst wants the job chosen when the case is created. The guard rail is: "un IOC en input ne
peut pas générer d'analyse sur GitHub". This also prepares the cross-case trend dashboard
(T1.38), which reads framework cases only.

## Decisions

1. **One field, `cases.kind`**, `pivot` or `framework`, with a CHECK constraint. Migration `0009`
   classifies existing cases:
   - a case is `framework` when its only runs are code analyses and it holds no entity;
   - every other case is `pivot`, and its code analyses stay readable.
2. **Chosen at creation, never changed.** `CaseCreate.kind` defaults to `pivot`, so API clients
   older than T1.37 keep working. `CaseUpdate` has no `kind` field: sending one gets 422. A kind
   that could change after the fact would let an indicator reach a framework case.
3. **Policy in one table** (`tia/cases/kinds.py`, `ALLOWED`). Each restricted action belongs to
   exactly one kind; a test enforces this.

   | Action | pivot | framework |
   |---|---|---|
   | Seeds (indicators) | yes | no |
   | Manual transforms | yes | no |
   | Playbooks | yes | no |
   | Agent | yes | no |
   | Code analysis (GitHub) | no | yes |

   Both kinds keep the actions that only read, or that hunt with a rule the analyst holds:
   signatures, composite queries (free counts, one-page searches), assessments, reports, exports
   and feedback. A framework case therefore fills its graph only through rule searches.
4. **Enforced in the services, not only in the routes.** The check (`require_kind`, `check_kind`)
   runs in:
   - `import_seeds`;
   - `create_manual_run`, `create_playbook_run`, `create_agent_run`;
   - `create_code_analysis_run`.

   The API, the CLI and any later caller get the same refusal. The routes, including the free
   agent and playbook estimates, return **409** with a fixed message, and 404 still comes first.
   An unknown kind accepts nothing.
5. **The UI follows the server.**
   - The *New case* form has no preselected kind: *Create case* stays disabled until the analyst
     picks one.
   - A pivot case shows Graph, Indicators and Signatures.
   - A framework case opens on Frameworks, then Signatures and Graph. Its graph offers no agent,
     no playbook, no transform menu and no Pivots section.
   - The case list shows the kind and can filter on it (`GET /cases?kind=`).

## Consequences

- An indicator can no longer lead to a GitHub read: a pivot case refuses code analysis, and the
  planner has no code-analysis tool anyway (ADR-0008).
- A repository can no longer seed pivots: a framework case refuses seeds, transforms, playbooks
  and the agent.
- **Trade-off:** looking further at a host found by a rule now means opening a pivot case with
  that host as a seed. This is deliberate: the job changes, so the case changes.
- **Frozen contract changed:** `CaseOut` gains `kind`, and `CaseCreate` gains an optional `kind`.
  The change is additive, and older clients keep the old behaviour as pivot cases.

## Amendment (2026-11-17, ADR-0013): a third kind, `trends`

The analyst asked for trends to live in a case of their own: "créer un case, sélectionner le type
(tendances), sélectionner les frameworks qu'on veut dans l'analyse et ensuite cela affiche le
dashboard".

- `cases.kind` accepts `trends` (CHECK constraint in migration `0010`).
- A trends case's only action is `CaseAction.TRENDS`: its framework list and its snapshots.
- Signatures and composite queries become an action of their own, `CaseAction.HUNT`, which pivot
  and framework cases both keep and a trends case refuses (409). The rule "each restricted action
  belongs to exactly one kind" becomes: the pivot-only and framework-only actions stay disjoint,
  they share only `HUNT`, and a trends case shares nothing with either.

| Action | pivot | framework | trends |
|---|---|---|---|
| Seeds, transforms, playbooks, agent | yes | no | no |
| Code analysis (GitHub) | no | yes | no |
| Signatures and queries (`HUNT`) | yes | yes | no |
| Framework list and snapshots (`TRENDS`) | no | no | yes |
