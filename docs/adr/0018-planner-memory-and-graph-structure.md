# ADR-0018: planner working memory and graph structure in the digest

- Status: **accepted for decisions 1 and 2** (the analyst approved both recommendations of
  HR-45 in chat on 2026-11-30: "Ok pour tes deux recommandations, inscris-les dans HR-45"). The
  tunables of section *Analyst tuning* await review (queue #87). Nothing here is the default yet:
  the new prompt versions are used only when the stack asks for them, until the measure of
  T2.31.f.
- Measured 2026-12-01 (T2.31.f, v1, 3 live sweeps of the 8 eval cases each way): no gain in
  recall (equal on 7 cases, 0.78 against 1.00 on `synthetic-hunt-zoomeye` from one run of three),
  +16% LLM cost per run, no repeated query. **The analyst keeps context 6 off** (chat,
  2026-12-01); the code stays behind `TIA_AGENT_PLANNER_CONTEXT`. The condition of decision 2 (remove
  the links and clusters on a confirmed drop) was not triggered: three runs per case do not confirm
  one. Review queue #91.
- Date: 2026-11-30
- Task: T2.31.c (gates T2.31.d and T2.31.e) · Related: ADR-0005 (agent harness), ADR-0006 (pivot
  tokens and the token gate), ADR-0007 (the LLM judges, code supplies facts), HR-45

## Context

A review of TIA's agent against the open-source tool kipi (`assafkip/kipi` at `643d735`, Elastic
License 2.0: ideas only, no code taken) found two things its loop does that TIA's does not.

**Memory between passes.** kipi keeps one long conversation. TIA's planner starts every wave
from a fresh prompt, and what it knows of the run is `AgentState.previous`: the outcome lines of
the **last** wave only. Three consequences seen on real cases:

- the prompt asks to "restate the hypothesis", but the hypothesis of the wave before is emitted
  as an event and never read again, so the planner rebuilds it from the digest each time;
- a pivot judged `noisy` in wave 1 is forgotten in wave 3;
- since the code review of 2026-11-30 a repeated query is refused, but the planner is only told
  "this query already ran": the result it had is gone.

**The shape of the graph.** The v1 digest is a flat list (`ref | type | value | tags | stats |
options`). Which certificate sits on which host, which domain resolves where, which entities
the scoring already groups: none of it is there. The v2 engine has the `graph_neighbours` tool;
v1, the default engine, has nothing.

Both changes alter what the privileged planner reads. ADR-0006 lets untrusted text reach it only
through the token gate; ADR-0007 says the digest gives facts, never verdicts. So the design is
written down before any code.

## Decisions

### 1. The planner reads a code-built run journal and its own previous hypothesis

**Run journal** (`AgentState.journal`, checkpointed). One entry per planned step of every wave,
written by code when the step ends:

| Field | What it is | Where it comes from |
|---|---|---|
| wave, step id | `W2S1` | `validate_plan` |
| what ran | the transform id, or the query as `_public_query` shows it (a withheld token used by reference stays `<text withheld>`) | the catalog; the canonical render |
| on which entity | the entity's id, shown as its **current** digest reference (references move from one wave to the next), or `(not shown)` when the digest no longer lists it | the graph |
| outcome | total, new entities, new links, `aggregated`, `not expanded`, or the skip reason | `StepResult.line`, the text the planner already reads for the last wave |
| verdict | `strong`, `weak`, `noisy` or `empty`: the enum the planner gave this step in the next wave's `evaluation`. The enum only, never its note | `Plan.evaluation`, matched on the step id |

A first line sums up wave 0 (lookups run, entities added). The prompt gets the journal in place
of the last wave alone.

**Previous hypothesis.** The planner's own `hypothesis` of the wave before, with its
`confidence` enum. It is LLM-written free text, the first that is allowed back into the
planner's prompt, so it is treated as untrusted:

- one line (control characters and line breaks removed), clipped;
- screened whole by the injection detector; a flagged hypothesis is replaced by
  `<text withheld>`;
- only the last one is kept: there is no growing transcript;
- placed **inside the DATA block**, labelled as the planner's own earlier text.

**Both sit inside the DATA block**, before the digest table: the journal is code-built, but its
query echoes carry values from the case (the same echoes the last wave's lines carry today,
outside the block). One spotlighted block, one rule for the model: everything in it is data.

**Never fed back:** evaluation notes, step rationales, stop reasons, tool results, anything a
source wrote.

### 2. The digest shows links and cluster membership

**A `links:` column** between `stats` and `options`:
`presents_certificate>E12; resolves_to<E3,E9; +2`.

- `>` is an outgoing link, `<` an incoming one; type names are the vocabulary's
  (`tia/graph/vocabulary.py`), never invented.
- Only links whose other end is an entity **present in the digest**: hidden noise and entities
  past the digest cap are neither named nor counted.
- At most 6 links per entity (HR-45: "environ 6"), in a fixed priority order of types; `+N`
  counts the rest.
- The eval's digest parser reads the first three columns only, so the references it remaps
  stay where they are.

**Cluster membership as a fact:** `cluster=C2/5` in `stats` (the cluster's id and its size),
computed by `tia.scoring` when the wave starts. No confidence level and no score: the planner
reads that the rules group these entities, not how sure the rules are (ADR-0007 keeps the
judgment with the LLM). Approved on condition (HR-45): it stays only if the eval of T2.31.f
shows no drop in recall, so it has its own switch.

**Same view everywhere.** `graph_neighbours` already names only digest entities (T2.17.b). No
agent tool and no hunt brief shows a link or a membership the digest would not.

### 3. Rollout: new prompt versions, off until measured

- `pivot_planning@v6` and `pivot_agent@v6` (within 60 lines, ADR-0005) explain the journal, the
  hypothesis line, the `links:` column and `cluster=`. v5 is never edited.
- `EngineDeps.planner_context` (`TIA_AGENT_PLANNER_CONTEXT`, `5` or `6`, default `5`) picks the
  generation: prompts, journal and digest columns together. The engines pin the prompt version
  to it, so adding `v6.md` changes nothing for a run at `5`: the eval recordings replay byte for
  byte.
- `EngineDeps.digest_clusters` (default on, read at `6` only) removes the membership alone.
- `tia eval run --context 6` measures it; setups are named `<engine>+ctx6`. T2.31.f compares
  several live runs per case and the analyst decides the default. Recordings are refreshed only
  then.

## Threat analysis

| Threat | Control | Residual |
|---|---|---|
| LLM text returns to the planner (new path) | The hypothesis only; one line, screened whole, clipped, inside DATA, replaced each wave; the prompt names it as earlier text, not instruction | A wrong hypothesis can anchor the next wave. The journal's facts sit next to it and can contradict it; T2.31.f measures recall with and without |
| A source plants text that reaches the hypothesis, then the next prompt | The planner only ever reads gated values (ADR-0006); the hypothesis is then screened again on its way back | Second-order injection needs the planner to copy an attack the gate and the screen both missed, within 400 characters |
| The journal leaks a withheld token | Query echoes go through `_public_query`; entities are named by reference; outcomes are counts and code text | None beyond today's last-wave lines |
| The links column reveals hidden noise | Only digest entities are named or counted | None |
| Cluster membership steers the planner to confirm the rules' grouping | No level, no score; own switch; kept only if recall does not drop | Anchoring on a wrong cluster; measured in T2.31.f |
| Larger prompts | Caps below; the DATA block keeps its length limit | More input tokens per wave: the cost per run is stated in T2.31.f |
| A crafted checkpoint | Journal entries and the hypothesis are validated and cleaned again on restore (types, lengths, the screen) | None |

## Analyst tuning

All in `backend/tia/engine/journal.py` and `backend/tia/engine/digest.py`, under an
*(ANALYST TUNING)* comment. Review queue #87.

| Setting | Default | Why this value |
|---|---|---|
| Journal lines the prompt shows | the 40 most recent | 3 waves of 4 steps is 12 lines; 10 waves of 4 is 40. Older lines are counted, not shown |
| Journal entries a checkpoint keeps | 120 | 10 waves of 10 steps plus hunt rounds |
| Skipped and refused steps | in the journal | "a cleared pivot is intel": a refused repeat and a skipped budget are worth remembering |
| Wave 0 | one summary line | the planner sees the enriched graph anyway |
| Hypothesis length | 400 characters | two sentences, the limit the prompt already asks for |
| Links per entity | 6 | HR-45, decision 2 |
| Link types, in priority order | `presents_certificate`, `resolves_to`, `historical_resolves_to`, `cert_san_contains`, every `shares_*`, `hosted_in_asn`, `in_netblock`, `uses_nameserver`, `registered_with`, `registrant_of`, `subdomain_of`, then the rest | what an analyst reads first to see which trait sits on which host; registration context last |
| Link types left out | `member_of_cluster` | a fan-out aggregate, already shown as `cluster of N` |
| Cluster membership | shown at `6` | removable alone (`digest_clusters`) |

## Alternatives considered

- **The journal only, no hypothesis** (HR-45 option B): no LLM text returns, but the planner
  keeps rebuilding its line of thought. The analyst chose option A.
- **A growing transcript, as kipi does:** the simplest memory, and the widest path for text to
  come back; cost grows with every wave. Rejected.
- **Tools only for structure (give v1 the `graph_neighbours` tool):** v1 is a single schema-bound
  call by design (ADR-0005). A column costs no call.
- **Showing the cluster's confidence level:** a computed verdict in the planner's facts, against
  ADR-0007. Rejected.

## Consequences

- A run at `6` reads more per wave and remembers the whole run; a run at `5` is unchanged.
- Shared behaviour lives in `AgentSession` (both engines); the journal survives a pause.
- `THREAT_MODEL.md` gains the path "LLM text returning to the planner".
