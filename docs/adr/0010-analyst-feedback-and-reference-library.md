# ADR-0010: analyst feedback loop and reference library

- Status: accepted (analyst in chat, 2026-11-15: "Ok pour les motifs. Enchaine toutes les étapes")
- Date: 2026-11-15
- Task: T1.35 · Related: ADR-0005 (lessons, decision 7), ADR-0006 (token gate), ADR-0007 (LLM
  judgment over indicative signals)

## Context

After a run the analyst knows whether it went right, but nothing captured that judgment, so the
agent improved only when someone changed the code. The analyst asked for continuous feedback:
when a rule is good, say so and keep the run as an **example the agent can draw on** for a new
case; when it is bad, say what was wrong and have the **next runs take it into account**.

An example is not an eval case. An eval case measures the agent and must never be seen by it,
or the benchmark stops measuring anything. Examples feed the agent; eval cases stay held out.
The eval already runs with lessons off, so it can measure the library's effect (with and without).

## Decisions

1. **Typed, append-only verdicts** (`run_reviews`, `feedback`). A run review: verdict
   `complete | partial | wrong`, an optional reason, an optional decisive trait, a note. A rule
   rating: `good`, or `bad` with a reason. An entity label: `confirmed`, `unrelated` (optionally
   for reason `generic_trait`). A missed indicator, parsed like a seed. Reasons approved by the
   analyst: generic trait, wrong field, too broad, missed pivot, useless pivot, wrong assessment.
   The latest item per target is the current one (timestamps set in code, to the microsecond).
   Everything is checked against the case: **a rated rule must be one the code rendered for the
   case** (matched by tool and canonical query, recomputed server side), never the text sent.
2. **The library is `lessons` rows of kind `example` and `correction`**, approved at save because
   the analyst writes them, withdrawn from the Lessons page like any lesson. A run review saved to
   the library makes an example (verdict complete or partial) and, with a reason, a correction. A
   bad rule rating, a generic-trait label and a missed indicator make a correction at once (the
   analyst asked that the next runs take it into account). The same correction is stored once.
   - **What the planner reads is built by code** from typed facts: entity types, catalog
     transform ids, tool field names, the verdict and the reason, plus the analyst's note
     (trusted, screened by `is_injection_suspect` before it is served, like any lesson).
   - **Case values are triggers, never prompt text.** They are matched by code (exact,
     casefolded) against a new case's entity values.
3. **Runs read the matching entries** before each wave (`AgentSession.library_references`, both
   engines). Selection is code, never the model (analyst 2026-11-15, option 1):
   - a **correction about a value the case holds** always applies (it is about this very
     infrastructure; at most 10, a safety bound);
   - every other entry applies when the case shares enough of its **situation**: typed features
     computed by code (`tia.feedback.situation`) from entity types, certificate roles, noise
     categories and the shape of a cleared token. Specific features weigh 3 (private CA issuer,
     mkcert CA, a `user@machine` name in a certificate), context features 1 (CDN, cloud, dynamic
     DNS, hoster rDNS, default certificate or page, prevalent trait), the presence of a
     fingerprint type 0.5. An example needs 3 by default (one specific feature, or several
     context ones); a type-level correction (wrong field, too broad) needs 0.5. Best first, at
     most 3. So a new mkcert operator with another machine name meets the TraderTraitor example.
   - Why code and not the model: other cases' values never reach the LLM, adversary text in
     the digest cannot steer which correction is read, the prompt does not grow with the
     library, and a correction the analyst wrote is never skipped. The trade-off is that only
     the situations the code can name are matched; a new one is a new feature. v1 puts them in the planner's
   expertise block, LangGraph in its analyst-guidance section; either way the call declares
   `analyst_methodology`, so the egress policy keeps it on Mistral. A `skill_consulted` event names
   each entry (title and ref, no value). Off unless `TIA_AGENT_LIBRARY` (on in the stack, off in
   the tests and the eval: `EngineDeps.library = False`).
4. **Code first where it can** (`tia.feedback.corrections`). A value the analyst called a generic
   trait is never offered as a pivot (digest tag `generic-by-analyst`) nor used in a hunting rule,
   in any case. A field the analyst called wrong is dropped from that tool's rules for that entity
   type, in any case. An entity marked unrelated keeps no pivot option in its case
   (`unrelated-by-analyst`). Confirming a value later lifts the generic flag.
5. **Retention.** Deleting a case deletes its reviews and feedback, and strips its values from the
   library entries it produced (`triggers` emptied, `case_deleted: true`): the code-built lesson and
   the analyst's note stay, type-level matching still works.

## Consequences

- The default engine (v1) and LangGraph read the same entries; an eval run never does, so eval
  cases stay held out and the library's effect can be measured (eval with the library on).
- A generic-trait verdict is global and immediate: it can hide a value from every case. The Lessons
  page lists every correction; confirming the entity in any case lifts it.
- New spec surface: `GET/POST /api/v1/cases/{id}/feedback`, `POST /api/v1/runs/{id}/review`
  (signed-in users, CSRF like every write, audited as category `feedback`).
- Residual risks: the analyst's note is free text the planner reads. It is trusted (the
  authenticated analyst) but still screened for injection; a flagged note is not served and the
  code-built text alone reaches the planner. A note could hold an indicator the analyst typed: it
  stays the analyst's methodology (Mistral only) and is never sent elsewhere.
- Features, weights and caps (`tia/feedback/situation.py`, `MAX_SERVED = 3`,
  `MIN_SITUATION_SCORE = 3`) are ANALYST TUNING, listed in the review queue.
