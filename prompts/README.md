# Prompts

Versioned task prompts, loaded by `tia.llm.prompts.PromptLoader` (spec §5.2): `prompts/<task>/vN.md`.

- **Never edit a released version in place.** Add `v(N+1).md`. The loader picks the highest version
  unless a version is pinned, and every LLM call records `task@vN` plus the prompt hash in the audit log.
- Prompts are **trusted** instructions. Untrusted data (source results, report text) never goes
  in a prompt file. It is inserted at call time through the trust-boundary digest and
  spotlighting (`tia.trust`), never by string formatting.
- Placeholders use `$name` (Python `string.Template`). A missing value is an error.
