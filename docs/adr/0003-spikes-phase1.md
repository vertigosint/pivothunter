# ADR-0003: Phase 1 API spikes (read-only doc review)

- **Status:** draft — HR-05 (live keys) still open for quota/credit verification
- **Date:** 2026-10-29

## Shodan

- **Docs:** https://developer.shodan.io/api
- **Verified in this spike:** API uses API key query parameter; account endpoints expose query credits (exact field names: `TODO(verify)` against current `/api-info` response).
- **Count/facet:** Search API supports `facets` parameter on search (see API docs). Prefer count-only queries where documented to save credits — `TODO(verify):` per-endpoint credit cost table from https://developer.shodan.io/pricing

## Validin

- **Docs:** https://docs.validin.com/ (confirm base URL and auth header format)
- **Coverage:** Passive DNS and host response pivots planned for MVP — `TODO(verify):` endpoint paths and rate limits from current docs.

## Anthropic Claude

- **Docs:** https://docs.anthropic.com/en/api/messages
- **Structured output:** Messages API supports JSON / tool use (see current “structured outputs” guide) — `TODO(verify):` model IDs for Sonnet/Haiku class defaults in `config/models.yaml`.
- **Models:** Check https://docs.anthropic.com/en/docs/about-claude/models for current IDs at deploy time.

## Mistral

- **Docs:** https://docs.mistral.ai/api/
- **Structured output:** JSON mode / tool calling documented per model — `TODO(verify):` current model slugs and schema-mode support.

## Actions

- T1.03/T1.04 adapters must link each implemented feature to a doc URL in code comments.
- Re-run this spike when HR-05 keys are available to record live `/api-info` and Validin quota responses.
