# ADR-0002: Core contracts (frozen after HR-02)

- **Status:** accepted — HUMAN-REVIEW(HR-02) — **frozen 2026-10-29**
- **Date:** 2026-10-29

## Summary

Python `Protocol` + Pydantic models in `backend/tia/contracts/` define boundaries between API, LLM layer, tool gateway, infra engine, hunt engine, and exporters. Stub implementations live in `contracts/stubs.py` for M0 tests.

## Contracts

| Module | Types |
|--------|--------|
| `llm.py` | `LLMProvider`, `LLMRequest`, `LLMResponse`, `ProviderCapabilities` |
| `sources.py` | `SourceClient`, `SourceQuery`, `SourceResult` |
| `transforms.py` | `Transform`, `TransformInput`, `TransformOutput` |
| `query.py` | `CompositeQuery`, `QueryClause`, `QueryRenderer` |
| `trust.py` | `TypedFact`, `UntrustedText`, `StrRef` |
| `events.py` | `RunEventType`, `RunEventPayload` |
| `skills.py` | `SkillStore` |
| `exporter.py` | `Exporter`, `ExportRequest`, `ExportResult` |
| `hunt.py` | `HuntExecutor`, `HuntQueryRequest`, `HuntQueryResult` |

## Change policy

After HR-02 approval, any breaking change requires a new ADR and explicit user approval (spec §15 rule 3).

## Approval

Analyst sets **HR-02** to `approved` in `docs/HUMAN_REVIEW.md`.
