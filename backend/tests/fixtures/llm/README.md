# LLM fixtures

- `mistral_*.json`: verbatim live responses from `POST https://api.mistral.ai/v1/chat/completions`
  (model `mistral-small-2603`, 2026-10-30), recorded with synthetic inputs (RFC 2606/5737 values).
  No key or personal data inside.
- `anthropic_*.json`: **synthetic**, shaped per the Messages API docs (the analyst's account has no
  API credit yet). Replace with live recordings once credit exists.
