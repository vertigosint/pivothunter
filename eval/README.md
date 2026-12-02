# Benchmarks

PivotHunter ships the engine that measures its agents, not the project's own benchmark cases.

| Suite | Engine | What a case is | Shipped here |
|---|---|---|---|
| Infrastructure pivoting ([`infra/`](infra/README.md)) | `tia eval run`, `tia eval compare` (`backend/tia/eval/`) | seed IOCs, the infrastructure an analyst found from them, and a frozen *world* that answers the agent's source calls | the format and the engine |
| Framework code analysis ([`code/`](code/README.md)) | `tia eval code run`, `tia eval code compare` | a public GitHub repository at a pinned commit and the analyst's final hunting rules for it | the format and the engine |
| Athar conformance ([`athar/`](athar/README.md)) | `tests/test_athar_*.py` | the official Athar rules and the official CLI's recorded verdicts | the upstream rules and verdicts (DRL 1.1) |

**Why the cases are private.** A benchmark published next to the agent it measures leaks into
the expertise packs, the prompts and, later, the models' training data: the agent then
recognises answers instead of finding them. The maintainers therefore keep their worlds,
expected answers and recordings out of the public repository, and judge every agent change on
several live runs per case against them (recall of the expected infrastructure, extra
infrastructure pulled in, credits and LLM cost).

**Build your own.** Write cases from your own investigations (your notes, never guessed values),
keep them in `eval/infra/cases/` and `eval/code/cases/`, and run them locally. Framework cases
you approve also become typed triage examples for the code analysis (`tia/codeanalysis/context.py`).
