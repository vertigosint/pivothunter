# Athar conformance data (ADR-0016)

Inputs and recorded answers of the official `athar` CLI, so PivotHunter's own Athar implementation
(`backend/tia/athar/`: loader, `verify` checks, evaluator, writer) is held to the CLI's verdicts in
CI **without ever running the binary**. The recorded `convert` rows are there for the converter
comparison (`tia.athar.conformance`); see the roadmap for its extension to this rule set.

| Path | What |
|---|---|
| `rules/upstream-v0.5.0/` | The public rules of [Athar](https://github.com/Athar-HQ/Athar) at tag `v0.5.0` (commit `87055a803cee13011ea54511ff115d087fe3811c`), verbatim, with `LICENSE.Detection.Rules.md` (Detection Rule License 1.1: keep `author`, the link and the licence). Third-party, read-only |
| `golden/v0.5.0/<set>.json` | For each rule set: SHA-256 of every input, `athar verify -strict` output, `athar convert -json` rows (fofa, shodan, censys, zoomeye, modat, urlscan) |
| `golden/v0.5.0/manifest.json` | Oracle version, commit, release asset and its pinned SHA-256 |

## Rules

- Recorded and checked with `python -I scripts/athar_oracle.py record|check` (it downloads the
  pinned release, refuses it unless its SHA-256 matches the value written in the script, and runs
  `verify` and `convert` only, offline). CI reads the JSON, never the binary.
- The upstream rules test the converter only: they are never fed to a planner, a hunt agent, a
  pack or a prompt.
- Never edit a file under `rules/upstream-v0.5.0/` or `golden/`; a new Athar release gets new
  folders (`upstream-vX.Y.Z/`, `golden/vX.Y.Z/`) and its own pinned checksums in the script.
