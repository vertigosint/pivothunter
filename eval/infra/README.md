# Infrastructure benchmark

Benchmark cases measure the pivoting agent: seed IOCs in, expected infrastructure out. Each case
is scored on recall, extra infrastructure pulled in, API credits, LLM cost, waves and steps. The
project's own cases are not published ([why](../README.md)); this folder documents the format so
you can write yours.

| Path | What |
|---|---|
| `cases/<id>.yaml` | one case: seeds, `expected` (scored), `stretch` (reported), `known` (starting picture), budget, frozen `world` |
| `recordings/<id>.json` | the planner's answers from one live run (answers and prompt hash only, never the prompt) |
| `results/<label>.json` | the scores of one labelled run |
| `gate.yaml` | an optional regression gate: minimum replay recall and maximum extra infrastructure per case |

## The frozen world

Real infrastructure rotates, so live sources stop returning it. A case therefore carries a
**world**: the hosts, services and fingerprints your notes record, served to the **real** source
clients through an HTTP emulator (`backend/tia/eval/world.py`). Validation, query rendering,
normalisation, untrusted-text handling and credit accounting all run as in production.

- **Closed.** A query matches only the hosts written in the case, unless a `counts` entry records
  a total you observed.
- **Broad queries.** A query with no fingerprint clause (only `asn`, `port`, `country`, …) reports
  at least 10,000 hosts, as it would live, so the fan-out guard applies.
- **No guessing.** Fields your notes do not state are left out.
- **Bounded ports.** When a note bounds a port without naming it, the service has `port_in`
  instead of `port`.
- **Other sources.** Sources the world does not emulate are disabled, as with a missing key.
- **ZoomEye.** A case may add a `zoomeye` world with its own hosts and `counts`.

A minimal synthetic case (documentation addresses, invented fingerprints):

```yaml
id: example-shared-certificate
title: "Example: one operator, shared JARM and certificate"
kind: pivot
synthetic: true
review_status: approved
seeds: [198.51.100.10]
expected:
  - {type: ipv4, value: 198.51.100.20, ref: synthetic, why: same JARM and certificate as the seed}
budget: {max_waves: 3, max_steps_per_wave: 4, max_api_credits: 4, max_llm_cost_usd: 0.30}
world:
  observed: 2026-01-15
  shodan:
    hosts:
      - ip: 198.51.100.10
        asn: AS64500
        org: Example Hosting
        country: FR
        ref: synthetic
        services:
          - port: 443
            jarm: 07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1
            cert_subject_cn: portal.invalid
            cert_sha256: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
      - ip: 198.51.100.20
        asn: AS64500
        org: Example Hosting
        country: FR
        ref: synthetic
        services:
          - port: 443
            jarm: 07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1
            cert_subject_cn: portal.invalid
            cert_sha256: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
```

## Commands (from `backend/`)

```bash
uv run --extra dev tia eval list
uv run --extra dev tia eval run --all                       # replay the recordings: free, offline
uv run --extra dev tia eval run --all --llm live --label x  # real planner calls (paid, capped per case)
uv run --extra dev tia eval run <id> --llm live --record    # refresh a recording
uv run --extra dev tia eval compare x                       # reads results/x*.json: free
```

- A **live** run spends at most each case's `budget.max_llm_cost_usd`. Source calls never leave
  the machine: the world answers them.
- The planner is not deterministic. Judge a change on several live runs per case, never on one.
- A **replay** feeds the recorded decisions to today's harness. It measures the harness (tools,
  digest, guards), not the model; prompt drift is reported.
- `--engine langgraph`, `--supervisor`, `--context 6` and `--tier2` pick the same options as
  `TIA_AGENT_ENGINE`, `TIA_AGENT_SUPERVISOR`, `TIA_AGENT_PLANNER_CONTEXT` and
  `TIA_AGENT_TIER2_ENRICHMENT` in production.
- **Hostile worlds.** A synthetic world can carry injection sentinels in attacker-chosen strings
  (certificate CN/O, `Server` header, banner); a test then asserts that the sentinels never reach
  the planner, a plan, a query or an entity value.
