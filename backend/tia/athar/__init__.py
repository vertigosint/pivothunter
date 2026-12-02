"""Athar rules in TIA (T2.25, ADR-0016).

Athar (https://github.com/Athar-HQ/Athar) describes one service fingerprint once, in YAML, with
Sigma's detection grammar over an engine-neutral field taxonomy. TIA reads, checks, evaluates
and writes Athar rules of the pinned release (`profile.ATHAR_VERSION`), in its own Python
implementation of the spec; the official Go CLI is only an offline oracle
(`scripts/athar_oracle.py`, `eval/athar/`).

Modules:
- `profile`: the pin, the spec's vocabularies, TIA's resource caps.
- `loader`: safe YAML, the typed rule, the checks `athar verify` makes.
- `condition`: the bounded condition parser, NNF and DNF.
- `fields`: the field taxonomy and its value types.
- `evaluate`: a passive evaluator over typed records (tests, hosts already in a case); every
  regular expression runs on RE2 (linear time).
- `writer`: canonical YAML out, stable ids.

Security (spec §9, ADR-0016 §1 and §8): a rule is untrusted input until the analyst confirms
it. Probes are read and kept, **never sent**. Free text (title, description, author, test
strings) is screened and never put in a prompt; detection values go through the field types.
"""
