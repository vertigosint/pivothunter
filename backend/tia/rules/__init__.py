"""Case rules (T2.29, ADR-0017): TIA proposes Athar rules, the analyst validates them.

- `athar`: an Athar text checked, analysed and counted (free Shodan counts only);
- `proposals`: the rules TIA proposes for a case, computed on read (code analyses, clusters);
- `service`: the analyst's decisions (validate, edit, dismiss, withdraw), audited.
TIA never hunts with a rule: no search, no host imported (analyst, 2026-11-30).
"""
