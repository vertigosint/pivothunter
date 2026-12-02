"""Framework code analysis: a public GitHub repository → candidate hunting rules (T1.32, ADR-0008).

- `scorer`: deterministic ranking of the tree's paths (no LLM, no content).
- `triage`: the quarantined `code_file_triage` call that picks files from screened paths.
"""
