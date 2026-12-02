"""Evaluation harness (T1.28, ADR-0005 decision 1): benchmark cases replayed in a frozen world.

A case seeds the agent, the real source clients talk to a *world* (an HTTP emulator built from
the analyst's notes, `world.py`) instead of the internet, and the run is scored against the
infrastructure the analyst expects (`metrics.py`). The planner is either live (paid, manual) or
replayed from a recording (CI).
"""
