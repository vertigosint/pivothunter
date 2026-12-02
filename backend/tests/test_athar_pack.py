"""T2.25.f: the `athar-rules` pack is generated from TIA's code and never drifts from it."""

from __future__ import annotations

from pathlib import Path

import yaml

from tia.athar.evaluate import verify
from tia.athar.loader import load
from tia.config.settings import REPO_ROOT
from tia.skills.importers import athar_rules
from tia.skills.store import PUBLIC_OSINT, load_pack

PACK = REPO_ROOT / "skills" / athar_rules.PACK_NAME
UPSTREAM = REPO_ROOT / "eval" / "athar" / "rules"


def test_the_committed_pack_is_what_the_code_builds() -> None:
    # A converter or profile change must be followed by `tia skills sync athar` (and the
    # analyst's approval): the pack never says what the code does not do.
    built = athar_rules.build_pack()
    committed = {
        p.relative_to(PACK).as_posix(): p.read_text(encoding="utf-8")
        for p in PACK.rglob("*")
        if p.is_file()
    }
    assert committed == built


def test_sync_is_deterministic(tmp_path: Path) -> None:
    assert athar_rules.sync(tmp_path)  # first build writes every file
    assert athar_rules.sync(tmp_path) == []  # no clock, no network: nothing changes


def test_the_pack_loads_as_public_osint_without_flags() -> None:
    pack = load_pack(PACK, max_tokens=4000)
    assert pack.data_class == PUBLIC_OSINT
    assert pack.review_status == "draft"  # the analyst approves and locks it (HR-10)
    assert pack.injection_flags == []
    assert set(pack.references) == set(athar_rules.REFERENCES)


def test_every_example_verifies_and_reads_back() -> None:
    for rule in athar_rules.demo_rules():
        assert verify(rule).ok, rule.title
    text = (PACK / "references" / "examples.md").read_text(encoding="utf-8")
    blocks = text.split("```yaml\n")[1:]
    assert len(blocks) == len(athar_rules.demo_rules())
    for block in blocks:
        assert verify(load(block.split("```", 1)[0])).ok


def _values(node: object) -> set[str]:
    if isinstance(node, dict):
        return {v for item in node.values() for v in _values(item)}
    if isinstance(node, list):
        return {v for item in node for v in _values(item)}
    return {str(node)} if node is not None else set()


def test_no_public_rule_value_reaches_the_pack() -> None:
    # eval/athar/README.md (contamination): the public rules come from the same repositories as
    # eval cases, so their detection values never reach a pack an agent reads.
    values: set[str] = set()
    for path in UPSTREAM.glob("upstream-*/**/*.yml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        detection = document.get("detection", {}) if isinstance(document, dict) else {}
        values |= {v for v in _values(detection) if len(v) >= 6}
    assert values  # the fixture is there
    text = "\n".join(p.read_text(encoding="utf-8") for p in PACK.rglob("*.md")).lower()
    assert [v for v in sorted(values) if v.lower() in text] == []
