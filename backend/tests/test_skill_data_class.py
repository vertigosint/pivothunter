"""Code review F-010 (analyst decision 2026-11-17): packs derived from the analyst's notes are
`analyst_methodology` unless the analyst marks them otherwise, and the calls that carry them
stay on the providers the egress policy allows for that class (Mistral only)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tia.llm.egress import DataClass, load_egress_policy
from tia.skills.store import (
    ANALYST_METHODOLOGY,
    PUBLIC_OSINT,
    FileSkillStore,
    SkillError,
    pack_data_class,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("name", "meta", "expected"),
    [
        ("analyst-notes", {}, ANALYST_METHODOLOGY),
        ("c2-families", {"sources": ["docs/research/hunt-pikabot-c2.md"]}, ANALYST_METHODOLOGY),
        (
            "derived",
            {"sources": ["https://x.example", "skills/analyst-notes"]},
            ANALYST_METHODOLOGY,
        ),
        (
            "derived-ref",
            {"sources": ["skills/analyst-notes/references/tooling.md"]},
            ANALYST_METHODOLOGY,
        ),
        ("derived-str", {"sources": "skills/analyst-notes"}, ANALYST_METHODOLOGY),
        ("public", {"sources": ["https://docs.example.com"]}, PUBLIC_OSINT),
        ("bare", {}, PUBLIC_OSINT),
        # Only the analyst edits a pack (the lock then needs a new approval): an explicit mark wins.
        (
            "reviewed",
            {"sources": ["skills/analyst-notes"], "data_class": "public_osint"},
            PUBLIC_OSINT,
        ),
        ("marked", {"data_class": "analyst_methodology"}, ANALYST_METHODOLOGY),
    ],
)
def test_pack_data_class_rules(name: str, meta: dict[str, object], expected: str) -> None:
    assert pack_data_class(name, meta) == expected


@pytest.mark.parametrize("bad", ["corp_telemetry", "secrets", "public", 1, ""])
def test_an_unknown_data_class_rejects_the_pack(bad: object) -> None:
    with pytest.raises(SkillError, match="data_class"):
        pack_data_class("p", {"data_class": bad})


def test_the_repo_packs_derived_from_the_notes_are_methodology() -> None:
    store = FileSkillStore([REPO_ROOT / "skills"])
    names = {p["name"] for p in store.index()}
    methodology = {n for n in names if store.is_methodology(n)}
    # The analyst's own material stays methodology (Mistral only). It is not in the public tree.
    assert {"analyst-notes", "c2-families"} & names <= methodology
    # Packs published with the open-source release (2026-12-01) cite the notes among their
    # sources and are public only through an explicit mark in their front matter, never by
    # default: without the mark they would be methodology again.
    published = {"infra-pivoting", "source-shodan", "source-censys", "source-urlscan"}
    assert published <= names
    assert not published & methodology
    for name in sorted(published):
        front = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        meta = yaml.safe_load(front.split("---", 2)[1])
        assert meta["data_class"] == "public_osint", name
        assert any(str(s).startswith("skills/analyst-notes") for s in meta["sources"]), name
        assert pack_data_class(name, {k: v for k, v in meta.items() if k != "data_class"}) == (
            "analyst_methodology"
        ), name
    assert "intel-writing" not in methodology  # ICD 203 and the Admiralty code: public
    assert store.is_methodology("no-such-pack") is True  # unknown: the safe answer


def test_a_rejected_mark_keeps_the_pack_out_of_the_store(tmp_path: Path) -> None:
    pack = tmp_path / "odd"
    pack.mkdir()
    (pack / "SKILL.md").write_text(
        "---\nname: odd\ndescription: d\ndata_class: secrets\n---\n\n# Odd\n", encoding="utf-8"
    )
    store = FileSkillStore([tmp_path])
    assert "odd" not in {p["name"] for p in store.index()}
    assert any("data_class" in err for err in store.load_errors.values())


def test_the_repo_egress_policy_keeps_methodology_off_anthropic() -> None:
    policy = load_egress_policy(REPO_ROOT / "config" / "egress_policy.yaml")
    classes = {DataClass.PUBLIC_OSINT, DataClass.CASE_METADATA, DataClass.ANALYST_METHODOLOGY}
    assert policy.violations("anthropic", classes) == {DataClass.ANALYST_METHODOLOGY}
    assert policy.violations("mistral", classes) == set()
