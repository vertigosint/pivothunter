"""Code review F-006 / F-020 (T1.40): each bypass of the assessment validator is now an error.

The pack (tests.test_assessment.pack_fixture): E:1 login-portal.example, E:2 cdn-login.example,
E:3 a certificate, E:4/E:5 its links, E:6 192.0.2.10, E:7 the resolution link.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_assessment import check, pack_fixture
from tia.assessment.validator import _known, default_validator_rules, load_validator_rules

LEAD = "The two domains are likely run by one operator (Moderate confidence) [E:4]. "


@pytest.mark.parametrize(
    ("sentence", "names"),
    [
        ("Mail went to ops@cdn-login.example [E:2].", "ops@cdn-login.example"),
        ("It also answered on 2001:db8::5 [E:6].", "2001:db8::5"),
        (
            "Its JARM 2ad2ad0002ad2ad00042d42d00000069d641f34fe76acdc05c40262f8815e5 [E:4].",
            "2ad2ad0002ad2ad00042d42d00000069d641f34fe76acdc05c40262f8815e5",
        ),
        ("The payload hash " + "9f" * 64 + " was seen [E:4].", "9f" * 64),
        ("A twin sits on login.xn--p1ai [E:1].", "login.xn--p1ai"),
        ("A twin sits on пример.рф [E:1].", "пример.рф"),
        (
            "The panel lives at https://login-portal.example/admin/panel.php [E:1].",
            "https://login-portal.example/admin/panel.php",
        ),
        ("Both serve favicon hash -1188453245 [E:4].", "-1188453245"),
    ],
)
def test_an_indicator_absent_from_the_evidence_is_rejected(sentence: str, names: str) -> None:
    result = check(pack_fixture(), summary=LEAD + sentence)
    # Error messages clip an indicator to 120 characters (no long model text in messages).
    assert any(f"mentions {names[:120]}" in e for e in result.errors), result.errors


def test_known_values_still_pass() -> None:
    result = check(
        pack_fixture(),
        summary=LEAD + "Its site https://login-portal.example/ answers on 192.0.2.10 [E:1][E:6].",
    )
    assert result.ok, result.errors


def test_a_parent_domain_is_not_evidence() -> None:
    assert _known("domain", "a.example.com", ["a.example.com"])
    assert _known("domain", "a.example.com", ["https://a.example.com/x"])
    assert _known("domain", "a.example.com", ["ops@a.example.com"])
    assert not _known("domain", "example.com", ["a.example.com"])
    assert not _known("domain", "b.a.example.com", ["a.example.com"])
    assert _known("ip", "2001:db8::1", ["2001:0db8:0000:0000:0000:0000:0000:0001"])
    assert _known("hash", "ab" * 20, ["sha1:" + "ab" * 20])


@pytest.mark.parametrize(
    "sentence",
    [
        "The infrastructure is almost certainly operated by APT28 [E:4].",
        "It is attributed to Lazarus Group [E:4][E:5].",
        "The beacon profile matches Cobalt Strike [E:4].",
        "This looks like UNC2452 tradecraft [E:5].",
    ],
)
def test_an_attribution_without_evidence_that_can_carry_it_is_rejected(sentence: str) -> None:
    result = check(pack_fixture(), summary=LEAD + sentence)
    assert any("without evidence that can carry an attribution" in e for e in result.errors)


def test_the_same_actor_is_not_an_attribution() -> None:
    assert check(
        pack_fixture(),
        summary="The domains are likely operated by the same actor (Moderate confidence) [E:4].",
    ).ok


def test_every_summary_sentence_cites_evidence_unless_it_is_a_hedge() -> None:
    bare = check(pack_fixture(), summary=LEAD + "It is almost certainly operated by one crew.")
    assert any("every sentence needs [E:id]" in e for e in bare.errors)
    hedge = check(pack_fixture(), summary=LEAD + "No evidence ties the IP to the certificate.")
    assert hedge.ok, hedge.errors


def test_an_uncited_narrative_sentence_only_warns() -> None:
    result = check(
        pack_fixture(),
        narrative="login-portal.example [E:1] presents the certificate [E:4]. The links agree.",
    )
    assert result.ok
    assert any("1 sentence(s) cite no evidence" in w for w in result.warnings)


@pytest.mark.parametrize(
    "step",
    [
        "Scan the host with nmap to list its services [E:6].",
        "Probe 192.0.2.10 on port 443 [E:6].",
        "Connect to login-portal.example and grab the banner [E:1].",
        "Download from the panel to get the payload [E:1].",
        "Add corroborating sources (e.g., Censys, active scanning) [E:4].",
    ],
)
def test_an_active_next_step_is_rejected(step: str) -> None:
    result = check(pack_fixture(), next_steps=[step])
    assert any("recommends an active action" in e for e in result.errors)


def test_passive_next_steps_pass() -> None:
    result = check(
        pack_fixture(),
        next_steps=[
            "Search scanners for hosts presenting the certificate [E:3].",
            "Query passive DNS for login-portal.example [E:1].",
            "Run a reverse-IP lookup on 192.0.2.10 in passive datasets [E:6].",
        ],
    )
    assert result.ok, result.errors


def test_a_summary_term_that_contradicts_the_likelihood_field_warns() -> None:
    result = check(pack_fixture(), likelihood="very unlikely")
    assert result.ok
    assert any("likelihood field is very unlikely" in w for w in result.warnings)
    assert not any(
        "likelihood field" in w for w in check(pack_fixture(), likelihood="likely").warnings
    )


def test_the_rules_file_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "assessment.yaml").write_text("citation_per_sentence: {error: []}\n", "utf-8")
    with pytest.raises(ValueError, match="invalid assessment configuration"):
        load_validator_rules(tmp_path)
    rules = default_validator_rules()  # the repo file loads
    assert "summary" in rules.citation_per_sentence.error and "nmap" in rules.active_step_terms
