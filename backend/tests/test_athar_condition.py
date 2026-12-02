"""T2.25.b: Athar conditions (`tia.athar.condition`), grammar of the pinned CLI plus TIA's caps."""

from __future__ import annotations

import pytest

from tia.athar.condition import (
    DNF_HARD_CAP,
    And,
    ConditionError,
    Ident,
    Not,
    Or,
    evaluate,
    names,
    parse,
    to_dnf,
    to_nnf,
)
from tia.athar.profile import MAX_CONDITION_DEPTH, MAX_CONDITION_TOKENS

SELS = ["selection_title", "selection_icon", "filter_old", "_helper", "service"]


def test_precedence_not_and_or() -> None:
    node = parse("selection_title or selection_icon and not filter_old", SELS)
    assert node == Or(
        (Ident("selection_title"), And((Ident("selection_icon"), Not(Ident("filter_old")))))
    )


def test_keywords_are_case_insensitive_names_exact() -> None:
    assert parse("selection_title AND NOT filter_old", SELS) == And(
        (Ident("selection_title"), Not(Ident("filter_old")))
    )
    with pytest.raises(ConditionError):
        parse("SELECTION_TITLE", SELS)


def test_one_of_and_all_of_patterns() -> None:
    assert parse("1 of selection_*", SELS) == Or(
        (Ident("selection_icon"), Ident("selection_title"))
    )
    assert parse("all of selection_*", SELS) == And(
        (Ident("selection_icon"), Ident("selection_title"))
    )
    assert parse("1 of filter_*", SELS) == Ident("filter_old")


def test_them_leaves_out_underscore_selections() -> None:
    node = parse("1 of them", SELS)
    assert names(node) == {"selection_title", "selection_icon", "filter_old", "service"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "selection_title and",
        "(selection_title",
        "selection_title)",
        "1 selection_title",
        "1 of nothing_*",
        "unknown",
        "and selection_title",
        "of them",
        "2 of selection_*",
    ],
)
def test_malformed_conditions_are_refused(text: str) -> None:
    with pytest.raises(ConditionError):
        parse(text, SELS)


def test_depth_and_length_caps() -> None:
    deep = "(" * (MAX_CONDITION_DEPTH + 1) + "selection_title" + ")" * (MAX_CONDITION_DEPTH + 1)
    with pytest.raises(ConditionError, match="deeper"):
        parse(deep, SELS)
    nots = "not " * (MAX_CONDITION_DEPTH + 1) + "selection_title"
    with pytest.raises(ConditionError):
        parse(nots, SELS)
    long = " or ".join(["selection_title"] * (MAX_CONDITION_TOKENS // 2 + 1))
    with pytest.raises(ConditionError, match="tokens"):
        parse(long, SELS)


def test_evaluate() -> None:
    node = parse("selection_title and not filter_old", SELS)
    assert evaluate(node, {"selection_title": True})
    assert not evaluate(node, {"selection_title": True, "filter_old": True})
    assert not evaluate(node, {})


def test_nnf_pushes_not_to_names() -> None:
    node = parse("not (selection_title or selection_icon)", SELS)
    assert to_nnf(node) == And((Not(Ident("selection_title")), Not(Ident("selection_icon"))))


def test_dnf_branches() -> None:
    node = parse("(selection_title or selection_icon) and service and not filter_old", SELS)
    assert to_dnf(node) == [
        (("filter_old", False), ("selection_title", True), ("service", True)),
        (("filter_old", False), ("selection_icon", True), ("service", True)),
    ]


def test_dnf_drops_contradictions_and_duplicates() -> None:
    assert to_dnf(parse("selection_title and not selection_title", SELS)) == []
    assert to_dnf(parse("selection_title or selection_title", SELS)) == [
        (("selection_title", True),)
    ]


def test_dnf_hard_cap() -> None:
    sels = [f"s{i}_{j}" for i in range(13) for j in range(2)]
    text = " and ".join(f"(s{i}_0 or s{i}_1)" for i in range(13))  # 2**13 branches
    assert DNF_HARD_CAP < 2**13
    with pytest.raises(ConditionError, match="branches"):
        to_dnf(parse(text, sels))
