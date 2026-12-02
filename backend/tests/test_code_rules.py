"""Framework code analysis, rules per tool (T1.32.e, ADR-0008 decision 5)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tia.codeanalysis import rules
from tia.codeanalysis.extraction import Trait
from tia.codeanalysis.rules import (
    TOOLS,
    GenericList,
    build_rules,
    default_generic,
    load_generic,
    order,
)


def t(kind: str, value: str, **extra: Any) -> Trait:
    source = extra.pop("source", "llm")
    return Trait(kind=kind, value=value, path="a.go", blob_sha="a" * 40, source=source, **extra)


FULL = [
    t("default_port", "7443", setting="configurable_default"),
    t("http_server_header", "Apache/2.4.1 (Unix)"),
    t("html_title", "Nightjar Login"),
    t("http_header", "nightjar", name="X-Framework"),
    t("tls_subject_o", "Internet Widgits Pty Ltd", source="code"),
    t("favicon_mmh3", "56641965", source="code"),
    t("favicon_sha256", "ab" * 32, source="code"),
    t("cert_sha1", "cd" * 20, source="code"),
    t("cert_sha256", "ef" * 32, source="code"),
    t("uri_path", "/api/v2/checkin"),
]


def by_tool(traits: list[Trait]) -> dict[str, dict[str, Any]]:
    """Each tool's first base rule (framework variants, T1.32.h, are tested on their own)."""
    out: dict[str, dict[str, Any]] = {}
    for r in build_rules(traits)["rules"]:
        if not r.get("variant"):
            out.setdefault(r["tool"], r)
    return out


def test_every_tool_gets_a_rule_through_its_own_validators() -> None:
    out = by_tool(FULL)
    assert set(out) == set(TOOLS)
    assert out["shodan"]["query"] == (
        "http.favicon.hash:56641965 ssl.cert.fingerprint:"
        + "cd" * 20
        + ' http.title:"Nightjar Login" "X-Framework: nightjar"'
    )  # 4 clauses since T1.32.h (analyst 2026-11-15)
    # T2.25.e: FOFA's rule is the Athar choice converted, so its verified `title` (FOFA
    # whitepaper, T2.25.c) takes the slot the generic Server header had
    assert out["fofa"]["query"].startswith('icon_hash="56641965" && title="Nightjar Login"')
    assert out["virustotal"]["query"].startswith("entity:ip ssl_thumbprint:" + "cd" * 20)
    assert out["urlscan"]["query"] == f'hash:"{"ab" * 32}"'
    # one service (T2.25.c2): `host.services: ( … cert.fingerprint_sha256: … )`
    assert out["censys"]["query"].startswith("host.services: (")
    assert "cert.fingerprint_sha256" in out["censys"]["query"]
    for rule in out.values():
        assert len(rule["clauses"]) <= rules.MAX_CLAUSES
        assert rule["coverage"] == "partial"
    assert out["shodan"]["savable"] and not out["fofa"]["savable"]


def test_rules_never_and_traits_from_different_files() -> None:
    """A scanner matches one service at a time; each surface lives in its own file."""
    traits = [
        Trait("favicon_mmh3", "56641965", "web/favicon.ico", "a" * 40, "code"),
        Trait("html_title", "Nightjar Login", "server/listener.go", "b" * 40, "llm"),
        Trait("http_server_header", "NightjarHTTP", "server/listener.go", "b" * 40, "llm"),
        Trait("html_title", "Nightjar Ops", "ui/admin.html", "c" * 40, "llm"),
        Trait("html_title", "Other", "ui/other.html", "d" * 40, "llm"),
        Trait("html_title", "Fifth", "ui/fifth.html", "f" * 40, "llm"),
    ]
    shodan = [r for r in build_rules(traits)["rules"] if r["tool"] == "shodan" and not r["variant"]]
    assert [r["query"] for r in shodan] == [
        "http.favicon.hash:56641965",
        '"Server: NightjarHTTP" http.title:"Nightjar Login"',  # Server first (HR-41 change 4)
        'http.title:"Nightjar Ops"',
        'http.title:"Other"',
    ]  # MAX_RULES_PER_TOOL at most, the best file first
    assert [r["file"] for r in shodan][:2] == ["web/favicon.ico", "server/listener.go"]
    assert len(shodan) == rules.MAX_RULES_PER_TOOL


def test_extra_favicons_do_not_crowd_out_a_listener_rule() -> None:
    traits = [
        Trait("favicon_mmh3", "1", "ui/favicon.ico", "a" * 40, "code"),
        Trait("favicon_mmh3", "2", "ui/favicon.svg", "b" * 40, "code"),
        Trait("favicon_mmh3", "3", "ui/favicon.png", "c" * 40, "code"),
        Trait("favicon_mmh3", "4", "ui/x/favicon.ico", "d" * 40, "code"),
        Trait("http_server_header", "NightjarHTTP", "srv/listener.go", "e" * 40, "llm"),
    ]
    shodan = [r for r in build_rules(traits)["rules"] if r["tool"] == "shodan" and not r["variant"]]
    assert len(shodan) == rules.MAX_RULES_PER_TOOL
    assert [r["file"] for r in shodan][:2] == ["ui/favicon.ico", "srv/listener.go"]


def test_a_generic_value_never_opens_a_rule() -> None:
    traits = [
        t("http_server_header", "nginx/1.18.0"),
        t("tls_subject_o", "Internet Widgits Pty Ltd", source="code"),
        t("default_port", "443"),
    ]
    for rule in by_tool(traits).values():
        assert rule["query"] is None
    assert "No distinctive trait" in by_tool(traits)["shodan"]["note"]


def test_generic_traits_may_narrow_a_distinctive_one() -> None:
    traits = [t("default_port", "7443"), t("html_title", "Nightjar Login")]
    shodan = by_tool(traits)["shodan"]
    assert shodan["query"] == 'http.title:"Nightjar Login" port:7443'
    assert shodan["uses"] == [1, 0]


def test_hardcoded_comes_before_configurable_defaults() -> None:
    traits = [
        t("html_title", "Nightjar Login", setting="configurable_default"),
        t("http_server_header", "NightjarHTTP/1.0"),
    ]
    assert order(traits, default_generic()) == [1, 0]


def test_one_clause_per_field() -> None:
    traits = [t("tls_subject_o", "Nightjar C2"), t("tls_subject_ou", "Ops Team")]
    shodan = by_tool(traits)["shodan"]
    assert [c["field"] for c in shodan["clauses"]] == ["ssl"]


def test_values_a_renderer_refuses_are_skipped_not_forced() -> None:
    traits = [t("html_title", 'Night"jar'), t("http_server_header", "Back\\slash")]
    for tool in ("fofa", "virustotal"):
        assert by_tool(traits)[tool]["query"] is None
    # Shodan's validator refuses the quote too: nothing is escaped into a query.
    assert '"jar' not in (by_tool(traits)["shodan"]["query"] or "")


def test_a_tool_without_a_field_says_so() -> None:
    urlscan = by_tool([t("html_title", "Nightjar Login")])["urlscan"]
    assert urlscan["query"] is None and urlscan["coverage"] == "none"
    assert "no verified field" in urlscan["note"]
    assert urlscan["missing"] == ["html_title"]


def test_no_traits_no_rules() -> None:
    for rule in by_tool([]).values():
        assert rule["query"] is None and rule["uses"] == []


def test_labels_are_computed_per_trait() -> None:
    labels = build_rules(FULL)["labels"]
    generic = {FULL[label["index"]].kind for label in labels if label["generic"]}
    assert generic == {"default_port", "http_server_header", "tls_subject_o", "uri_path"}
    port = labels[0]
    assert port["configurable"] is True and port["tools"] == [
        "shodan",
        "censys",
        "modat",
        "netlas",
        "zoomeye",
        "fofa",  # T2.25.e: FOFA's `port` (verified in T2.25.c) through the converter
    ]
    assert labels[9]["tools"] == []  # uri_path: no tool has a verified field yet


def test_the_generic_list_loads_strictly(tmp_path: Path) -> None:
    good = tmp_path / "ok.yaml"
    good.write_text("generic:\n  values: [Foo]\n  server_prefixes: [Bar]\n", encoding="utf-8")
    loaded = load_generic(good)
    assert loaded.values == frozenset({"foo"}) and loaded.server_prefixes == ("bar",)
    bad = tmp_path / "bad.yaml"
    bad.write_text("generic:\n  value: [Foo]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_generic(bad)
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_generic(empty) == GenericList(server_prefixes=(), values=frozenset())


def test_shipped_generic_list_covers_the_documented_defaults() -> None:
    generic = default_generic()
    assert generic.is_generic(t("tls_subject_o", "Internet Widgits Pty Ltd"))
    assert generic.is_generic(t("http_server_header", "Microsoft-IIS/10.0"))
    assert not generic.is_generic(t("http_server_header", "NightjarHTTP/1.0"))
    assert not generic.is_generic(t("html_title", "Apache"))  # prefixes apply to headers only


def test_tool_rule_with_an_empty_generic_list() -> None:
    empty = GenericList(server_prefixes=(), values=frozenset())
    [rule] = rules.rules_for("shodan", [t("http_server_header", "nginx")], empty)
    # Shodan's full-text pseudo-field renders as a bare quoted phrase (T2.18.d).
    assert rule["query"] == '"Server: nginx"'


@pytest.mark.parametrize(
    ("trait", "generic"),
    [
        (t("tls_subject_cn", "127.0.0.1", source="code"), True),  # interactsh LDAP, 27,684 hosts
        (t("tls_subject_cn", "::1", source="code"), True),
        (t("tls_subject_cn", "203.0.113.7", source="code"), True),
        (t("http_header", "attachment", name="Content-Disposition"), True),  # 6,390 hosts
        (t("html_title", "Bad Request"), True),
        (t("html_title", "503 Service Unavailable"), True),
        (t("http_header", "true", name="X-Havoc"), False),  # the product's own header
        (t("tls_subject_cn", "Covenant", source="code"), False),
        (t("default_port", "127"), True),  # a port is a narrowing value anyway
    ],
)
def test_ip_addresses_status_texts_and_content_disposition_are_generic(
    trait: Trait, generic: bool
) -> None:
    # T2.25.j (measure 2 of T2.25.i): an alternative made of these opened a family rule.
    assert default_generic().is_generic(trait) is generic


def test_an_ip_literal_cn_alone_opens_no_rule() -> None:
    traits = [t("tls_subject_cn", "127.0.0.1", source="code")]
    for rule in by_tool(traits).values():
        assert rule["query"] is None
