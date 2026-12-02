"""T2.25 (ADR-0016 §2): the engine fields added for Athar's taxonomy render as their sources
document them, and refuse what their validator cannot vouch for. Hostile values are covered by
the per-field fuzz tests of `test_query.py`, which iterate over every allowlisted field."""

from __future__ import annotations

from typing import Any

import pytest

from tia.engine.query import FIELD_MAPS
from tia.gateway.sources.censys.client import render_clause as censys
from tia.gateway.sources.fofa.syntax import render_query as fofa
from tia.gateway.sources.modat.client import render_clause as modat
from tia.gateway.sources.zoomeye.client import render_clause as zoomeye

SHA256 = "a" * 64
SHA1 = "b" * 40
MD5 = "c" * 32
JARM = "1dd40d40d00040d00042d43d000000831b6af40378e2dd35eeac4e9311926e"


@pytest.mark.parametrize(
    ("render", "clause", "expected"),
    [
        (modat, ("http.favicon.sha256", SHA256), f"http.favicon.sha256={SHA256}"),
        (modat, ("http.body_mmh3", -1179660036), "http.body_mmh3=-1179660036"),
        (modat, ("http.status_code", 200), "http.status_code=200"),
        (modat, ("tls.fingerprint_sha1", SHA1.upper()), f"tls.fingerprint_sha1={SHA1}"),
        (modat, ("tls.raw_subject", "O=Mythic"), 'tls.raw_subject~"O=Mythic"'),
        (modat, ("tls.raw_issuer", "CN=PentAGI CA"), 'tls.raw_issuer~"CN=PentAGI CA"'),
        (
            modat,
            ("tls.extensions.subject_alt_name.dns", "example.com"),
            'tls.extensions.subject_alt_name.dns~"example.com"',
        ),
        (modat, ("ssh.server_id", "SSH-2.0-OpenSSH_9.6"), 'ssh.server_id~"SSH-2.0-OpenSSH_9.6"'),
        (
            censys,
            ("host.services.cert.parsed.subject.organization", "Mythic"),
            'host.services.cert.parsed.subject.organization: "Mythic"',
        ),
        (
            censys,
            ("host.services.cert.parsed.issuer.organization", "Mythic"),
            'host.services.cert.parsed.issuer.organization: "Mythic"',
        ),
        (
            censys,
            ("host.services.cert.fingerprint_sha1", SHA1),
            f'host.services.cert.fingerprint_sha1: "{SHA1}"',
        ),
        (
            censys,
            ("host.services.jarm.fingerprint", JARM),
            f'host.services.jarm.fingerprint: "{JARM}"',
        ),
        (
            censys,
            ("host.services.endpoints.http.favicons.hash_md5", MD5),
            f'host.services.endpoints.http.favicons.hash_md5: "{MD5}"',
        ),
        (
            censys,
            ("host.services.endpoints.http.favicons.hash_sha256", SHA256),
            f'host.services.endpoints.http.favicons.hash_sha256: "{SHA256}"',
        ),
        (censys, ("host.services.tls.ja3s", MD5), f'host.services.tls.ja3s: "{MD5}"'),
        (zoomeye, ("http.body", "mythic-react"), 'http.body="mythic-react"'),
        (zoomeye, ("http.header", "Basic realm"), 'http.header="Basic realm"'),
        (zoomeye, ("ssl", "Mythic"), 'ssl="Mythic"'),
    ],
)
def test_new_fields_render(render: Any, clause: tuple[str, Any], expected: str) -> None:
    assert render(clause) == expected


@pytest.mark.parametrize(
    ("render", "clause"),
    [
        (modat, ("http.favicon.sha256", SHA1)),
        (modat, ("http.status_code", 99)),
        (modat, ("http.status_code", 600)),
        (modat, ("tls.fingerprint_sha1", SHA256)),
        (modat, ("http.body_mmh3", 2**31)),
        (censys, ("host.services.jarm.fingerprint", SHA256)),
        (censys, ("host.services.cert.fingerprint_sha1", "z" * 40)),
        (censys, ("host.services.endpoints.http.favicons.hash_md5", SHA1)),
        (zoomeye, ("ssl", 'Mythic" || port="22')),
    ],
)
def test_new_fields_refuse_wrong_values(render: Any, clause: tuple[str, Any]) -> None:
    with pytest.raises(ValueError):
        render(clause)


def test_fofa_new_fields() -> None:
    query = fofa([("title", "PentAGI"), ("body", "x"), ("header", "Basic realm"), ("port", "443")])
    assert query == 'title="PentAGI" && body="x" && header="Basic realm" && port="443"'
    assert fofa([("protocol", "https"), ("banner", "MikroTik")]) == (
        'protocol="https" && banner="MikroTik"'
    )


def test_certificate_sha1_fields_take_the_sha1_attribute() -> None:
    """A certificate entity's value is its SHA-256: the SHA-1 fields read `attributes.sha1`."""
    from tia.engine.query import _sha1

    for source, field in (
        ("censys", "host.services.cert.fingerprint_sha1"),
        ("modat", "tls.fingerprint_sha1"),
    ):
        assert FIELD_MAPS[source][field][1]["x509_certificate"] is _sha1


@pytest.mark.parametrize(
    ("clause", "expected"),
    [
        (("http.headers", "Server: nginx"), 'http.headers: (key = "Server" and value ~ "nginx")'),
        (
            ("http.headers", "Www-Authenticate: Basic realm", "exact"),
            'http.headers: (key = "Www-Authenticate" and value = "Basic realm")',
        ),
        (
            ("http.headers", "Server: x", "neq"),
            'not http.headers: (key = "Server" and value ~ "x")',
        ),
    ],
)
def test_modat_header_group_renders_and_parses_back(clause: tuple[Any, ...], expected: str) -> None:
    """T2.25.c: Modat's key/value group (`GET /search/spec/v1`) for one named header."""
    from tia.engine.query_native import parse_native

    assert modat(clause) == expected
    op = clause[2] if len(clause) == 3 else "eq"
    query = expected if op != "neq" else expected + " and port=443"
    parsed = parse_native(query, source="modat", origin="analyst").query.clauses[0]
    assert (parsed.field, parsed.value, parsed.op) == ("http.headers", clause[1], op)


@pytest.mark.parametrize(
    "line", ["nginx", "Ser ver: x", "Server:", 'Server: a"b', "X: " + "a" * 200]
)
def test_modat_header_group_refuses_bad_lines(line: str) -> None:
    with pytest.raises(ValueError):
        modat(("http.headers", line))


@pytest.mark.parametrize(
    ("pattern", "anchored", "ok"),
    [
        ("^Mythic$", True, True),
        ("(?i)^artex", True, True),
        ("[^a]b", True, True),
        ("a\\$b", True, True),
        ("a$b", True, False),
        ("a^b", True, False),
        ("a^b", False, True),
        ('x"', False, False),
        ("x\\", False, False),
        ("x\\\\", False, True),
        ("(", False, False),
        ("a" * 257, False, False),
        ("a\nb", False, False),
    ],
)
def test_regex_values_are_checked_before_quoting(pattern: str, anchored: bool, ok: bool) -> None:
    from tia.gateway.sources.query_regex import validate_pattern

    if ok:
        assert validate_pattern(pattern, anchored_ends=anchored) == pattern
    else:
        with pytest.raises(ValueError):
            validate_pattern(pattern, anchored_ends=anchored)
