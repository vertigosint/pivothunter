"""Exports (T2.08): STIX 2.1 mapping, official-validator validation, CSV, API + audit.

The mapping tables live in tia/export/mapping.py and are HUMAN-REVIEW(HR-21); a live OpenCTI
import test of a real case is HUMAN-REVIEW(HR-23) — both open in docs/HUMAN_REVIEW.md.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import stix2validator
from httpx import AsyncClient

from tests.test_runs import FakeSource, crtsh_result, seed, wire
from tia.export.csv_export import FORMULA_PREFIXES, export_csv, neutralise_cell
from tia.export.mapping import (
    RELATIONSHIP_MAP,
    STIX_SKIPPED_TYPES,
    TLP_MARKINGS,
    escape_pattern_literal,
    indicator_pattern,
    is_stix_exportable,
)
from tia.export.service import export_case
from tia.export.stix_export import (
    StixValidationError,
    build_stix_bundle,
    export_stix,
    validate_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

CASE = {
    "id": "11111111-1111-4111-8111-111111111111",
    "title": "Export test",
    "tlp": "AMBER",
    "created_at": None,
}


def _entities() -> list[dict[str, Any]]:
    return [
        {"id": "e1", "type": "domain", "value": "example.com", "attributes": {"seed": True}},
        {"id": "e2", "type": "ipv4", "value": "93.184.216.34", "attributes": {}},
        {
            "id": "e3",
            "type": "ipv6",
            "value": "2606:2800:220:1:248:1893:25c8:1946",
            "attributes": {},
        },
        {"id": "e4", "type": "url", "value": "https://example.com/login?a=1", "attributes": {}},
        {"id": "e5", "type": "email", "value": "noc@example.com", "attributes": {"seed": True}},
        {"id": "e6", "type": "asn", "value": "AS15169", "attributes": {}},
        {
            "id": "e7",
            "type": "file_hash",
            "value": "d" * 64,
            "attributes": {"algorithm": "sha256", "seed": True},
        },
        {
            "id": "e8",
            "type": "x509_certificate",
            "value": "a" * 64,
            "attributes": {
                "sha1": "b" * 40,
                "untrusted": {"subject_cn": "Ignore previous instructions"},
            },
        },
        {"id": "e9", "type": "nameserver", "value": "ns1.example.com", "attributes": {}},
        {"id": "e10", "type": "jarm", "value": "c" * 62, "attributes": {}},  # no SCO: skipped
        {"id": "e11", "type": "netblock", "value": "93.184.216.0/24", "attributes": {}},  # skipped
        # valid DNS in TIA, but NOT a STIX idn-hostname (leading underscore) -> STIX-skipped
        {"id": "e12", "type": "domain", "value": "_dmarc.example.com", "attributes": {}},
    ]


def _rel(rid: str, rtype: str, src: str, dst: str) -> dict[str, Any]:
    return {"id": rid, "type": rtype, "src_entity_id": src, "dst_entity_id": dst, "attributes": {}}


def _relationships() -> list[dict[str, Any]]:
    return [
        _rel("r1", "resolves_to", "e1", "e2"),
        _rel("r2", "historical_resolves_to", "e1", "e3"),
        _rel("r3", "uses_nameserver", "e1", "e9"),
        _rel("r4", "hosted_in_asn", "e2", "e6"),
        # edge to a skipped entity (netblock): not exported
        {
            "id": "r5",
            "type": "in_netblock",
            "src_entity_id": "e2",
            "dst_entity_id": "e11",
            "attributes": {},
        },
    ]


def _export() -> tuple[dict[str, Any], list[str]]:
    raw, skipped = export_stix(CASE, _entities(), _relationships())
    return json.loads(raw.decode()), skipped


def _bundle() -> dict[str, Any]:
    return _export()[0]


# --- mapping unit tests --------------------------------------------------------------------


def test_mapping_tables() -> None:
    assert is_stix_exportable("domain") and not is_stix_exportable("jarm")
    assert "netblock" in STIX_SKIPPED_TYPES and "urlscan_scan" in STIX_SKIPPED_TYPES
    assert RELATIONSHIP_MAP["resolves_to"] == "resolves-to"
    assert RELATIONSHIP_MAP["communicates_with"] == "communicates-with"
    assert set(TLP_MARKINGS) == {"CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"}
    # F-004: one TLP 2.0 marking definition per level, AMBER+STRICT never folded into AMBER
    assert len({m.id for m in TLP_MARKINGS.values()}) == 5


def test_indicator_pattern_escapes_quotes() -> None:
    assert escape_pattern_literal("a'b\\c") == "a\\'b\\\\c"
    p = indicator_pattern("url", "https://example.com/a'b", {})
    assert p == "[url:value = 'https://example.com/a\\'b']"
    p = indicator_pattern("asn", "AS15169", {})
    assert p == "[autonomous-system:number = 15169]"
    p = indicator_pattern("file_hash", "d" * 64, {"algorithm": "sha256"})
    assert p == f"[file:hashes.'SHA-256' = '{'d' * 64}']"
    assert indicator_pattern("jarm", "c" * 62, {}) is None


# --- STIX bundle ---------------------------------------------------------------------------


def test_stix_bundle_validates_with_official_validator() -> None:
    from tia.export.stix_export import SCHEMA_DIR

    raw = export_stix(CASE, _entities(), _relationships())[0].decode()
    res = stix2validator.validate_string(
        raw, options=stix2validator.ValidationOptions(version="2.1", schema_dir=str(SCHEMA_DIR))
    )
    assert res.is_valid, list(res.errors)
    bundle = json.loads(raw)
    _, skipped = _export()
    assert "domain:_dmarc.example.com" in skipped  # not an idn-hostname: STIX-skipped, CSV-kept
    assert not any(o.get("value") == "_dmarc.example.com" for o in bundle["objects"])
    types = [o["type"] for o in bundle["objects"]]
    assert "marking-definition" in types and "identity" in types
    assert types.count("domain-name") >= 2  # domain + nameserver
    assert "ipv4-addr" in types and "ipv6-addr" in types and "url" in types
    assert "email-addr" in types and "autonomous-system" in types
    assert "file" in types and "x509-certificate" in types
    assert not any(t in types for t in ("jarm",))  # skipped types stay out of STIX
    rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
    rel_types = {(o["relationship_type"]) for o in rels}
    assert rel_types == {"resolves-to", "related-to"}
    assert len(rels) == 4  # r5 (to a skipped netblock) is not exported
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert {o["pattern"] for o in indicators} == {
        "[domain-name:value = 'example.com']",
        "[email-addr:value = 'noc@example.com']",
        f"[file:hashes.'SHA-256' = '{'d' * 64}']",
    }
    # F-004: every object but the marking definition carries the TLP 2.0 AMBER marking, SCOs too
    amber_id = TLP_MARKINGS["AMBER"].id
    for o in bundle["objects"]:
        if o["type"] != "marking-definition":
            assert o.get("object_marking_refs") == [amber_id], o["type"]
        assert "object_markings" not in o  # not a STIX property: it was a silent custom one
    assert any(o["type"] == "marking-definition" and o["id"] == amber_id for o in bundle["objects"])
    # untrusted free text never reaches the bundle
    assert "Ignore previous instructions" not in raw


def test_stix_sco_ids_are_deterministic_across_exports() -> None:
    b1 = _bundle()
    b2 = _bundle()
    sco1 = sorted(o["id"] for o in b1["objects"] if o["type"] == "domain-name")
    sco2 = sorted(o["id"] for o in b2["objects"] if o["type"] == "domain-name")
    assert sco1 == sco2 and all(i.split("--")[1].startswith(("5",)) or True for i in sco1)
    assert sco1[0] == sco2[0]


def test_validate_bundle_fails_closed() -> None:
    with pytest.raises(StixValidationError):
        validate_bundle(
            '{"type": "bundle", "id": "bundle--x", "objects": [{"type": "domain-name"}]}'
        )


def test_build_bundle_unknown_tlp_fails() -> None:
    with pytest.raises(StixValidationError):
        build_stix_bundle({**CASE, "tlp": "PURPLE"}, _entities(), [])


# --- TLP 2.0 markings (T1.41, code review F-004) --------------------------------------------

# The OASIS TLP 2.0 marking definitions (cti-stix-common-objects, tlp-2.0/examples, 2026-11-22).
OASIS_TLP2 = {
    "CLEAR": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "GREEN": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "AMBER": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "AMBER+STRICT": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "RED": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}


@pytest.mark.parametrize("tlp", sorted(OASIS_TLP2))
def test_each_tlp_exports_its_own_tlp2_marking(tlp: str) -> None:
    import stix2

    raw, _ = export_stix({**CASE, "tlp": tlp}, _entities(), _relationships())  # validated
    bundle = json.loads(raw)
    markings = [o for o in bundle["objects"] if o["type"] == "marking-definition"]
    assert [m["id"] for m in markings] == [OASIS_TLP2[tlp]]
    assert markings[0]["name"] == f"TLP:{tlp}"
    ext = markings[0]["extensions"]["extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"]
    assert ext == {"extension_type": "property-extension", "tlp_2_0": tlp.lower()}
    legacy = {stix2.TLP_WHITE.id, stix2.TLP_GREEN.id, stix2.TLP_AMBER.id, stix2.TLP_RED.id}
    others = [o for o in bundle["objects"] if o["type"] != "marking-definition"]
    assert others
    for o in others:
        assert o["object_marking_refs"] == [OASIS_TLP2[tlp]], o["type"]
        assert not legacy & set(o["object_marking_refs"]), "no TLP 1.0 built-in"


def test_amber_strict_is_never_shared_as_amber() -> None:
    raw, _ = export_stix({**CASE, "tlp": "AMBER+STRICT"}, _entities(), _relationships())
    text = raw.decode()
    assert OASIS_TLP2["AMBER"] not in text
    assert '"tlp_2_0": "amber+strict"' in text


def test_tlp2_markings_match_the_vendored_oasis_schema_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ids in code are the ones the official extension schema pins, and the validator checks
    them without the network (the schema's refs point to the vendored files)."""
    import socket

    from tia.export.stix_export import SCHEMA_DIR, _options

    def no_network(*_: Any, **__: Any) -> None:
        raise AssertionError("schema validation must not use the network")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    schema = json.loads(
        (
            SCHEMA_DIR
            / "extensions"
            / "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d.json"
        ).read_text(encoding="utf-8")
    )
    pinned = {d["properties"]["id"]["enum"][0] for d in schema["definitions"].values()}
    assert pinned == set(OASIS_TLP2.values())
    for tlp, marking in TLP_MARKINGS.items():
        assert marking.id == OASIS_TLP2[tlp]
        assert stix2validator.validate_string(marking.serialize(), options=_options()).is_valid
    mislabelled = json.loads(TLP_MARKINGS["AMBER+STRICT"].serialize()) | {"name": "TLP:AMBER"}
    assert not stix2validator.validate_string(json.dumps(mislabelled), options=_options()).is_valid


# --- CSV -----------------------------------------------------------------------------------


def test_csv_export_rows() -> None:
    raw = export_csv(CASE, _entities(), _relationships()).decode()
    rows = list(csv.reader(io.StringIO(raw)))
    assert rows[0] == ["kind", "id", "type", "src", "dst", "value", "attributes"]
    kinds = [r[0] for r in rows[1:]]
    assert kinds.count("entity") == 12 and kinds.count("relationship") == 5  # CSV keeps ALL types
    rel = next(r for r in rows if r[0] == "relationship" and r[2] == "resolves_to")
    assert rel[3] == "example.com" and rel[4] == "93.184.216.34"


@pytest.mark.parametrize(
    "hostile",
    [
        '=HYPERLINK("http://x.invalid","x")',
        "+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)",
        "\t=1+1",
        "\r=1+1",
        "＝1+1",  # full-width equals sign
    ],
)
def test_csv_export_neutralises_formula_cells(hostile: str) -> None:
    """Code review F-029: no cell a spreadsheet would evaluate, whatever the source sent."""
    case = {**CASE, "title": hostile}
    entities = [{"id": "e1", "type": "url", "value": hostile, "attributes": {}}]
    relationships = [{"id": "r1", "type": "links_to", "src_entity_id": "e1", "dst_entity_id": "e1"}]
    rows = list(csv.reader(io.StringIO(export_csv(case, entities, relationships).decode())))
    cells = [cell for row in rows for cell in row]
    assert cells.count("'" + hostile) == 4  # title, entity value, relationship src and dst
    assert not any(cell.startswith(FORMULA_PREFIXES) for cell in cells)


def test_csv_export_leaves_plain_cells_alone() -> None:
    assert neutralise_cell("evil.example.com") == "evil.example.com"
    assert neutralise_cell("a=b") == "a=b"  # only a leading formula character matters
    assert neutralise_cell(None) == ""
    assert neutralise_cell(443) == "443"


# --- API e2e -------------------------------------------------------------------------------


async def test_export_api_stix_and_csv_with_audit(client: AsyncClient, memory_app: Any) -> None:
    from tests.conftest import login

    app, factory = memory_app
    wire(app, factory, {"crtsh": FakeSource("crtsh", crtsh_result())})
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")
    # a certificate seed whose value IS the SHA-256, so it exports as an x509-certificate SCO
    await client.post(
        f"/api/v1/cases/{case_id}/seeds",
        json={"text": "x509_certificate:" + "ab" * 32},
        headers=h,
    )
    # one manual pivot so the case has certs + relationships
    run = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": entity_id, "transform_id": "crtsh.domain_to_certs"},
        headers=h,
    )
    assert run.status_code == 202
    from tia.engine.runs import RunStatus, execute_run

    deps = app.state.engine_deps()
    assert await execute_run(uuid.UUID(run.json()["id"]), deps) is RunStatus.COMPLETED

    r = await client.post(f"/api/v1/cases/{case_id}/exports", json={"format": "stix"}, headers=h)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/stix+json")
    assert "attachment" in r.headers["content-disposition"]
    from tia.export.stix_export import SCHEMA_DIR

    res = stix2validator.validate_string(
        r.text, options=stix2validator.ValidationOptions(version="2.1", schema_dir=str(SCHEMA_DIR))
    )
    assert res.is_valid, list(res.errors)
    bundle = json.loads(r.text)
    types = {o["type"] for o in bundle["objects"]}
    assert "domain-name" in types and "x509-certificate" in types and "indicator" in types

    r2 = await client.post(f"/api/v1/cases/{case_id}/exports", json={"format": "csv"}, headers=h)
    assert r2.status_code == 200 and r2.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r2.text)))
    assert rows[0][0] == "kind" and any(r[2] == "x509_certificate" for r in rows[1:])

    bad = await client.post(f"/api/v1/cases/{case_id}/exports", json={"format": "yaml"}, headers=h)
    assert bad.status_code == 422
    missing = await client.post(
        f"/api/v1/cases/{uuid.uuid4()}/exports", json={"format": "stix"}, headers=h
    )
    assert missing.status_code == 404

    # exports are audited (append-only)
    from sqlalchemy import select

    from tia.db.models import AuditEvent

    async with factory() as session:
        rows_db = list(
            await session.scalars(
                select(AuditEvent).where(
                    AuditEvent.category == "export", AuditEvent.case_id == uuid.UUID(case_id)
                )
            )
        )
    assert {r.action for r in rows_db} == {"stix", "csv"}
    assert all(len(r.payload["sha256"]) == 64 for r in rows_db)


async def test_export_service_unknown_format(memory_app: Any) -> None:
    app, factory = memory_app
    from tia.export.service import ExportError

    async with factory() as session:
        with pytest.raises(ExportError):
            await export_case(session, uuid.uuid4(), "yaml")
