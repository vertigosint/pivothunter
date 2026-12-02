"""Build a STIX 2.1 bundle from a case graph and validate it with the official OASIS validator
(`stix2-validator`, validate_string version=2.1) — fail closed on any error (T2.08).

Deterministic where STIX 2.1 allows it: SCO ids are UUIDv5 computed by the stix2 library from the
contributing properties, so re-exporting the same case yields the same SCO ids (idempotent push,
T2.09). SDOs (indicator/relationship) get random ids per spec; OpenCTI dedups by content.

Every object but the marking definition carries the case's TLP 2.0 marking in
`object_marking_refs` (SCOs included, F-004) and the SDOs `created_by_ref` = the TIA identity.
Seed entities additionally produce an `Indicator` with a STIX pattern
(mapping.INDICATOR_PATTERNS). Only typed, validated entity values reach the bundle:
`attributes["untrusted"]` is never exported.

Closing T2.08/T2.09 also requires a live OpenCTI import test of a real case: HUMAN-REVIEW(HR-23).
"""

from __future__ import annotations

import contextlib
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import stix2validator
import stix2validator.validator
from stix2.v21 import Bundle, Identity, Indicator, Relationship

from tia.export.mapping import (
    INDICATOR_PATTERNS,
    RELATIONSHIP_MAP,
    SCO_BUILDERS,
    TLP_MARKINGS,
    indicator_pattern,
    is_stix_exportable,
    stix_value_ok,
)

TIA_IDENTITY_ID = f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'https://tia.local/identity')}"

# Official STIX 2.1 JSON schemas, vendored (see stix_schemas/README.md): the stix2-validator wheel
# does not ship them, and validation must not need the network.
SCHEMA_DIR = Path(__file__).parent / "stix_schemas"


def _ensure_validator_schemas() -> None:
    """The `stix2-validator` wheel omits its JSON schemas; its base-schema pass looks them up in
    `<pkg>/schemas-2.1/schemas`. Copy the vendored official schemas there (best effort — the
    Docker image bakes the copy at build time, so a read-only runtime is fine)."""
    pkg = Path(stix2validator.validator.__file__).parent / "schemas-2.1" / "schemas"
    if pkg.exists() or not SCHEMA_DIR.exists():
        return
    with contextlib.suppress(OSError):
        # read-only env (e.g. Docker non-root) is fine: Dockerfile.api bakes the copy
        shutil.copytree(SCHEMA_DIR, pkg, dirs_exist_ok=True)


_ensure_validator_schemas()


class StixValidationError(RuntimeError):
    """The bundle failed the official validator; errors are clipped (they may echo values)."""


def _tlp_marking(tlp: str) -> Any:
    marking = TLP_MARKINGS.get(tlp.upper())
    if marking is None:  # fail closed on an unknown TLP
        raise StixValidationError(f"unknown TLP {tlp!r}")
    return marking


def _marked(sco: Any, marks: list[str]) -> Any:
    """The same SCO with the case's TLP marking (F-004). Its id is unchanged: a marking is not
    one of an SCO's id-contributing properties, so re-exports stay idempotent."""
    props = {key: sco[key] for key in sco.properties_populated()}
    return type(sco)(**{**props, "object_marking_refs": marks})


def build_stix_bundle(
    case: dict[str, Any],
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> Bundle:
    """case/entities/relationships are plain dicts (rows projected to dicts by the service)."""
    marking = _tlp_marking(str(case.get("tlp") or "AMBER"))
    marks = [marking.id]
    now = datetime.now(UTC)
    created = case.get("created_at") or now
    if isinstance(created, datetime):
        created = created.astimezone(UTC)

    objects: list[Any] = [
        marking,  # a marking definition is the one object that carries no marking
        Identity(
            id=TIA_IDENTITY_ID,
            name="PivotHunter",
            identity_class="system",
            object_marking_refs=marks,
        ),
    ]
    stix_id_by_entity_id: dict[str, str] = {}
    skipped: list[str] = []

    for e in entities:
        etype, value = e["type"], e["value"]
        if not is_stix_exportable(etype) or not stix_value_ok(etype, value):
            if is_stix_exportable(etype):
                skipped.append(f"{etype}:{value[:64]}")
            continue
        attrs = e.get("attributes") or {}
        try:
            sco = _marked(SCO_BUILDERS[etype](value, attrs), marks)
        except (ValueError, KeyError, TypeError):
            skipped.append(f"{etype}:{value[:64]}")
            continue  # a malformed value never reaches the bundle
        if not validate_object(sco):  # official validator, per object: skip what it rejects
            skipped.append(f"{etype}:{value[:64]}")
            continue
        objects.append(sco)
        stix_id_by_entity_id[e["id"]] = sco.id

    # seed indicators (pattern per type; values escaped in mapping.indicator_pattern)
    for e in entities:
        attrs = e.get("attributes") or {}
        if attrs.get("seed") is not True or e["type"] not in INDICATOR_PATTERNS:
            continue
        pattern = indicator_pattern(e["type"], e["value"], attrs)
        if not pattern:
            continue
        objects.append(
            Indicator(
                pattern=pattern,
                pattern_type="stix",
                pattern_version="2.1",
                valid_from=created,
                created_by_ref=TIA_IDENTITY_ID,
                object_marking_refs=marks,
                labels=["tia-seed"],
                allow_custom=True,
            )
        )

    # relationships, only when both endpoints were exported
    for r in relationships:
        rel_type = RELATIONSHIP_MAP.get(r["type"])
        src, dst = r.get("src_entity_id"), r.get("dst_entity_id")
        if rel_type is None or src not in stix_id_by_entity_id or dst not in stix_id_by_entity_id:
            continue
        objects.append(
            Relationship(
                relationship_type=rel_type,
                source_ref=stix_id_by_entity_id[src],
                target_ref=stix_id_by_entity_id[dst],
                created=created,
                modified=created,
                created_by_ref=TIA_IDENTITY_ID,
                object_marking_refs=marks,
                allow_custom=True,
            )
        )

    bundle = Bundle(objects=objects, allow_custom=True)
    bundle._tia_skipped = skipped  # read by export_stix for the audit payload
    return bundle


def _options() -> stix2validator.ValidationOptions:
    return stix2validator.ValidationOptions(version="2.1", schema_dir=str(SCHEMA_DIR))


def validate_object(obj: Any) -> bool:
    """Official validator on one object (schemas cached after the first call)."""
    result = stix2validator.validate_string(obj.serialize(), options=_options())
    return bool(result.is_valid)


def validate_bundle(serialized: str) -> None:
    """Official OASIS validator (STIX 2.1, vendored schemas). Fail closed on any error."""
    result = stix2validator.validate_string(serialized, options=_options())
    if not result.is_valid:
        errors = "; ".join(str(e)[:200] for e in result.errors)[:800]
        raise StixValidationError(f"official STIX 2.1 validator rejected the bundle: {errors}")


def export_stix(
    case: dict[str, Any],
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> tuple[bytes, list[str]]:
    """Returns (bundle bytes, skipped entity labels) — the caller audits the skip list."""
    bundle = build_stix_bundle(case, entities, relationships)
    serialized: str = bundle.serialize(pretty=True)
    validate_bundle(serialized)
    skipped = list(getattr(bundle, "_tia_skipped", []))
    return serialized.encode("utf-8"), skipped
