"""Map crt.sh JSON rows to typed entity dicts (spec §6.1, §9.1).

Row shape verified against live responses on 2026-10-29 (crt.sh has no formal API doc):
``id, issuer_ca_id, issuer_name, common_name, name_value, not_before, not_after,
serial_number, result_count``. ``name_value`` holds newline-separated SANs and may contain
wildcards (``*.example.com``), e-mail addresses and arbitrary junk.

Every string in a row is attacker-controllable (anyone can get a certificate logged):
only values that pass a type validator become entity values; issuer/CN text is kept under
``attributes["untrusted"]`` (never shown raw to the planner) and screened for injection.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect

UNTRUSTED_MAX_LEN = 512
_SERIAL_RE = re.compile(r"^[0-9a-f]{1,128}$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@(?P<domain>[^@\s]{1,253})$")


def _parse_ts(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value).isoformat()
    except ValueError:
        return None


def _clip(value: Any) -> str:
    text = str(value) if value is not None else ""
    return text[:UNTRUSTED_MAX_LEN]


def _classify_name(raw: str) -> tuple[str, str, bool] | None:
    """Return (entity_type, value, wildcard) for a SAN/CN, or None if it is not a valid name."""
    name = raw.strip().lower()
    if not name:
        return None
    if "@" in name:
        match = _EMAIL_RE.match(name)
        if not match:
            return None
        try:
            validate_domain(match.group("domain"))
        except FactValidationError:
            return None
        return EntityType.EMAIL.value, name, False
    wildcard = name.startswith("*.")
    try:
        domain = validate_domain(name[2:] if wildcard else name)
    except FactValidationError:
        return None
    return EntityType.DOMAIN.value, domain, wildcard


def normalise_crtsh(
    rows: list[Any],
    queried_domain: str,
    *,
    max_certs: int = 500,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    seed = validate_domain(queried_domain)
    entities: dict[tuple[str, str], dict[str, Any]] = {}
    relationships: dict[tuple[str, str, str], dict[str, Any]] = {}
    skipped_rows = 0
    skipped_names = 0
    certs = 0

    def add_entity(etype: str, value: str, attributes: dict[str, Any]) -> None:
        existing = entities.get((etype, value))
        if existing is None:
            entities[(etype, value)] = {"type": etype, "value": value, "attributes": attributes}
        elif attributes.get("wildcard"):
            existing["attributes"]["wildcard"] = True

    for row in rows:
        if certs >= max_certs:
            break
        if not isinstance(row, dict) or not isinstance(row.get("id"), int):
            skipped_rows += 1
            continue
        cert_value = f"crtsh:{row['id']}"
        serial = str(row.get("serial_number") or "").lower()
        untrusted = {
            "issuer_name": _clip(row.get("issuer_name")),
            "common_name": _clip(row.get("common_name")),
        }
        flagged = sorted(k for k, v in untrusted.items() if v and is_injection_suspect(v))
        not_before = _parse_ts(row.get("not_before"))
        not_after = _parse_ts(row.get("not_after"))
        issuer_ca_id = row.get("issuer_ca_id")
        cert_attrs: dict[str, Any] = {
            "crtsh_id": row["id"],
            "serial_number": serial if _SERIAL_RE.match(serial) else None,
            "issuer_ca_id": issuer_ca_id if isinstance(issuer_ca_id, int) else None,
            "not_before": not_before,
            "not_after": not_after,
            # crt.sh rows carry no fingerprint; fetching the DER (?d=<id>) is a separate pivot.
            "sha256": None,
            "untrusted": untrusted,
        }
        if flagged:
            cert_attrs["injection_flags"] = flagged
        add_entity(EntityType.X509_CERTIFICATE.value, cert_value, cert_attrs)
        certs += 1

        names = str(row.get("name_value") or "").split("\n")
        names.append(str(row.get("common_name") or ""))
        for raw in names:
            if not raw.strip():
                continue
            classified = _classify_name(raw)
            if classified is None:
                skipped_names += 1
                continue
            etype, value, wildcard = classified
            add_entity(etype, value, {"wildcard": True} if wildcard else {})
            relationships.setdefault(
                (RelationshipType.CERT_SAN_CONTAINS.value, cert_value, value),
                {
                    "type": RelationshipType.CERT_SAN_CONTAINS.value,
                    "src": cert_value,
                    "dst": value,
                    "attributes": {
                        "via": "crtsh",
                        "not_before": not_before,
                        "not_after": not_after,
                    },
                },
            )

    valid_rows = sum(1 for r in rows if isinstance(r, dict) and isinstance(r.get("id"), int))
    # SourceResult is a frozen contract (ADR-0002): fan-out stats ride on the seed entity.
    seed_attrs = {
        "crtsh": {
            "certificates_returned": valid_rows,
            "certificates_kept": certs,
            "truncated": valid_rows > certs,
            "skipped_rows": skipped_rows,
            "skipped_names": skipped_names,
        }
    }
    seed_entity = entities.get((EntityType.DOMAIN.value, seed))
    if seed_entity is None:
        add_entity(EntityType.DOMAIN.value, seed, seed_attrs)
    else:
        seed_entity["attributes"].update(seed_attrs)

    return list(entities.values()), list(relationships.values())
