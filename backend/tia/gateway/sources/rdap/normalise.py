"""Map RDAP domain JSON to typed entity dicts (spec §6.1).

RDAP fields come from registries and registrars but are still untrusted (spec §9.1):
nameserver hosts must pass the domain validator, and the registrar's display name is
clipped and injection-screened before it becomes an entity value.
"""

from __future__ import annotations

from typing import Any

from tia.graph.vocabulary import EntityType, RelationshipType
from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.injection import is_injection_suspect

REGISTRAR_NAME_MAX_LEN = 256


def _entity_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for row in vcard[1]:
        if isinstance(row, list) and len(row) >= 4 and row[0] == "fn":
            return str(row[3])
    return None


def _iana_registrar_id(entity: dict[str, Any]) -> str | None:
    for public_id in entity.get("publicIds") or []:
        if isinstance(public_id, dict) and public_id.get("type") == "IANA Registrar ID":
            identifier = str(public_id.get("identifier") or "")
            return identifier if identifier.isdigit() else None
    return None


def normalise_rdap_domain(
    payload: dict[str, Any],
    domain: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    entities: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    try:
        ldh = validate_domain(str(payload.get("ldhName") or domain))
    except FactValidationError:
        ldh = validate_domain(domain)
    entities.append({"type": EntityType.DOMAIN.value, "value": ldh, "attributes": {}})

    for ns in payload.get("nameservers") or []:
        if not isinstance(ns, dict):
            continue
        try:
            host = validate_domain(str(ns.get("ldhName") or ""))
        except FactValidationError:
            continue
        entities.append({"type": EntityType.NAMESERVER.value, "value": host, "attributes": {}})
        relationships.append(
            {
                "type": RelationshipType.USES_NAMESERVER.value,
                "src": ldh,
                "dst": host,
                "attributes": {"via": "rdap"},
            }
        )

    for ent in payload.get("entities") or []:
        if not isinstance(ent, dict) or "registrar" not in (ent.get("roles") or []):
            continue
        name = (_entity_name(ent) or "").strip()[:REGISTRAR_NAME_MAX_LEN]
        if not name:
            continue
        attributes: dict[str, Any] = {"iana_id": _iana_registrar_id(ent)}
        if is_injection_suspect(name):
            attributes["injection_flags"] = ["name"]
        entities.append(
            {"type": EntityType.REGISTRAR.value, "value": name, "attributes": attributes}
        )
        relationships.append(
            {
                "type": RelationshipType.REGISTERED_WITH.value,
                "src": ldh,
                "dst": name,
                "attributes": {"via": "rdap"},
            }
        )

    return entities, relationships
