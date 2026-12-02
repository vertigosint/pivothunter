"""TIA graph -> STIX 2.1 mapping tables (T2.08). HUMAN-REVIEW(HR-21): the analyst reviews this
table before the export is considered approved (docs/HUMAN_REVIEW.md).

Design inputs: the analyst's prior mapping in `context/mapper.py` (design hints only, per
context/README.md — not copied verbatim) and the STIX 2.1 spec (docs.oasis-open.org).

Entity types with a native STIX 2.1 cyber-observable (SCO) are exported as SCOs:
domain / nameserver / mx -> domain-name, ipv4/ipv6 -> ipv4-addr/ipv6-addr, url -> url,
email -> email-addr, asn -> autonomous-system, file_hash -> file (hashes),
x509_certificate -> x509-certificate (hashes).

Entity types with NO native SCO (netblock — a CIDR is not a valid ipv4-addr value per the spec
pattern; jarm/ja4*/favicon_mmh3/http_body_hash/html_title/http_headers_fp/ssh_host_key_fp;
urlscan_scan; cert_serial; registrar/registrant_org; cluster; opencti_object) are NOT exported to
STIX — they stay in the CSV export. Documented gap for HR-21; a later version can use custom
observables once the live-import test (HR-23) proves OpenCTI accepts them.

Relationships become STIX `relationship` SDOs only when BOTH endpoints were exported, mapped to
standard relationship types only (custom types would risk the official validator / live import):
resolves_to / historical_resolves_to -> resolves-to; communicates_with -> communicates-with;
everything else -> related-to.

TLP 2.0 (TIA) -> the official OASIS TLP 2.0 marking definitions, one to one (T1.41, code review
F-004): CLEAR, GREEN, AMBER, AMBER+STRICT and RED each map to their own marking-definition (the
TLP 1.0 built-ins of `stix2`, which folded AMBER+STRICT into AMBER, are no longer used). Every
exported object but the marking definition itself carries `object_marking_refs`, SCOs included.
Mapping change recorded for the analyst under HR-21 (review queue).

Seed entities additionally get an `Indicator` SDO with a STIX pattern, so a live OpenCTI import
creates indicators + observables from them (the mapper.py pattern style).
"""

from __future__ import annotations

import re
from typing import Any

import stix2
from stix2.v21 import (
    URL,
    AutonomousSystem,
    DomainName,
    EmailAddress,
    File,
    IPv4Address,
    IPv6Address,
    X509Certificate,
)

# TIA entity type -> STIX SCO builder: (value, attributes) -> SCO. Values are validated typed
# facts (tia.trust.facts); attributes["untrusted"] never reaches the bundle. SCOs are markable
# (`object_marking_refs` in cyber-observable-core.json): `build_stix_bundle` marks each one.
SCO_BUILDERS: dict[str, Any] = {
    "domain": lambda v, a: DomainName(value=v),
    "nameserver": lambda v, a: DomainName(value=v),  # a NS is a hostname
    "mx": lambda v, a: DomainName(value=v),  # an MX is a hostname
    "ipv4": lambda v, a: IPv4Address(value=v),
    "ipv6": lambda v, a: IPv6Address(value=v),
    "url": lambda v, a: URL(value=v),
    "email": lambda v, a: EmailAddress(value=v),
    "asn": lambda v, a: AutonomousSystem(number=int(v[2:])),
    "file_hash": lambda v, a: File(hashes={_hash_algo(v, a): v}),
    # A certificate entity's value is its SHA-256 fingerprint — unless it came from crt.sh, where
    # the value is a `crtsh:<id>` and the SHA-256 lives in attributes; without a valid hash the
    # entity is skipped (a malformed value must never reach the bundle).
    "x509_certificate": lambda v, a: X509Certificate(hashes=_cert_hashes(v, a)),
}


def _cert_hashes(value: str, attributes: dict[str, Any]) -> dict[str, str]:
    sha256 = value if re.fullmatch(r"[0-9a-f]{64}", value) else attributes.get("sha256")
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("no SHA-256 fingerprint for this certificate entity")
    hashes = {"SHA-256": sha256}
    sha1 = attributes.get("sha1")
    if isinstance(sha1, str) and re.fullmatch(r"[0-9a-f]{40}", sha1):
        hashes["SHA-1"] = sha1
    return hashes


# Entity types intentionally absent from SCO_BUILDERS are skipped in STIX (CSV keeps them).
STIX_SKIPPED_TYPES = frozenset(
    {
        "netblock",
        "jarm",
        "ja4",
        "ja4s",
        "ja4x",
        "favicon_mmh3",
        "http_body_hash",
        "html_title",
        "http_headers_fp",
        "ssh_host_key_fp",
        "urlscan_scan",
        "cert_serial",
        "registrar",
        "registrant_org",
        "cluster",
        "opencti_object",
    }
)

# TIA relationship type -> STIX 2.1 relationship_type (standard types only).
RELATIONSHIP_MAP: dict[str, str] = {
    "resolves_to": "resolves-to",
    # 2.1 has no historical variant; the edge's last_seen stays in its attributes
    "historical_resolves_to": "resolves-to",
    "communicates_with": "communicates-with",
    "uses_nameserver": "related-to",
    "hosted_in_asn": "related-to",
    "in_netblock": "related-to",
    "presents_certificate": "related-to",
    "cert_san_contains": "related-to",
    "subdomain_of": "related-to",
    "observed_in_scan": "related-to",
    "registered_with": "related-to",
    "registrant_of": "related-to",
    "downloaded_from": "related-to",
    # ADR-0015: no standard SCO-to-SCO type; the edge `kind` stays in TIA.
    "references": "related-to",
    "file_related": "related-to",
    "shares_jarm": "related-to",
    "shares_ja4x": "related-to",
    "shares_favicon_mmh3": "related-to",
    "shares_http_body_hash": "related-to",
    "shares_html_title": "related-to",
    "shares_http_headers_fp": "related-to",
    "shares_ssh_host_key_fp": "related-to",
    "related_in_opencti": "related-to",
    "member_of_cluster": "related-to",
}

# TLP 2.0 marking definitions, verbatim from OASIS cti-stix-common-objects (read 2026-11-22):
# https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications/tlp-2.0/examples
# (tlp-clear.json, tlp-green.json, tlp-amber.json, tlp-amber+strict.json, tlp-red.json). The
# extension's JSON schema (same folder, extension-definition--60a3c5c5-...json) pins each id, name
# and `tlp_2_0` value. Consumers (OpenCTI, MISP) recognise these fixed ids.
TLP2_EXTENSION_ID = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
_TLP2_IDS: dict[str, tuple[str, str]] = {
    "CLEAR": ("marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487", "clear"),
    "GREEN": ("marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb", "green"),
    "AMBER": ("marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421", "amber"),
    "AMBER+STRICT": ("marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003", "amber+strict"),
    "RED": ("marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1", "red"),
}


def _tlp2_marking(level: str) -> Any:
    marking_id, value = _TLP2_IDS[level]
    return stix2.parse(
        {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": marking_id,
            "created": "2022-10-01T00:00:00.000Z",
            "name": f"TLP:{level}",
            "extensions": {
                TLP2_EXTENSION_ID: {"extension_type": "property-extension", "tlp_2_0": value}
            },
        },
        allow_custom=True,
    )


# TIA TLP 2.0 -> STIX 2.1 TLP 2.0 marking definition. An unknown TLP has no entry: fail closed.
TLP_MARKINGS: dict[str, Any] = {level: _tlp2_marking(level) for level in _TLP2_IDS}

# STIX pattern per entity type for seed indicators: (object, property, quote style).
INDICATOR_PATTERNS: dict[str, str] = {
    "domain": "[domain-name:value = '{v}']",
    "nameserver": "[domain-name:value = '{v}']",
    "mx": "[domain-name:value = '{v}']",
    "ipv4": "[ipv4-addr:value = '{v}']",
    "ipv6": "[ipv6-addr:value = '{v}']",
    "url": "[url:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "asn": "[autonomous-system:number = {v}]",
    "file_hash": "[file:hashes.'{algo}' = '{v}']",
    "x509_certificate": "[x509-certificate:hashes.'SHA-256' = '{v}']",
}

_HASH_LEN = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def _hash_algo(value: str, attributes: dict[str, Any]) -> str:
    algo = attributes.get("algorithm")
    if isinstance(algo, str) and algo.upper() in ("MD5", "SHA-1", "SHA-256"):
        return algo.upper()
    return _HASH_LEN.get(len(value), "SHA-256")


def escape_pattern_literal(value: str) -> str:
    """Escape a STIX pattern string literal (backslash first, then single quote)."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator_pattern(entity_type: str, value: str, attributes: dict[str, Any]) -> str | None:
    """STIX 2.1 pattern for a seed entity, or None when the type has no indicator pattern."""
    template = INDICATOR_PATTERNS.get(entity_type)
    if template is None:
        return None
    if entity_type == "asn":
        return template.format(v=int(value[2:]))
    if entity_type == "file_hash":
        return template.format(algo=_hash_algo(value, attributes), v=escape_pattern_literal(value))
    return template.format(v=escape_pattern_literal(value))


def is_stix_exportable(entity_type: str) -> bool:
    return entity_type in SCO_BUILDERS


_ASN_RE = re.compile(r"^AS(\d{1,10})$")


def normalise_asn_value(value: str) -> int | None:
    m = _ASN_RE.match(value)
    return int(m.group(1)) if m else None


# STIX 2.1 `idn-hostname` (the format the official schemas enforce on domain-name values):
# LDH labels only — a leading underscore (`_dmarc`, `_msdcs`…) is valid DNS in TIA but NOT a
# valid idn-hostname, so such entities are skipped in the STIX export (they stay in the CSV).
_IDN_LABEL = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?|xn--[a-z0-9-]{1,59})"
IDN_HOSTNAME_RE = re.compile(rf"^{_IDN_LABEL}(?:\.{_IDN_LABEL}){{0,126}}$", re.IGNORECASE)

# entity types whose value must be an idn-hostname in STIX 2.1
IDN_HOSTNAME_TYPES = frozenset({"domain", "nameserver", "mx"})


def stix_value_ok(entity_type: str, value: str) -> bool:
    """Pre-check a value against the STIX 2.1 format its SCO schema enforces (best effort; the
    official validator still runs on every object and on the final bundle)."""
    if entity_type in IDN_HOSTNAME_TYPES:
        return bool(IDN_HOSTNAME_RE.fullmatch(value)) and len(value) <= 253
    return True  # ips, urls, emails, hashes, asn: formats are permissive; validator decides
