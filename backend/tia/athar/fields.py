"""The field taxonomy of the pinned spec (§5) and its value types.

`known()` mirrors the CLI's `fields.Known` at v0.5.0: a taxonomy field, a lowercase
`http.headers.<name>`, or an engine-specific `x-<engine>.<field>`. Which engine field renders an
Athar field is the ADR-0016 §2 matrix, kept with each source client's allowlist.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Final


class FieldType(StrEnum):
    INT = "int"
    STRING = "string"
    HEX = "hex"
    BYTES = "bytes"
    BOOL = "bool"
    ENUM = "enum"
    LIST = "list"


TAXONOMY: Final[dict[str, FieldType]] = {
    "service.port": FieldType.INT,
    "service.transport": FieldType.ENUM,
    "service.protocol": FieldType.STRING,
    "service.banner": FieldType.BYTES,
    "http.status_code": FieldType.INT,
    "http.title": FieldType.STRING,
    "http.body": FieldType.STRING,
    "http.body.mmh3": FieldType.INT,
    "http.body.sha256": FieldType.HEX,
    "http.headers_raw": FieldType.STRING,
    "http.favicon.mmh3": FieldType.INT,
    "http.favicon.md5": FieldType.HEX,
    "http.favicon.sha256": FieldType.HEX,
    "tls.version": FieldType.STRING,
    "tls.cipher": FieldType.STRING,
    "tls.alpn": FieldType.STRING,
    "tls.jarm": FieldType.STRING,
    "tls.ja3s": FieldType.STRING,
    "tls.ja4s": FieldType.STRING,
    "tls.cert.subject.cn": FieldType.STRING,
    "tls.cert.subject.o": FieldType.STRING,
    "tls.cert.subject.dn": FieldType.STRING,
    "tls.cert.issuer.cn": FieldType.STRING,
    "tls.cert.issuer.o": FieldType.STRING,
    "tls.cert.issuer.dn": FieldType.STRING,
    "tls.cert.serial": FieldType.STRING,
    "tls.cert.sha256": FieldType.HEX,
    "tls.cert.sha1": FieldType.HEX,
    "tls.cert.san": FieldType.LIST,
    "tls.cert.self_signed": FieldType.BOOL,
    "tls.cert.ja4x": FieldType.STRING,
    "ssh.banner": FieldType.STRING,
    "ssh.hostkey.sha256": FieldType.HEX,
    "ssh.kex_algorithms": FieldType.LIST,
}
HEADER_PREFIX: Final = "http.headers."
ENGINE_PREFIX: Final = "x-"
# Spec §6: `keywords` match across these fields.
KEYWORD_FIELDS: Final = ("service.banner", "http.headers_raw", "http.body")


def known(name: str) -> bool:
    if name in TAXONOMY:
        return True
    if name.startswith(HEADER_PREFIX):
        header = name[len(HEADER_PREFIX) :]
        return bool(header) and header == header.lower()
    if name.startswith(ENGINE_PREFIX):
        engine, sep, field = name[len(ENGINE_PREFIX) :].partition(".")
        return bool(sep and engine and field)
    return False


def engine_specific(name: str) -> str | None:
    """`x-shodan.hash` -> `shodan`; None for a taxonomy field."""
    if not name.startswith(ENGINE_PREFIX):
        return None
    engine, sep, field = name[len(ENGINE_PREFIX) :].partition(".")
    return engine if sep and engine and field else None


def field_type(name: str) -> FieldType:
    """The type of a known field: a header is a string (a list when repeated), an engine field
    is whatever its engine says, so it is matched as text."""
    if name in TAXONOMY:
        return TAXONOMY[name]
    return FieldType.STRING
