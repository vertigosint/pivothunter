"""Two X.509 extensions from Shodan's `ssl.cert.extensions` (ADR-0007, 2026-11-12).

Shodan gives each extension as `{"name": ..., "data": ...}`, `data` being the extension's DER
bytes written as a Python bytes literal without the `b''` (`\\x82`, `\\t`, printable ASCII
as is). Checked live on 2026-11-12 (free host lookups of 85.137.56.245 and 213.111.148.242):

- `subjectAltName`: `0%\\x82\\tlocalhost\\x82\\x0cgrenight.com\\x87\\x04U\\x898\\xf5...`, a
  GeneralNames SEQUENCE (RFC 5280 §4.2.1.6) whose `dNSName` items are tag `0x82`;
- `authorityKeyIdentifier`: a SEQUENCE whose `keyIdentifier` is tag `0x80` (RFC 5280 §4.2.1.1).

The bytes come from the scanned server, so the parser is strict and bounded: a malformed or
oversized value yields nothing rather than a guess. Only names that pass the domain validator
leave this module.
"""

from __future__ import annotations

import codecs
from typing import Any

from tia.trust.facts import FactValidationError, validate_domain

MAX_DATA_CHARS = 8192  # escaped text; a real SAN list of 100 names is ~3 KB
MAX_SAN_NAMES = 50
_SEQUENCE, _DNS_NAME, _KEY_ID = 0x30, 0x82, 0x80


def _bytes(data: Any) -> bytes | None:
    if not isinstance(data, str) or not data or len(data) > MAX_DATA_CHARS:
        return None
    try:
        raw, _ = codecs.escape_decode(data.encode("latin-1"))
    except (UnicodeEncodeError, ValueError):
        return None
    return bytes(raw)


def _tlv(buf: bytes, pos: int) -> tuple[int, bytes, int] | None:
    """One DER tag-length-value at `pos`: (tag, value, next position), or None if malformed."""
    if pos + 2 > len(buf):
        return None
    tag, length = buf[pos], buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 2 or pos + count > len(buf):
            return None
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
    if pos + length > len(buf):
        return None
    return tag, buf[pos : pos + length], pos + length


def _sequence(data: Any) -> bytes | None:
    buf = _bytes(data)
    if buf is None:
        return None
    outer = _tlv(buf, 0)
    if outer is None or outer[0] != _SEQUENCE:
        return None
    return outer[1]


def san_domains(data: Any) -> list[str]:
    """Validated `dNSName` entries of a subjectAltName (IP and other names are skipped)."""
    body = _sequence(data)
    out: list[str] = []
    pos = 0
    while body is not None and pos < len(body) and len(out) < MAX_SAN_NAMES:
        item = _tlv(body, pos)
        if item is None:
            break
        tag, value, pos = item
        if tag != _DNS_NAME:
            continue
        try:
            name = value.decode("ascii").strip().lower()
            domain = validate_domain(name[2:] if name.startswith("*.") else name)
        except (UnicodeDecodeError, FactValidationError):
            continue
        if domain not in out:
            out.append(domain)
    return out


def authority_key_id(data: Any) -> str | None:
    """The `keyIdentifier` of an authorityKeyIdentifier, lowercase hex (4 to 64 bytes)."""
    body = _sequence(data)
    pos = 0
    while body is not None and pos < len(body):
        item = _tlv(body, pos)
        if item is None:
            return None
        tag, value, pos = item
        if tag == _KEY_ID:
            return value.hex() if 4 <= len(value) <= 64 else None
    return None


def extension(cert: dict[str, Any], name: str) -> Any:
    """The `data` of the first extension called `name` (Shodan lists at most a few dozen)."""
    extensions = cert.get("extensions")
    if not isinstance(extensions, list):
        return None
    for ext in extensions[:64]:
        if isinstance(ext, dict) and ext.get("name") == name:
            return ext.get("data")
    return None
