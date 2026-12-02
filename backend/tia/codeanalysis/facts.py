"""Facts computed by code from repository files, never by an LLM (T1.32.d, ADR-0008 decision 4).

- **Favicon hash.** Shodan's `http.favicon.hash` is MurmurHash3 x86 32-bit (seed 0, signed) over
  Python's ``base64.encodebytes(data)``, a newline every 76 characters. Shodan does not document
  it (community sources, https://blog.shodan.io/deep-dive-http-favicon/); it was checked on
  2026-11-13 against the verbatim fixture ``tests/fixtures/shodan/host_8.8.8.8.json``, whose
  favicon gives Shodan's own value ``56641965``. The test keeps that check. MurmurHash3 is the
  public-domain reference algorithm (Austin Appleby, SMHasher), written here in pure Python so
  that no native dependency is added.
- **Certificates.** A PEM or DER file is parsed with ``cryptography`` (already a dependency).
  Only ``CERTIFICATE`` blocks are read: a private key in the same file is never parsed, kept or
  returned. Names are clipped; the caller screens them like any third-party text.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

_C1 = 0xCC9E2D51
_C2 = 0x1B873593
_MASK = 0xFFFFFFFF
MAX_CERTS_PER_FILE = 5
MAX_NAME_CHARS = 200
_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]{1,65536}?-----END CERTIFICATE-----"
)


def _rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & _MASK


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, as a signed integer (the form Shodan and ``mmh3.hash`` use)."""
    h = seed & _MASK
    length = len(data)
    body = length - (length % 4)
    for i in range(0, body, 4):
        k = int.from_bytes(data[i : i + 4], "little")
        k = _rotl((k * _C1) & _MASK, 15)
        h ^= (k * _C2) & _MASK
        h = (_rotl(h, 13) * 5 + 0xE6546B64) & _MASK
    tail = data[body:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = _rotl((k * _C1) & _MASK, 15)
        h ^= (k * _C2) & _MASK
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(data: bytes) -> int:
    """Shodan's ``http.favicon.hash`` of a favicon's bytes."""
    return murmur3_32(base64.encodebytes(data))


@dataclass(frozen=True)
class CertFacts:
    sha1: str
    sha256: str
    subject: dict[str, str]  # cn / o / ou, when present
    issuer: dict[str, str]
    self_issued: bool


_NAME_FIELDS = {"cn": NameOID.COMMON_NAME, "o": NameOID.ORGANIZATION_NAME}
_NAME_FIELDS["ou"] = NameOID.ORGANIZATIONAL_UNIT_NAME


def _names(name: x509.Name) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, oid in _NAME_FIELDS.items():
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            value = attrs[0].value
            text = value if isinstance(value, str) else bytes(value).decode("utf-8", "replace")
            out[key] = text[:MAX_NAME_CHARS]
    return out


def _facts(cert: x509.Certificate) -> CertFacts:
    subject, issuer = _names(cert.subject), _names(cert.issuer)
    return CertFacts(
        # SHA-1 is the certificate's identifier in Shodan (`ssl.cert.fingerprint`), not a
        # security function here (Semgrep rule
        # python.cryptography.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1).
        # nosemgrep
        sha1=cert.fingerprint(hashes.SHA1()).hex(),  # noqa: S303  # nosec B303
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        subject=subject,
        issuer=issuer,
        self_issued=cert.subject == cert.issuer,
    )


def certificate_facts(data: bytes) -> list[CertFacts]:
    """The certificates in a PEM or DER file (at most ``MAX_CERTS_PER_FILE``).

    Anything that does not parse is skipped: an empty list means no certificate was found.
    """
    found: list[CertFacts] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        for match in _PEM_CERT_RE.finditer(data):
            try:
                found.append(_facts(x509.load_pem_x509_certificate(match.group(0))))
            except ValueError:
                continue
            if len(found) == MAX_CERTS_PER_FILE:
                break
        return found
    if data[:1] == b"\x30":  # DER SEQUENCE
        try:
            return [_facts(x509.load_der_x509_certificate(data))]
        except ValueError:
            return []
    return []
