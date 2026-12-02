"""Content-addressed storage for raw API responses (spec §6.2 provenance; code review F-003).

Every observation carries the `raw_blob_ref` of the response it came from; this store keeps
those bytes, so a finding can be re-checked or re-normalised against what the source answered.

- name: ``<root>/<sha256[:2]>/<sha256>``, ref ``sha256:<hex>`` of the stored bytes;
- written once (the name is the content), atomically (temporary file, then ``os.replace``), with
  ``0600`` permissions where the OS supports them; a symlink in the tree is refused;
- each client's own API key is replaced by ``[REDACTED]`` before the bytes are hashed and stored,
  in case a source echoes the request (the key travels in a header, the URL or the body); the
  ref is the hash of what is stored, so it always matches the file;
- a blob above ``MAX_BLOB_BYTES`` is not stored (its ref is still the hash): the clients already
  cap what they read, so this only guards against a client that forgot to.

Retention and encryption at rest (analyst 2026-11-22, option A): blobs live on the stack's
`blobs` volume next to the database, as sensitive as the case data; encrypting that volume is
the operator's job (see `docs/THREAT_MODEL.md`), and a retention period is the F-066 decision.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Iterable
from pathlib import Path

import structlog

log = structlog.get_logger(__name__)

MAX_BLOB_BYTES = 64 * 1024 * 1024
REDACTED = b"[REDACTED]"


def redact(data: bytes, secrets: Iterable[str]) -> bytes:
    """`data` with every occurrence of each secret (8+ characters) replaced."""
    for secret in secrets:
        if secret and len(secret) >= 8:
            data = data.replace(secret.encode(), REDACTED)
    return data


def blob_ref(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class RawBlobStore:
    """Store raw bytes under ``<root>/<sha256[:2]>/<sha256>``; refs are ``sha256:<hex>``."""

    def __init__(self, root: Path, *, max_bytes: int = MAX_BLOB_BYTES) -> None:
        self._root = Path(root)
        self._max_bytes = max_bytes

    @property
    def root(self) -> Path:
        return self._root

    def _path(self, ref: str) -> Path:
        digest = ref.removeprefix("sha256:")
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid blob ref")
        return self._root / digest[:2] / digest

    def put(self, data: bytes, *, secrets: Iterable[str] = ()) -> str:
        data = redact(data, secrets)
        ref = blob_ref(data)
        if len(data) > self._max_bytes:
            log.warning("blob.too_large", size=len(data), limit=self._max_bytes)
            return ref
        path = self._path(ref)
        if path.is_file():
            return ref
        for part in (self._root, path.parent):
            if part.is_symlink():
                raise OSError("symlink in the blob store")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return ref

    def get(self, ref: str) -> bytes:
        path = self._path(ref)
        if path.is_symlink():
            raise OSError("symlink in the blob store")
        return path.read_bytes()

    def exists(self, ref: str) -> bool:
        try:
            return self._path(ref).is_file()
        except ValueError:
            return False
