"""Raw source responses are kept, keyless, where every provenance ref points (code review F-003)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import httpx
import pytest

from tia.config.settings import Settings
from tia.contracts.sources import SourceQuery
from tia.gateway.sources.base import BaseSourceClient
from tia.gateway.sources.blob_store import RawBlobStore
from tia.gateway.sources.registry import build_source_clients
from tia.gateway.sources.ripestat.client import RIPEstatSourceClient
from tia.secrets.reload import KEYED_SOURCES

FAKE_KEY = "fake" + "-api-key-" + "x" * 16  # made up; low entropy on purpose (gitleaks)


class _Keys:
    def get_secret(self, name: str) -> str | None:
        return FAKE_KEY


def test_every_client_shares_one_store_at_blob_root(tmp_path: Path) -> None:
    clients = build_source_clients(Settings(blob_root=str(tmp_path)), _Keys())  # type: ignore[arg-type]
    stores = {
        id(c._blob_store)  # noqa: SLF001
        for c in clients.values()
        if isinstance(c, BaseSourceClient)
    }
    assert len(stores) == 1
    store = next(c for c in clients.values() if isinstance(c, BaseSourceClient))._blob_store  # noqa: SLF001
    assert store is not None and store.root == tmp_path


def test_every_keyed_client_redacts_its_key(tmp_path: Path) -> None:
    """A source that echoes the request (key in the URL, a header or the body) never leaves the
    key in a blob: each keyed client keeps it where `persist_raw` looks."""
    clients = build_source_clients(Settings(blob_root=str(tmp_path)), _Keys())  # type: ignore[arg-type]
    for source in KEYED_SOURCES:
        client = clients[source]
        assert isinstance(client, BaseSourceClient), source
        echoed = f'{{"url": "https://api.example/x?key={FAKE_KEY}", "h": "{FAKE_KEY}"}}'.encode()
        ref = client.persist_raw(echoed)
        stored = RawBlobStore(tmp_path).get(ref)
        assert FAKE_KEY.encode() not in stored, source
        assert b"[REDACTED]" in stored
        assert ref == "sha256:" + hashlib.sha256(stored).hexdigest()


@pytest.mark.asyncio
async def test_a_pivot_leaves_the_raw_response_under_its_ref(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parent / "fixtures" / "ripestat"
    body = (fixture / "network_info_193.0.6.139.json").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    client = RIPEstatSourceClient(
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0.0,
        retry_base_delay=0.0,
    )
    client.use_blob_store(RawBlobStore(tmp_path))
    result = await client.fetch(
        SourceQuery(
            source="ripestat",
            normalised_key="network_info:193.0.6.139",
            params={"call": "network_info", "resource": "193.0.6.139"},
        )
    )
    ref = result.raw_blob_ref
    assert ref is not None
    digest = ref.removeprefix("sha256:")
    path = tmp_path / digest[:2] / digest
    assert path.read_bytes() == body
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


def test_blobs_are_written_once_private_and_refs_are_checked(tmp_path: Path) -> None:
    store = RawBlobStore(tmp_path / "blobs", max_bytes=16)
    ref = store.put(b'{"a":1}')
    assert store.put(b'{"a":1}') == ref and store.exists(ref)
    path = tmp_path / "blobs" / ref[7:9] / ref[7:]
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert not list((tmp_path / "blobs").rglob(".tmp-*"))
    # oversized: hashed, not stored
    big = store.put(b"x" * 17)
    assert not store.exists(big)
    with pytest.raises(ValueError):
        store.get("sha256:../../etc/passwd")
    assert not store.exists("../x")
