"""Pivot Atlas import (T1.16.a). Fixtures: upstream files at commit 37d6904 (2025-12-09)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import httpx
import pytest

from tia.skills.importers import pivot_atlas as pa
from tia.skills.store import FileSkillStore

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pivot_atlas"
SHA = "37d69042e9bcb595c870fadf118ce7df4bccda79"
PREFIX = f"pivot-atlas-{SHA}"


def _upstream_files() -> dict[str, str]:
    files = {
        path: f"---\ntitle: {ref}\n---\n\n# {ref}\n\nBody of {ref}.\n"
        for path, ref in pa.PAGES.items()
    }
    files["docs/artifacts/tls-certificate.md"] = (FIXTURES / "tls-certificate.md").read_text(
        encoding="utf-8"
    )
    files[pa.GLOSSARY_PATH] = (FIXTURES / "abbreviations.md").read_text(encoding="utf-8")
    return files


def _tarball(files: dict[str, str], extra: list[tarfile.TarInfo] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for rel, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{PREFIX}/{rel}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for info in extra or []:
            archive.addfile(info, io.BytesIO(b"x" * info.size) if info.isfile() else None)
    return buf.getvalue()


def _snapshot(files: dict[str, str] | None = None) -> pa.UpstreamSnapshot:
    return pa.UpstreamSnapshot(
        commit=SHA, commit_date="2025-12-09T22:52:11Z", files=files or _upstream_files()
    )


# --- conversion -------------------------------------------------------------------------------


def test_convert_page_strips_mkdocs_markup_but_keeps_text() -> None:
    raw = (FIXTURES / "tls-certificate.md").read_text(encoding="utf-8")
    out = pa.convert_page(raw)
    for leftover in ("<div", "<span", ":octicons-", ":material-", "{ .lg", "!!!", "???", '=== "'):
        assert leftover not in out
    assert out.startswith("# TLS Certificate")
    assert "#### Servers serving it" in out
    assert "**Example:**" in out and "**Try it out:**" in out
    assert "- Shodan (URL) - Serial number:" in out
    assert "ssl.cert.serial%3A{SERIAL_NUMBER}" in out
    assert "(https://gopivot.ing/tools/#host-scanners)" in out
    assert "6ECE5ECE4192683D2D84E25B0BA7E04F9CB7EB7C" in out  # content kept verbatim


def test_convert_glossary() -> None:
    out = pa.convert_glossary((FIXTURES / "abbreviations.md").read_text(encoding="utf-8"))
    assert "- **JARM**: An active TLS server fingerprinting tool" in out


def test_build_pack_is_deterministic_and_attributed() -> None:
    first, second = pa.build_pack(_snapshot()), pa.build_pack(_snapshot())
    assert first == second
    assert set(first) == {"SKILL.md", "references/glossary.md"} | {
        f"references/{ref}.md" for ref in pa.PAGES.values()
    }
    tls = first["references/tls-certificate.md"]
    assert "author: Amitai Cohen (Pivot Atlas)" in tls
    assert f"blob/{SHA}/docs/artifacts/tls-certificate.md" in tls
    assert "name: pivot-atlas" in first["SKILL.md"]
    assert "review_status: draft" in first["SKILL.md"]


# --- tarball safety -----------------------------------------------------------------------------


def _member(
    name: str, *, size: int = 4, kind: bytes = tarfile.REGTYPE, link: str = ""
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size if kind == tarfile.REGTYPE else 0
    info.type = kind
    info.linkname = link
    return info


def test_read_tarball_ignores_hostile_members() -> None:
    files = _upstream_files()
    del files["docs/tips/index.md"]  # replaced below by a symlink with the same name
    hostile = [
        _member(f"{PREFIX}/../../etc/evil.md"),
        _member("/abs/docs/index.md"),
        _member(f"{PREFIX}/docs/tips/index.md", kind=tarfile.SYMTYPE, link="/etc/passwd"),
        _member(f"{PREFIX}/docs/unexpected.md"),
    ]
    with pytest.raises(pa.PivotAtlasError, match="docs/tips/index.md"):
        pa.read_tarball(_tarball(files, hostile))


def test_read_tarball_rejects_oversized_page() -> None:
    files = _upstream_files()
    del files["docs/map/index.md"]
    big = _member(f"{PREFIX}/docs/map/index.md", size=pa.MAX_PAGE_BYTES + 1)
    with pytest.raises(pa.PivotAtlasError, match="docs/map/index.md"):
        pa.read_tarball(_tarball(files, [big]))


def test_read_tarball_happy_path() -> None:
    files = pa.read_tarball(_tarball(_upstream_files()))
    assert set(files) == set(pa.PAGES) | {pa.GLOSSARY_PATH}


# --- fetch & write ------------------------------------------------------------------------------


def _client(tar: bytes, *, head_sha: str = SHA) -> tuple[httpx.Client, list[str]]:
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        if request.url.host == "api.github.com":
            return httpx.Response(
                200,
                json={"sha": head_sha, "commit": {"committer": {"date": "2025-12-09T22:52:11Z"}}},
            )
        return httpx.Response(200, content=tar)

    return httpx.Client(transport=httpx.MockTransport(handler)), urls


def test_sync_writes_loadable_pack_and_is_idempotent(tmp_path: Path) -> None:
    client, urls = _client(_tarball(_upstream_files()))
    commit, changed = pa.sync(tmp_path, client=client)
    assert commit == SHA
    assert urls[-1] == f"https://codeload.github.com/korniko98/pivot-atlas/tar.gz/{SHA}"
    assert "references/tls-certificate.md" in changed

    store = FileSkillStore([tmp_path])
    assert store.load_errors == {}
    approved = store.approve("pivot-atlas")

    assert pa.sync(tmp_path, client=client)[1] == []  # same upstream: no change
    store.reload()
    assert store.integrity_hash("pivot-atlas") == approved
    assert store.approval_state("pivot-atlas") == "approved"


def test_upstream_change_requires_reapproval(tmp_path: Path) -> None:
    client, _ = _client(_tarball(_upstream_files()))
    pa.sync(tmp_path, client=client)
    store = FileSkillStore([tmp_path])
    store.approve("pivot-atlas")

    updated = _upstream_files()
    updated["docs/tips/index.md"] += "\nNew tip.\n"
    new_sha = "a" * 40
    client2, _ = _client(_tarball(updated), head_sha=new_sha)
    commit, changed = pa.sync(tmp_path, client=client2)
    assert commit == new_sha
    assert "references/tips.md" in changed
    store.reload()
    assert store.approval_state("pivot-atlas") == "changed"


def test_ref_must_be_full_sha(tmp_path: Path) -> None:
    client, urls = _client(b"")
    with pytest.raises(pa.PivotAtlasError, match="40-character"):
        pa.sync(tmp_path, ref="main; rm -rf /", client=client)
    assert urls == []


def test_tarball_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pa, "MAX_TARBALL_BYTES", 100)
    client, _ = _client(_tarball(_upstream_files()))
    with pytest.raises(pa.PivotAtlasError, match="size cap"):
        pa.sync(tmp_path, client=client)
    assert not (tmp_path / "pivot-atlas").exists()
