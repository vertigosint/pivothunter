"""Secret stores (spec Â§8.3): Docker file store, name allowlist, CLI never echoes values."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from tia.cli import main as cli
from tia.secrets.store import (
    KNOWN_SECRETS,
    EnvFallbackSecretStore,
    FileSecretStore,
    KeyringSecretStore,
    SecretError,
    get_secret_store,
)

KEY = "placeholder-value-not-a-real-key"


def test_file_store_round_trip(tmp_path: Path) -> None:
    store = FileSecretStore(tmp_path)
    assert store.get_secret("shodan") is None
    store.set_secret("shodan", f"  {KEY}\n")
    assert (tmp_path / "shodan").read_text(encoding="utf-8") == KEY + "\n"
    assert store.get_secret("shodan") == KEY
    store.delete_secret("shodan")
    store.delete_secret("shodan")  # idempotent
    assert store.get_secret("shodan") is None


def test_file_store_reads_hand_written_crlf_file(tmp_path: Path) -> None:
    (tmp_path / "validin").write_bytes(KEY.encode() + b"\r\n")
    assert FileSecretStore(tmp_path).get_secret("validin") == KEY


@pytest.mark.parametrize("name", ["../etc/passwd", "Shodan", "unknown", "", "a" * 40])
def test_names_are_allowlisted(tmp_path: Path, name: str) -> None:
    with pytest.raises(SecretError):
        FileSecretStore(tmp_path).get_secret(name)


@pytest.mark.parametrize("value", ["", "   ", "two\nlines", "x" * 5000, "nul\x00byte"])
def test_bad_values_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(SecretError):
        FileSecretStore(tmp_path).set_secret("shodan", value)
    assert not (tmp_path / "shodan").exists()


def test_oversized_file_rejected(tmp_path: Path) -> None:
    (tmp_path / "shodan").write_text("x" * 10_000, encoding="utf-8")
    with pytest.raises(SecretError):
        FileSecretStore(tmp_path).get_secret("shodan")


def test_store_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(get_secret_store("env"), EnvFallbackSecretStore)
    assert isinstance(get_secret_store("keyring"), KeyringSecretStore)
    monkeypatch.setenv("TIA_SECRET_STORE", "file")
    monkeypatch.setenv("TIA_SECRETS_DIR", str(tmp_path))
    store = get_secret_store()
    assert isinstance(store, FileSecretStore) and store.root == tmp_path
    with pytest.raises(SecretError):
        get_secret_store("plaintext")


def test_cli_set_list_delete_never_echo_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "_secret_store", lambda store: FileSecretStore(tmp_path))
    runner = CliRunner()

    result = runner.invoke(cli.app, ["secrets", "set", "shodan"], input=KEY + "\n")
    assert result.exit_code == 0, result.output
    assert KEY not in result.output
    assert FileSecretStore(tmp_path).get_secret("shodan") == KEY

    listed = runner.invoke(cli.app, ["secrets", "list"])
    assert listed.exit_code == 0 and KEY not in listed.output
    lines = {line.split()[0]: line.split()[1] for line in listed.output.splitlines()}
    assert lines["shodan"] == "set" and lines["validin"] == "-"
    assert set(lines) == set(KNOWN_SECRETS)

    assert runner.invoke(cli.app, ["secrets", "delete", "shodan"]).exit_code == 0
    assert FileSecretStore(tmp_path).get_secret("shodan") is None
    assert runner.invoke(cli.app, ["secrets", "set", "nope"], input="x\n").exit_code != 0
