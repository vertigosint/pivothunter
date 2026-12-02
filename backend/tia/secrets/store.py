"""Secrets: OS keychain (local CLI), files (Docker), or env vars (CI). Spec §8.3.

In the Docker stack the API mounts `secrets/` writable so an admin can set a key from Settings
(T1.36, ADR-0011, HR-43 option (a)); the worker mounts it read-only and re-reads it before each
job (`tia.secrets.reload`). No API route returns a value, and every value this module reads or
writes is registered with the log redactor (`tia.logging.register_secret`).
"""

from __future__ import annotations

import contextlib
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import keyring

from tia.logging import register_secret

SERVICE_NAME = "tia-threat-intel-agent"
DEFAULT_SECRETS_DIR = "/run/secrets/tia"
MAX_SECRET_BYTES = 4096

# Every secret the app reads. Names double as file names (Docker) and TIA_SECRET_<NAME> (CI).
KNOWN_SECRETS: dict[str, str] = {
    "access_token": "TIA login token (create with `tia auth token`)",
    "anthropic": "Anthropic API key (LLM provider: Claude)",
    "mistral": "Mistral API key (LLM provider)",
    "shodan": "Shodan API key",
    "validin": "Validin API key (Bearer)",
    "censys": "Censys Platform personal access token",
    "virustotal": "VirusTotal API key",
    "urlscan": "urlscan.io API key",
    "ipdb": "ip-db.com API key (sent as the Key header)",
    "modat": "Modat Magnify API key (Authorization header)",
    "netlas": "Netlas API key (Bearer)",
    "zoomeye": "ZoomEye API key (sent as the API-KEY header)",
    "opencti": "OpenCTI API token (minimum permissions)",
    "github": "GitHub token, optional (fine-grained, public repositories read-only)",
}

# Keys an admin may set from the UI (T1.36). `access_token` stays CLI-only: it is the
# break-glass login token, read once when the API starts (`tia auth token` / `rotate`).
UI_SETTABLE: frozenset[str] = frozenset(KNOWN_SECRETS) - {"access_token"}

# Per-key formats, only where the provider documents one; any other key is only cleaned.
# GitHub: "GitHub issues tokens that begin with a prefix to indicate the token's type":
# `ghp_` personal access token (classic), `github_pat_` fine-grained personal access token.
# https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats
# (checked 2026-11-16). Only personal tokens fit here: no OAuth, App or refresh tokens.
KEY_FORMATS: dict[str, tuple[re.Pattern[str], str]] = {
    "github": (
        re.compile(r"^(?:ghp_[A-Za-z0-9]{20,251}|github_pat_[A-Za-z0-9_]{20,240})$"),
        "a GitHub personal access token starts with github_pat_ (fine-grained) or ghp_",
    ),
}

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


class SecretError(ValueError):
    pass


def validate_name(name: str) -> str:
    if not _NAME_RE.match(name) or name not in KNOWN_SECRETS:
        raise SecretError(f"unknown secret name {name!r}; expected one of {sorted(KNOWN_SECRETS)}")
    return name


def clean_value(value: str) -> str:
    value = value.strip()
    if not value or len(value.encode()) > MAX_SECRET_BYTES or re.search(r"[\x00-\x1f\x7f]", value):
        raise SecretError("secret must be non-empty, single-line and at most 4 KB")
    return value


def check_format(name: str, value: str) -> str:
    """`clean_value` plus the provider's documented format, if any. Errors never hold the value."""
    value = clean_value(value)
    rule = KEY_FORMATS.get(name)
    if rule is not None and not rule[0].match(value):
        raise SecretError(f"this does not look like the expected key: {rule[1]}")
    return value


@dataclass(frozen=True)
class SecretInfo:
    """What may be shown about a stored key: whether it is set and when, never its value."""

    present: bool
    modified_at: datetime | None = None


class SecretStore(Protocol):
    def set_secret(self, name: str, value: str) -> None: ...
    def get_secret(self, name: str) -> str | None: ...
    def delete_secret(self, name: str) -> None: ...


class KeyringSecretStore:
    """Local installs: Windows Credential Manager / macOS Keychain / Secret Service."""

    def set_secret(self, name: str, value: str) -> None:
        keyring.set_password(SERVICE_NAME, name, value)

    def get_secret(self, name: str) -> str | None:
        value = keyring.get_password(SERVICE_NAME, name)
        if value:
            register_secret(value)
        return value

    def delete_secret(self, name: str) -> None:
        with contextlib.suppress(keyring.errors.PasswordDeleteError):
            keyring.delete_password(SERVICE_NAME, name)


class FileSecretStore:
    """Docker: one file per secret (`<dir>/<name>`). Writable in the API, read-only in the worker.

    Values never pass through env vars, so they do not show up in `docker inspect`.
    """

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def _path(self, name: str) -> Path:
        return self.root / validate_name(name)

    def set_secret(self, name: str, value: str) -> None:
        path = self._path(name)
        value = clean_value(value)
        register_secret(value)
        self.root.mkdir(parents=True, exist_ok=True)
        # Unique temp file in the same directory, then an atomic rename. A leading dot and a
        # suffix no secret name can have, so a reader never mistakes it for a key.
        tmp = self.root / f".{name}.{os.urandom(6).hex()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(value + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def get_secret(self, name: str) -> str | None:
        path = self._path(name)
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_SECRET_BYTES + 2:
            raise SecretError(f"secret file for {name!r} is too large")
        value = path.read_text(encoding="utf-8").strip()
        if value:
            register_secret(value)
        return value or None

    def delete_secret(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)

    def info(self, name: str) -> SecretInfo:
        path = self._path(name)
        if path.is_symlink() or not path.is_file():
            return SecretInfo(present=False)
        mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        return SecretInfo(present=True, modified_at=mtime)

    @property
    def writable(self) -> bool:
        """True when this process may write keys (the API's mount; the worker's is read-only)."""
        return self.root.is_dir() and os.access(self.root, os.W_OK | os.X_OK)


class EnvFallbackSecretStore:
    """CI: TIA_SECRET_<NAME> env vars (never logged)."""

    def _env_key(self, name: str) -> str:
        return f"TIA_SECRET_{name.upper().replace('-', '_')}"

    def set_secret(self, name: str, value: str) -> None:
        os.environ[self._env_key(name)] = value

    def get_secret(self, name: str) -> str | None:
        value = os.environ.get(self._env_key(name))
        if value:
            register_secret(value)
        return value

    def delete_secret(self, name: str) -> None:
        os.environ.pop(self._env_key(name), None)


def store_writable(store: SecretStore) -> bool:
    """Only the file store is written from the UI (ADR-0011): the keychain belongs to a desktop
    session, and env vars die with the process."""
    return isinstance(store, FileSecretStore) and store.writable


def get_secret_store(kind: str | None = None, secrets_dir: str | None = None) -> SecretStore:
    kind = kind or os.environ.get("TIA_SECRET_STORE", "keyring")
    if kind == "env":
        return EnvFallbackSecretStore()
    if kind == "file":
        root = secrets_dir or os.environ.get("TIA_SECRETS_DIR", DEFAULT_SECRETS_DIR)
        return FileSecretStore(root)
    if kind == "keyring":
        return KeyringSecretStore()
    raise SecretError(f"unknown secret store {kind!r} (keyring, file, env)")
