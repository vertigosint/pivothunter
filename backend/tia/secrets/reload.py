"""Pick up a key set, replaced or removed from Settings without a restart (T1.36, ADR-0011).

Source clients and the GitHub client receive their key when the engine's dependencies are
built. The worker (and the API, for its own copy) calls `SecretReloader.refresh` before each
job: it re-reads the keyed secrets through the secret store, the only reader, and calls
`rekey()` on each client whose key changed. LLM providers need nothing: the router builds one
per call from the store.

Only a SHA-256 digest of each value is kept, in memory, to notice a change; nothing here is
logged but key names.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol, runtime_checkable

import structlog

from tia.secrets.store import SecretError, SecretStore, get_secret_store

log = structlog.get_logger(__name__)

# Source client name -> secret name. Keep in step with `tia.gateway.sources.registry`.
KEYED_SOURCES: dict[str, str] = {
    "shodan": "shodan",
    "censys": "censys",
    "urlscan": "urlscan",
    "virustotal": "virustotal",
    "ipdb": "ipdb",
    "modat": "modat",
    "netlas": "netlas",
    "zoomeye": "zoomeye",
}
GITHUB_SECRET = "github"


@runtime_checkable
class Rekeyable(Protocol):
    def rekey(self, api_key: str | None) -> None: ...


def _digest(value: str | None) -> str | None:
    return None if value is None else hashlib.sha256(value.encode()).hexdigest()


class SecretReloader:
    """Re-keys the clients of one `EngineDeps` when a stored key changes."""

    def __init__(
        self,
        store_factory: Callable[[], SecretStore] = get_secret_store,
        *,
        min_interval_s: float = 0.0,
    ) -> None:
        self._store_factory = store_factory
        self._min_interval_s = min_interval_s
        self._seen: dict[str, str | None] = {}
        self._last = -float("inf")

    def _targets(self, deps: Any) -> dict[str, list[Rekeyable]]:
        targets: dict[str, list[Rekeyable]] = {}
        sources: Mapping[str, Any] = getattr(deps, "sources", {}) or {}
        for source, secret in KEYED_SOURCES.items():
            client = sources.get(source)
            if isinstance(client, Rekeyable):
                targets.setdefault(secret, []).append(client)
        github = getattr(deps, "github", None)
        if isinstance(github, Rekeyable):
            targets.setdefault(GITHUB_SECRET, []).append(github)
        return targets

    def prime(self, deps: Any) -> None:
        """Record the keys the clients were just built with (no re-key)."""
        store = self._store_factory()
        for secret in self._targets(deps):
            self._seen[secret] = _digest(self._read(store, secret))
        self._last = time.monotonic()

    def refresh(self, deps: Any, *, force: bool = False) -> list[str]:
        """Re-key the clients whose key changed; returns the names that changed."""
        now = time.monotonic()
        if not force and now - self._last < self._min_interval_s:
            return []
        self._last = now
        store = self._store_factory()
        changed: list[str] = []
        for secret, clients in self._targets(deps).items():
            value = self._read(store, secret)
            digest = _digest(value)
            if secret in self._seen and self._seen[secret] == digest:
                continue
            for client in clients:
                client.rekey(value)
            self._seen[secret] = digest
            changed.append(secret)
        if changed:
            log.info("secrets.reloaded", names=sorted(changed))
        return changed

    @staticmethod
    def _read(store: SecretStore, name: str) -> str | None:
        try:
            return store.get_secret(name)
        except SecretError:
            # An unreadable file (too large) disables the source rather than keeping an old key.
            log.warning("secrets.unreadable", name=name)
            return None
