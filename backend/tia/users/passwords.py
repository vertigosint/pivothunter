"""Argon2id password hashing and the password policy (T2.13).

argon2-cffi's `PasswordHasher` defaults to Argon2id (time_cost=3, memory_cost=64 MiB,
parallelism=4). Verification is constant-time inside argon2; an unknown username still runs a
verify against a dummy hash made with the same parameters as real ones (argon2 verifies with the
parameters stored in the hash, so a cheap dummy answered faster: code review F-027), so the login
latency does not reveal whether the user exists.
"""

from __future__ import annotations

import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_CHARS = 256

_hasher = PasswordHasher()

# Dummy hashes, one per hasher's parameters, made once from a random value: they verify
# nothing real and cost exactly what a real user's hash costs.
_DUMMIES: dict[tuple[int, int, int, int, int], str] = {}


def _params(hasher: PasswordHasher) -> tuple[int, int, int, int, int]:
    return (
        hasher.time_cost,
        hasher.memory_cost,
        hasher.parallelism,
        hasher.hash_len,
        hasher.salt_len,
    )


def dummy_hash(hasher: PasswordHasher | None = None) -> str:
    hasher = hasher or _hasher
    key = _params(hasher)
    if key not in _DUMMIES:
        _DUMMIES[key] = hasher.hash(secrets.token_urlsafe(32))
    return _DUMMIES[key]


dummy_hash()  # the production dummy is made at import, not on the first unknown username


class PasswordPolicyError(ValueError):
    pass


def validate_password(password: str) -> str:
    if (
        not isinstance(password, str)
        or not MIN_PASSWORD_CHARS <= len(password) <= MAX_PASSWORD_CHARS
    ):
        raise PasswordPolicyError(
            f"password must be {MIN_PASSWORD_CHARS}..{MAX_PASSWORD_CHARS} characters"
        )
    if re.search(r"[\x00-\x1f\x7f]", password):
        raise PasswordPolicyError("password must not contain control characters")
    return password


def hash_password(password: str, *, hasher: PasswordHasher | None = None) -> str:
    """Argon2id PHC string. `hasher` exists so tests can pass a low-cost hasher."""
    return (hasher or _hasher).hash(validate_password(password))


def verify_password(
    password_hash: str, password: str, *, hasher: PasswordHasher | None = None
) -> bool:
    """Constant-time verify; any argon2 error (bad hash, mismatch) is just False."""
    try:
        return (hasher or _hasher).verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def verify_dummy(password: str, *, hasher: PasswordHasher | None = None) -> None:
    """Burn one hash for a nonexistent user so unknown usernames cost the same as bad passwords."""
    verify_password(dummy_hash(hasher), password, hasher=hasher)
