"""RFC 6238 TOTP (optional second factor, T2.13) — stdlib only: HMAC-SHA1, 30 s step, 6 digits.

Secrets are 160-bit random values, base32-encoded (the otpauth:// convention). Verification
accepts ±1 time step and compares in constant time. Verified against the RFC 6238 test vectors
(secret ASCII "12345678901234567890": T=59 s -> 8-digit 94287082, i.e. 6-digit 287082).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
SECRET_BYTES = 20  # 160 bits, per RFC 4226 §4


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii")


def _hotp(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**DIGITS).zfill(DIGITS)


def totp_at(secret_b32: str, timestamp: float, *, step: int = STEP_SECONDS) -> str:
    return _hotp(secret_b32, int(timestamp // step))


def match_totp(
    secret_b32: str, code: str, *, at: float | None = None, window: int = 1
) -> int | None:
    """The time step (counter) a code belongs to, within ±`window` steps of now, or None.
    Every candidate is compared in constant time. The caller refuses a step it has already
    accepted (RFC 6238 §5.2: a verifier must not accept the same OTP twice; code review F-025)."""
    if not isinstance(code, str) or not code.isdigit() or len(code) != DIGITS:
        return None
    now = time.time() if at is None else at
    counter = int(now // STEP_SECONDS)
    matched: int | None = None
    for delta in range(-window, window + 1):
        expected = _hotp(secret_b32, counter + delta)
        if hmac.compare_digest(expected, code) and matched is None:
            matched = counter + delta
    return matched


def verify_totp(secret_b32: str, code: str, *, at: float | None = None, window: int = 1) -> bool:
    """Accept codes for the current step and ±`window` steps; constant-time compare."""
    return match_totp(secret_b32, code, at=at, window=window) is not None


def otpauth_url(username: str, secret_b32: str, *, issuer: str = "TIA") -> str:
    label = f"{quote(issuer)}:{quote(username)}"
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
