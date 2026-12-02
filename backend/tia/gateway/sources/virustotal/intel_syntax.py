"""VirusTotal Intelligence search syntax for IP hunting rules (T1.30). Render only: the analyst's
free key has no Intelligence search (checked 2026-10-30), so TIA never sends this string; the
analyst copies it into VT or Google Threat Intelligence.

Modifiers checked on the official page https://docs.virustotal.com/docs/ip-address-search-modifiers
(2026-11-10): `entity:ip` scopes the search to IP addresses; `jarm:<hash>`,
`ssl_thumbprint:<sha1>` (the page's example is 40 hex), `ssl_subject:"…"` and
`ssl_issuer:"…"` (string or full-text pattern), `port_banner:"…"` (service banner, example
`nginx/1.18.0`). Modifiers are combined with a space (implicit AND), as in the page's examples.
"""

from __future__ import annotations

import re
from collections.abc import Callable

VERIFIED_ON = "2026-11-10"
DOC = "https://docs.virustotal.com/docs/ip-address-search-modifiers"

_TEXT_RE = re.compile(r"^[^\"\\\x00-\x1f\x7f]{1,200}$")


def _hex(length: int) -> Callable[[str], str]:
    pattern = re.compile(rf"^[0-9a-f]{{{length}}}$")

    def check(value: str) -> str:
        value = str(value).strip().lower()
        if not pattern.match(value):
            raise ValueError(f"expected {length} hex characters")
        return value

    return check


def _text(value: str) -> str:
    value = str(value).strip()
    if not _TEXT_RE.match(value):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{value}"'


MODIFIERS: dict[str, Callable[[str], str]] = {
    "jarm": _hex(62),
    "ssl_thumbprint": _hex(40),
    "ssl_subject": _text,
    "ssl_issuer": _text,
    "port_banner": _text,
}


def render_query(clauses: list[tuple[str, str]]) -> str:
    """[(modifier, value)] -> `entity:ip modifier:value …`, every value validated."""
    if not clauses:
        raise ValueError("a VirusTotal rule needs at least one modifier")
    parts = ["entity:ip"]
    for name, value in clauses:
        render = MODIFIERS.get(name)
        if render is None:
            raise ValueError(f"modifier {name!r} is not allowed (allowed: {sorted(MODIFIERS)})")
        parts.append(f"{name}:{render(value)}")
    return " ".join(parts)
