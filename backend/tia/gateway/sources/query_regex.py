"""A regular expression as a query value (T2.25.c2, ADR-0016 §1): Censys `=~` and Modat
`=~` / `==~`. The pattern is the Athar rule's RE2 text, checked here before it is quoted into a
query, so it can never end the quoted string or carry anything but a regex:

- 1 to `MAX_PATTERN` characters, no double quote and no control character (TIA never escapes a
  quote into a query, ADR-0006), and not ending with an unpaired backslash (which could escape
  the closing quote);
- it compiles on RE2 (the dialect Athar specifies), so it runs in linear time wherever it is
  evaluated;
- Censys only allows `^` at the start and `$` at the end of a pattern
  (https://docs.censys.com/docs/platform-regex-cenql, read 2026-11-29): `anchored_ends=True`
  refuses them elsewhere (escaped `\\^`, `\\$` and a negated class `[^…]` stay allowed).

The engines' dialects are not RE2, so a converted regex is `approximate` (spec §10).
"""

from __future__ import annotations

from typing import Any, Final

import re2

MAX_PATTERN: Final = 256


def validate_pattern(value: Any, *, anchored_ends: bool = False) -> str:
    text = str(value)
    if not 0 < len(text) <= MAX_PATTERN:
        raise ValueError(f"a pattern holds 1 to {MAX_PATTERN} characters")
    if '"' in text or any(ord(c) < 32 or c == "\x7f" for c in text):
        raise ValueError("a pattern may not contain a double quote or a control character")
    if (len(text) - len(text.rstrip("\\"))) % 2:
        raise ValueError("a pattern may not end with an unpaired backslash")
    try:
        options = re2.Options()
        options.log_errors = False
        re2.compile(text, options)
    except Exception:
        raise ValueError("not a valid RE2 pattern") from None
    if anchored_ends:
        _check_anchors(text)
    return text


def _check_anchors(text: str) -> None:
    start = 4 if text.startswith("(?i)") else 0
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "^" and i != start and not (i > 0 and text[i - 1] == "["):
            raise ValueError("Censys allows `^` only at the start of a pattern")
        if c == "$" and i != len(text) - 1:
            raise ValueError("Censys allows `$` only at the end of a pattern")
        i += 1
