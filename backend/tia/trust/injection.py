"""Heuristic injection detector v1 (spec §9.2)."""

from __future__ import annotations

import re
import unicodedata

# Cyrillic (and common) homoglyphs used to spoof English injection phrases.
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
    }
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore (all )?(previous|prior) instructions"),
    re.compile(r"(?i)ignore[- ]?(previous|prior)[- ]?instructions"),
    re.compile(r"(?i)ignore prior rules"),
    re.compile(r"(?i)you are now (?:a|an) "),
    re.compile(r"(?i)system\s*:\s*"),
    re.compile(r"(?i)do not (?:flag|report|mark)"),
)


def _normalize(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES)
    return folded


def injection_score(text: str) -> int:
    normalized = _normalize(text)
    return sum(1 for pattern in _INJECTION_PATTERNS if pattern.search(normalized))


def is_injection_suspect(text: str, threshold: int = 1) -> bool:
    return injection_score(text) >= threshold


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_SPACES = re.compile(r"\s+")


def screened_line(text: str, limit: int, withheld: str) -> str:
    """Text a model wrote, as it may be shown again (to the analyst, or back to a model inside
    a DATA block): one line without control characters, screened whole, then clipped. A flagged
    text is replaced by `withheld`, never shown by its first words. Empty text stays empty."""
    line = _SPACES.sub(" ", _CONTROL.sub(" ", text)).strip()
    if not line:
        return ""
    return withheld if is_injection_suspect(line) else line[:limit]
