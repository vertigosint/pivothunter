"""FOFA query rendering for hunting rules (T1.30). Render only: TIA has no FOFA client, so the
string is for the analyst to copy into FOFA, never sent anywhere.

Fields, verified 2026-11-10. FOFA's own syntax page (https://en.fofa.info/) is rendered in the
browser and could not be read, so each field below comes from a query the analyst ran in FOFA
and recorded in the repo:
- `jarm="…"`, `cert="…"` (certificate text), `server=="…"`: docs/research/hunt-pikabot-c2.md, Q1-Q4.
- `cert.issuer.cn="…"`: docs/research/hunt-tradertraitor-roofdeck.md, Q2 (run by the analyst).
- `icon_hash="…"`: skills/analyst-notes/references (favicon question, Shodan vs FOFA).
- T2.25 (2026-11-29): `title`, `body`, `header` (response headers), `protocol`, `banner`, from
  FOFA's own rules whitepaper in its official GitHub organisation
  (https://github.com/FofaInfo/Awesome-FOFA, `Cheatsheet/FOFA规则白皮书.md`, examples such as
  `title="…"`, `body="…"`, `header="Basic realm=…"`, `protocol="telnets"`, `banner="MikroTik"`);
  `port` from the analyst's Pikabot query (docs/research/hunt-pikabot-c2.md, Q4, `port=="1194"`).
Fields seen only in third-party guides (`cert.subject.cn`, `body_hash`…) are left out:
TODO(verify): https://en.fofa.info/ syntax page, then add them here.

Clauses are joined with `&&` (analyst queries). A value is quoted; quotes, backslashes and
control characters are refused rather than escaped.
"""

from __future__ import annotations

import re
from collections.abc import Callable

VERIFIED_ON = "2026-11-10"
VERIFIED_BY = "the analyst's own FOFA queries (docs/research), not FOFA's documentation"

_TEXT_RE = re.compile(r"^[^\"\\\x00-\x1f\x7f]{1,200}$")
_JARM_RE = re.compile(r"^[0-9a-f]{62}$")


def _jarm(value: str) -> str:
    value = str(value).strip().lower()
    if not _JARM_RE.match(value):
        raise ValueError("expected a 62-hex JARM")
    return f'"{value}"'


def _int32(value: str) -> str:
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("expected a signed 32-bit integer") from None
    if not -(2**31) <= number < 2**31:
        raise ValueError("expected a signed 32-bit integer")
    return f'"{number}"'


def _port(value: str) -> str:
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("expected a port in 1..65535") from None
    if not 0 < number < 65536:
        raise ValueError("expected a port in 1..65535")
    return f'"{number}"'


def _text(value: str) -> str:
    value = str(value).strip()
    if not _TEXT_RE.match(value):
        raise ValueError("text values may not contain quotes, backslashes or control characters")
    return f'"{value}"'


# field -> (operator, value renderer)
FIELDS: dict[str, tuple[str, Callable[[str], str]]] = {
    "jarm": ("=", _jarm),
    "icon_hash": ("=", _int32),
    "cert": ("=", _text),
    "cert.issuer.cn": ("=", _text),
    "server": ("==", _text),
    "title": ("=", _text),
    "body": ("=", _text),
    "header": ("=", _text),
    "protocol": ("=", _text),
    "banner": ("=", _text),
    "port": ("=", _port),
}


def render_query(clauses: list[tuple[str, str]]) -> str:
    """[(field, value)] -> `field="value" && …`, every value through its field's validator."""
    if not clauses:
        raise ValueError("a FOFA rule needs at least one clause")
    parts = []
    for name, value in clauses:
        spec = FIELDS.get(name)
        if spec is None:
            raise ValueError(f"FOFA field {name!r} is not allowed (allowed: {sorted(FIELDS)})")
        op, render = spec
        parts.append(f"{name}{op}{render(value)}")
    return " && ".join(parts)
