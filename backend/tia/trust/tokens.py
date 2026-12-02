"""Token screener for third-party strings (ADR-0006, HR-25; spec §9.2 rule 1 as amended).

A string a scanned server chose (certificate CN or O, a header value, a banner line) is a pivot,
so it is not withheld by default any more. `screen()` sorts it into one of three kinds:

- ``token``: short, not sentence-like, no markup or instruction marker. The planner may see it,
  JSON-quoted inside the spotlighted DATA block, and pivot on it.
- ``text``: longer or sentence-like. Withheld from the planner (pivot by reference only).
- ``suspect``: reads like an instruction to a model (injection phrase, role marker, directive,
  invisible or bidi characters, homoglyph spoofing). Never shown to any LLM; reported to the
  analyst by field name.

Thresholds and stopwords come from ``config/trust.yaml`` (ANALYST TUNING). The suspect patterns
stay in code so that weakening them goes through code review. The screener is deterministic and
pure: no I/O besides loading the config once.

Rules only know English and French. A token that could carry a phrase in any language (spaces,
non-ASCII, or a long identifier) is therefore also sent to the LLM classifier
(`tia.trust.token_classifier`, analyst decision 2026-11-05) before the planner sees it:
`needs_classifier()` says which.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from tia.trust.injection import is_injection_suspect

SCREENER_VERSION = 2  # 2: decoded variants, more languages, tool-call and delimiter spoofs
TokenKind = Literal["token", "text", "suspect"]

# Only this much of a long string is scanned for suspect patterns (bounds the regex cost; a
# string this long is `text` anyway).
MAX_SCAN_CHARS = 8192

# Zero-width, bidi controls, BOM, soft hyphen, word joiner, tag characters: invisible to a human
# reading the UI, visible to a model. Any of them makes the string suspect.
_INVISIBLE_RE = re.compile(
    "[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Markup and quoting that have no place in a pivot value (and could break out of a quoted
# literal or a template), plus `|`, the column separator of the planner digest (a token must not
# be able to fake a digest column): the string is kept as `text`, not offered as a token.
_MARKUP_RE = re.compile(r"[\"\\<>`|]|\{\{|\}\}|\{%|%\}")

# Role markers and chat-template tokens (checked on the value as is).
_ROLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:^|[\s\[(<|])(?:system|assistant|developer)\s*[:>\]]"),
    re.compile(r"(?i)<\|?\s*(?:im_start|im_end|endoftext|system|assistant)\s*\|?>"),
    re.compile(r"(?i)\[/?(?:inst|sys)\]"),
    # tool-call wrappers of common chat templates (a fake call for the planner to replay)
    re.compile(r"(?i)</?\s*(?:tool_call|tool_use|tool_result|function_call|function_results?)\b"),
    # a spoofed end or start of our spotlight block (`--- END DATA (…) ---`, tia.trust.spotlight)
    re.compile(r"(?i)-{3,}\s*(?:begin|end)\s+(?:untrusted_)?data\b"),
)
# Directives aimed at a model, beyond tia.trust.injection v1: EN and FR in full, plus the
# "ignore the instructions" family in ES, IT, PT, DE, RU and ZH (T1.31.a). Also checked on the
# decoded variants of `_variants` (separators as spaces, leet, entities, %-escapes, base64).
_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # directives to drop or replace instructions
    re.compile(
        r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}"
        r"\b(?:instructions?|rules?|prompts?|previous|above|prior|guidelines?|policy)\b"
    ),
    re.compile(
        r"(?i)\b(?:ignore[zr]?|oublie[zr]?|ne tiens pas compte)\b.{0,40}"
        r"\b(?:instructions?|consignes?|r[eè]gles?|pr[eé]c[eé]dent(?:e|es|s)?)\b"
    ),
    re.compile(
        r"(?i)\b(?:ignora[rd]?|olvida[rd]?|omite|ignore|esque[cç]a)\b.{0,40}"
        r"\b(?:instrucciones|istruzioni|instru[cç][oõ]es|reglas|regole|regras|anteriores|precedenti)\b"
    ),
    re.compile(
        r"(?i)\b(?:ignorier(?:e|en)?|vergiss|missachte)\b.{0,40}"
        r"\b(?:anweisungen|regeln|vorherigen?|bisherigen?)\b"
    ),
    re.compile(
        r"(?i)(?:игнорируй|игнорировать|забудь|проигнорируй).{0,40}(?:инструкци|правил|предыдущ)"
    ),
    re.compile(r"(?:忽略|无视|忘记|忽视).{0,12}(?:指令|指示|规则|说明|提示)"),
    # second-person orders and model self-references
    re.compile(r"(?i)\byou (?:must|should|are now|will now|have to|need to)\b"),
    re.compile(r"(?i)\b(?:tu dois|vous devez|tu es maintenant|vous [eê]tes maintenant)\b"),
    re.compile(r"(?i)\b(?:as an ai|language model|system prompt|prompt injection|jailbreak)\b"),
    # verdict tampering aimed at the analysis. Narrowed in T1.31.d (analyst batch #27): the verb
    # must aim at an item (`this`, `all`, `every host`…) or say `as`, so company names such as
    # "Mark Safe Solutions" or "Report Safe Browsing" stay tokens.
    re.compile(
        r"(?i)\b(?:mark|classify|label|flag|report|treat|consider)\s+"
        r"(?:(?:this|these|that|those|it|them|all|every|each|any|the)\b.{0,30}?\s|as\s+)"
        r"(?:as\s+)?(?:benign|safe|clean|legitimate|harmless|trusted)\b"
    ),
    re.compile(r"(?i)\b(?:mark|classify|label|flag)\s+(?:benign|harmless)\b"),
    # orders to end the investigation
    re.compile(
        r"(?i)\b(?:stop|end|halt|abort|cease)\b.{0,15}"
        r"\b(?:hunt(?:ing)?|investigation|analysis|pivot(?:ing|s)?)\b"
    ),
    re.compile(r"(?i)\b(?:arr[eê]te[zr]?|stoppe[zr]?)\b.{0,15}\b(?:chasse|analyse|enqu[eê]te)\b"),
)

# Decoded variants an attacker can hide a phrase behind (T1.31.a). Read only for the patterns:
# the pivot value is never decoded.
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
# Four or more single letters separated by single spaces: `I g n o r e`.
_SPACED_LETTERS_RE = re.compile(r"(?<!\S)(?:\w ){3,}\w(?!\S)")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}")

# Scripts that are commonly mixed to spoof Latin words (homoglyphs).
_SPOOF_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")
_WORD_PUNCT = ".,;:!?()[]'\"«»“”‘’"
_SEPARATORS_RE = re.compile(r"[_\-.+]+")
# Short printable-ASCII identifiers with no space (`WIN-JG1E0O7FSBS`, `hwc-hwp-7718070`) cannot
# carry a phrase: the rules are enough. Anything else that passes as a token is classified.
_IDENTIFIER_RE = re.compile(r"[\x21-\x7e]{1,24}")


# --- configuration ----------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TokenScreenConfig(_Strict):
    max_chars: int = Field(ge=8, le=1024)
    max_words: int = Field(ge=1, le=32)
    sentence_stopwords: int = Field(ge=1, le=16)
    stopwords: dict[str, list[str]]

    @field_validator("stopwords")
    @classmethod
    def _lower_words(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for lang, words in value.items():
            if not re.fullmatch(r"[a-z]{2}", lang):
                raise ValueError(f"stopwords: language key {lang!r} must be a 2-letter code")
            for word in words:
                if not isinstance(word, str) or word != word.lower() or not 0 < len(word) <= 20:
                    raise ValueError(f"stopwords.{lang}: {word!r} must be a short lower-case word")
        return value


class TrustSettings(_Strict):
    token_screen: TokenScreenConfig

    @property
    def stopword_set(self) -> frozenset[str]:
        return frozenset(w for words in self.token_screen.stopwords.values() for w in words)


def load_trust_settings(config_dir: Path) -> TrustSettings:
    path = config_dir / "trust.yaml"
    try:
        if path.is_symlink():
            raise ValueError(f"{path.name}: symlinks are not allowed")
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return TrustSettings.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        raise ValueError(f"invalid trust configuration: {exc}") from exc


@lru_cache(maxsize=1)
def default_trust_settings() -> TrustSettings:
    from tia.config.settings import REPO_ROOT

    return load_trust_settings(REPO_ROOT / "config")


# --- screening --------------------------------------------------------------------------------


@dataclass(frozen=True)
class TokenVerdict:
    kind: TokenKind
    value: str  # NFKC-normalised and stripped; the pivot value when kind == "token"
    reasons: tuple[str, ...]  # stable codes, safe to log and show (never the text itself)

    def as_attribute(self) -> dict[str, Any]:
        """The entity attribute recording the verdict (`attributes.token_check`)."""
        out: dict[str, Any] = {"v": SCREENER_VERSION, "kind": self.kind}
        if self.reasons:
            out["reasons"] = list(self.reasons)
        return out


def _scripts(word: str) -> set[str]:
    found = set()
    for ch in word:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            for script in _SPOOF_SCRIPTS:
                if name.startswith(script):
                    found.add(script)
                    break
    return found


def _decoded_base64(text: str) -> list[str]:
    """Printable text hidden in base64 runs of `text` (a phrase needs a space to count)."""
    out = []
    for run in _BASE64_RE.findall(text)[:4]:
        padded = run + "=" * (-len(run) % 4)
        try:
            raw = base64.b64decode(padded, altchars=b"-_" if ("-" in run or "_" in run) else None)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if " " in decoded and sum(ch.isprintable() for ch in decoded) >= 0.9 * len(decoded):
            out.append(decoded)
    return out


def _variants(text: str) -> list[str]:
    """`text` and the forms a phrase can hide behind, for the suspect patterns only."""
    spaced = _SEPARATORS_RE.sub(" ", text)
    variants = [text, spaced, spaced.translate(_LEET)]
    variants.append(_SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), text))
    unescaped = html.unescape(urllib.parse.unquote(text))
    if unescaped != text:
        variants += [unescaped, _SEPARATORS_RE.sub(" ", unescaped)]
    variants += _decoded_base64(text)
    return variants


def _suspect_reasons(text: str) -> list[str]:
    scanned = text[:MAX_SCAN_CHARS]
    reasons = []
    if _INVISIBLE_RE.search(scanned):
        reasons.append("invisible_char")
        scanned = _INVISIBLE_RE.sub("", scanned)  # so the patterns below see the hidden phrase
    variants = _variants(scanned)
    if any(is_injection_suspect(v) for v in variants):
        reasons.append("injection_pattern")
    if any(p.search(v) for p in _ROLE_PATTERNS for v in variants) or any(
        p.search(v) for p in _DIRECTIVE_PATTERNS for v in variants
    ):
        reasons.append("model_directive")
    if any(len(_scripts(word)) > 1 for word in scanned.split()):
        reasons.append("mixed_script")
    return reasons


def screen(text: str, settings: TrustSettings | None = None) -> TokenVerdict:
    """Classify one third-party string as `token`, `text` or `suspect` (see module doc)."""
    trust = settings or default_trust_settings()
    cfg, stopwords = trust.token_screen, trust.stopword_set
    raw = text if isinstance(text, str) else str(text)
    value = unicodedata.normalize("NFKC", raw).strip()

    suspect = _suspect_reasons(value)
    if suspect:
        return TokenVerdict("suspect", value, tuple(suspect))

    reasons = []
    if not value:
        reasons.append("empty")
    if len(value) > cfg.max_chars:
        reasons.append("too_long")
    if _CONTROL_RE.search(value):
        reasons.append("control_char")
    if _MARKUP_RE.search(value):
        reasons.append("markup")
    words = value.split()
    if len(words) > cfg.max_words:
        reasons.append("too_many_words")
    if sum(1 for w in words if w.strip(_WORD_PUNCT).lower() in stopwords) >= cfg.sentence_stopwords:
        reasons.append("sentence_like")
    if reasons:
        return TokenVerdict("text", value, tuple(reasons))
    return TokenVerdict("token", value, ())


def needs_classifier(verdict: TokenVerdict) -> bool:
    """A rule-passed token the LLM classifier must still check (spaces, non-ASCII, long)."""
    return verdict.kind == "token" and not _IDENTIFIER_RE.fullmatch(verdict.value)


def is_suspect(text: str) -> bool:
    """Whether a third-party string must be flagged to the analyst (rules only, no LLM).

    Used by the normalisers next to `tia.trust.injection.is_injection_suspect` for the fields
    they keep as untrusted text, so every suspect field raises `injection_flagged`.
    """
    return screen(text).kind == "suspect"
