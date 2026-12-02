"""Evidence-citation validator (spec §6.5, §9.2 rule 6): LLM text is checked, never trusted.

Errors reject the assessment:
- a malformed citation, or one citing an evidence id that is not in the pack;
- a sentence that names a case entity without citing it (or a cited link that touches it);
- an indicator that is not in the evidence: the model invented or imported it. IPv4, IPv6,
  domains (IDN and `xn--` included; a parent of a case domain is not "known"), e-mail
  addresses, URLs with a path, MD5/SHA-1/SHA-256/SHA-512, JARM and a favicon's mmh3
  (code review F-006);
- a summary or narrative with no citation at all, and a summary sentence without one
  (`config/assessment.yaml`: `citation_per_sentence`, hedges allowed);
- an attribution (a named actor or malware family, an actor code, "attributed to X") that cites
  no evidence able to carry it (`attribution_types`: an OpenCTI object);
- a confidence argued without a cited reason, and one argued `confidence_shift.levels` away
  from the computed one with fewer than `min_citations` distinct ids or no decisive one (F-020);
- a next step that names an active action (`active_step_terms`: spec §9 OPSEC, F-020).

Warnings are shown to the analyst but do not reject: likelihood terms from ICD 203 row 2 mixed
with row 1, percentages (house style: terms only), no likelihood term at all, a summary term
that differs from the `likelihood` field, uncited narrative sentences.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.assessment.evidence import EvidencePack
from tia.cases.iocs import refang
from tia.reports.safety import FILE_SUFFIXES

LEVELS = ("low", "moderate", "high")
# ICD 203 row 1 (house style, skills/intel-writing).
LIKELIHOOD_TERMS = (
    "almost no chance",
    "very unlikely",
    "unlikely",
    "roughly even chance",
    "likely",
    "very likely",
    "almost certain",
)
_ROW2 = re.compile(
    r"\b(remote(?:ly)? (?:possible|chance)|highly improbable|improbabl[ey]|roughly even odds|"
    r"highly probable|probabl[ey]|nearly certain)\b",
    re.IGNORECASE,
)
_ROW1 = re.compile(r"\b(" + "|".join(LIKELIHOOD_TERMS) + r")(?:ly)?\b", re.IGNORECASE)
_PERCENT = re.compile(r"\d\s?%")
_BARE_ID = re.compile(r"(?<![\w\[])E:\s?\d{1,4}(?!\d)")

_CITE_GROUP = re.compile(r"\[E:\s*\d{1,4}(?:\s*[,;]\s*E:\s*\d{1,4})*\]")
_CITE_ID = re.compile(r"E:\s*(\d{1,4})")
# Bounded, but long enough for a group of ~30 ids: a 40-character window cut the valid
# "[E:16, E:23, E:43, E:45, E:47, E:52, E:53, E:56]" and rejected it (real case 2026-11-14).
_BRACKET_E = re.compile(r"\[\s*E\b[^\]\[]{0,300}\]?")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|:)?(?![\w:])", re.I)
# SHA-512, SHA-256, JARM (62 hex), SHA-1, MD5: longest first.
_HASH = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{62}|[0-9a-fA-F]{40}"
    r"|[0-9a-fA-F]{32})(?![0-9a-fA-F])"
)
_DOMAIN = re.compile(
    r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59}))"
    r"(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
# A domain with a non-ASCII label ("пример.рф"): compared in its IDNA form too.
_IDN = re.compile(r"(?<![\w.@-])((?:[\w-]{1,63}\.)+[^\W\d_]{2,24})(?![\w-]|\.\w)")
_EMAIL = re.compile(
    r"(?<![\w.+-])([\w.+-]{1,64}@(?:[\w-]{1,63}\.)+(?:[^\W\d_]{2,24}|xn--[a-z0-9-]{1,59}))(?![\w-])",
    re.IGNORECASE,
)
_URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\[\]<>\"'`]+", re.IGNORECASE)
_FAVICON = re.compile(r"\bfavicon\b[^.\d\[]{0,30}?(-?\d{5,11})\b", re.IGNORECASE)
_ACTOR_CODE = re.compile(r"\b(?:APT|TA|UNC|FIN|DEV-|Storm-)\s?-?\d{1,4}\b")
# "attributed to Lazarus", "attribution to Gamaredon": a capitalised name after the verb.
_ATTRIBUTED = re.compile(r"\battribut\w*\s+(?:to\s+)?(?:the\s+)?([A-Z][\w-]+(?:\s[A-Z][\w-]+)?)")
# Capitalised words after "attributed to" that name no actor.
_NOT_ACTORS = frozenset({"Shodan", "Censys", "Moderate", "High", "Low", "Cluster", "This", "A"})

CONFIG_FILE = "assessment.yaml"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _CitationRule(_Strict):
    error: list[str] = Field(default_factory=list)
    warn: list[str] = Field(default_factory=list)


class _ShiftRule(_Strict):
    levels: int = Field(ge=1, le=2)
    min_citations: int = Field(ge=1, le=10)


class ValidatorRules(_Strict):
    """`config/assessment.yaml` (ANALYST TUNING, HR-14)."""

    citation_per_sentence: _CitationRule
    uncited_hedges: list[str] = Field(max_length=50)
    named_actors: list[str] = Field(max_length=500)
    attribution_types: list[str] = Field(max_length=10)
    active_step_terms: list[str] = Field(max_length=200)
    confidence_shift: _ShiftRule

    def hedge(self, sentence: str) -> bool:
        return any(re.match(p, sentence.strip(), re.IGNORECASE) for p in self.uncited_hedges)

    def actor_in(self, sentence: str) -> str | None:
        for name in self.named_actors:
            if re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", sentence, re.IGNORECASE):
                return name
        code = _ACTOR_CODE.search(sentence)
        if code:
            return code.group(0)
        for match in _ATTRIBUTED.finditer(sentence):
            if match.group(1).split()[0] not in _NOT_ACTORS:
                return match.group(1)
        return None

    def active_term(self, step: str) -> str | None:
        for term in self.active_step_terms:
            if re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", step, re.IGNORECASE):
                return term
        return None


def load_validator_rules(config_dir: Path) -> ValidatorRules:
    path = config_dir / CONFIG_FILE
    try:
        if path.is_symlink():
            raise ValueError(f"{path.name}: symlinks are not allowed")
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rules = ValidatorRules.model_validate(raw)
        for pattern in rules.uncited_hedges:
            re.compile(pattern)
    except (OSError, yaml.YAMLError, ValidationError, ValueError, re.error) as exc:
        raise ValueError(f"invalid assessment configuration: {exc}") from exc
    return rules


@lru_cache(maxsize=1)
def default_validator_rules() -> ValidatorRules:
    from tia.config.settings import REPO_ROOT

    return load_validator_rules(REPO_ROOT / "config")


# Names of sources and file names the model may legitimately write.
_ALLOWED_HOSTS = frozenset(
    {
        "crt.sh",
        "shodan.io",
        "censys.io",
        "censys.com",
        "virustotal.com",
        "urlscan.io",
        "ripe.net",
        "stat.ripe.net",
        "validin.com",
        "securitytrails.com",
    }
)
MAX_TEXT_CHARS = 8000


_JUDGED_ID = re.compile(r"E:(\d{1,4})")


@dataclass
class Validation:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    cited: set[int] = field(default_factory=set)

    @property
    def ok(self) -> bool:
        return not self.errors


def _sentences(text: str) -> list[str]:
    """Split into sentences; a citation group standing alone joins the sentence before it."""
    out: list[str] = []
    for part in _SENTENCE.split(text):
        part = part.strip()
        if not part:
            continue
        if out and not _CITE_GROUP.sub("", part).strip(" .,;"):
            out[-1] = f"{out[-1]} {part}"
        else:
            out.append(part)
    return out


def _cited_ids(text: str) -> list[int]:
    return [int(i) for group in _CITE_GROUP.findall(text) for i in _CITE_ID.findall(group)]


def _mentions(sentence: str, values: dict[str, int]) -> list[tuple[str, int]]:
    lowered = refang(sentence).lower()
    found = []
    for value, eid in values.items():
        # Inside a longer indicator ("user@example.com", "https://example.com/a") the value is
        # part of that other entity, which the sentence has to cite instead (live, 2026-11-01).
        pattern = r"(?<![\w.@/:-])" + re.escape(value) + r"(?![\w@/-]|\.\w)"
        if re.search(pattern, lowered):
            found.append((value, eid))
    return found


def _skip_host(host: str) -> bool:
    return host in _ALLOWED_HOSTS or host.rsplit(".", 1)[-1] in FILE_SUFFIXES


def _idna(name: str) -> str:
    try:
        return name.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return name.lower()


def _indicators(text: str) -> Iterable[tuple[str, str]]:
    """(kind, indicator) for every indicator-shaped string in the text."""
    plain = refang(_CITE_GROUP.sub(" ", text))
    for match in _IPV4.findall(plain):
        try:
            ipaddress.ip_address(match)
        except ValueError:
            continue
        yield "ip", match
    for match in _IPV6.findall(plain):
        try:
            yield "ip", ipaddress.IPv6Address(match).compressed
        except ValueError:
            continue
    yield from (("hash", h.lower()) for h in _HASH.findall(plain))
    yield from (("mmh3", m) for m in _FAVICON.findall(plain))
    for email in _EMAIL.findall(plain):
        yield "email", email.lower()
    for raw_url in _URL.findall(plain):
        url = raw_url.rstrip(".,;:!?)")
        try:
            path = urlsplit(url).path
        except ValueError:
            continue
        if path not in ("", "/"):  # the host alone is checked as a domain or an IP
            yield "url", url.lower()
    for domain in _DOMAIN.findall(plain):
        lowered = domain.lower()
        if not _skip_host(lowered):
            yield "domain", lowered
    for name in _IDN.findall(plain):
        if not name.isascii():
            yield "domain", name.lower()


def _known(kind: str, indicator: str, values: Iterable[str]) -> bool:
    """In the evidence, or the host part of an evidence value (a URL's host, an e-mail's
    domain). A parent of a case domain is *not* known: "example.com" is not evidence because
    "a.example.com" is (code review F-006). A hash may sit inside a longer certificate value."""
    if kind == "hash":
        pattern = re.compile(r"(?<![0-9a-f])" + re.escape(indicator) + r"(?![0-9a-f])")
    elif kind in ("email", "url", "mmh3"):
        target = indicator.rstrip("/")
        return any(value.rstrip("/") == target for value in values)
    else:
        candidates = {indicator, _idna(indicator)} if kind == "domain" else {indicator}
        pattern = re.compile(
            r"(?<![\w.:-])(?:" + "|".join(re.escape(c) for c in candidates) + r")(?![\w:-]|\.\w)"
        )
        if kind == "ip":
            for value in values:
                try:
                    if ipaddress.ip_address(value).compressed == indicator:
                        return True
                except ValueError:
                    continue
    return any(indicator == value or pattern.search(value) for value in values)


def validate_text(
    name: str,
    text: str,
    pack: EvidencePack,
    result: Validation,
    *,
    per_sentence: str | None = None,
    rules: ValidatorRules | None = None,
) -> None:
    """`per_sentence`: `error` or `warn` when every sentence must cite evidence."""
    rules = rules or default_validator_rules()
    if len(text) > MAX_TEXT_CHARS:
        result.errors.append(f"{name} is longer than {MAX_TEXT_CHARS} characters")
        return
    for bracket in _BRACKET_E.findall(text):
        if not _CITE_GROUP.fullmatch(bracket):
            result.errors.append(f"{name}: malformed citation {bracket[:30]!r}; write [E:12]")
    values = pack.mentionable()
    for eid in _cited_ids(text):
        if eid not in pack.items:
            result.errors.append(f"{name} cites E:{eid}, which is not in the evidence")
        else:
            result.cited.add(eid)
    uncited = 0
    for sentence in _sentences(text):
        cited = {i for i in _cited_ids(sentence) if i in pack.items}
        covered = set(cited)
        for eid in cited:
            covered.update(pack.items[eid].endpoints)
        for value, eid in _mentions(sentence, values):
            if eid not in covered:
                result.errors.append(
                    f"{name}: the sentence about {value} cites no evidence about it "
                    f"(cite E:{eid} or a link that touches it): {sentence[:160]!r}"
                )
        if per_sentence and not cited and not rules.hedge(sentence):
            uncited += 1
            if per_sentence == "error":
                result.errors.append(
                    f"{name}: every sentence needs [E:id]; this one cites none: {sentence[:160]!r}"
                )
        actor = rules.actor_in(sentence)
        if actor and not any(pack.items[i].entity_type in rules.attribution_types for i in cited):
            result.errors.append(
                f"{name} attributes the activity to {actor[:40]!r} without evidence that can "
                f"carry an attribution ({', '.join(rules.attribution_types)}); TIA links "
                "infrastructure, it does not attribute"
            )
    if per_sentence == "warn" and uncited:
        result.warnings.append(f"{name}: {uncited} sentence(s) cite no evidence")
    known = [e.value.lower() for e in pack.items.values() if e.value]
    for kind, indicator in dict.fromkeys(_indicators(text)):
        if not _known(kind, indicator, known):
            result.errors.append(
                f"{name} mentions {indicator[:120]}, which is not in the evidence; "
                "name only entities from the evidence"
            )
    if _ROW2.search(text):
        result.warnings.append(f"{name} uses ICD 203 row 2 terms; the house style is row 1")
    if _PERCENT.search(text):
        result.warnings.append(f"{name} gives percentages; the house style uses terms only")
    if _BARE_ID.search(_CITE_GROUP.sub(" ", text)):
        result.warnings.append(
            f"{name} names entities by their evidence id; name them by value, then cite"
        )


def validate_assessment(
    *,
    summary: str,
    narrative: str,
    justification: str,
    gaps: list[str],
    next_steps: list[str],
    argued: str,
    computed: str,
    pack: EvidencePack,
    decisive: Sequence[tuple[str, str]] = (),
    generic: Sequence[tuple[str, str]] = (),
    likelihood: str | None = None,
    rules: ValidatorRules | None = None,
    alternative: tuple[str, str] | None = None,
) -> Validation:
    """`alternative` (T2.31.k): the competing explanation and what would rule it out. Both are
    LLM text held to the narrative's rules (citations, named entities, indicators in the
    evidence); the explanation must cite the evidence it would explain, and the check that
    would rule it out is passive, like a next step."""
    rules = rules or default_validator_rules()
    result = Validation()
    if alternative is not None:
        explanation, rule_out = alternative
        if not explanation.strip():
            result.errors.append(
                "the alternative explanation is empty: give the best explanation that is not "
                "one operator (same hoster, same kit, a default), or say which evidence rules "
                "every other explanation out"
            )
        else:
            validate_text("alternative explanation", explanation, pack, result, rules=rules)
            if not _cited_ids(explanation):
                result.errors.append(
                    "the alternative explanation cites no evidence; say which evidence it "
                    "would explain, with [E:id]"
                )
        if not rule_out.strip():
            result.errors.append(
                "the alternative has no rule-out: say what observation would rule it out"
            )
        else:
            validate_text("alternative rule-out", rule_out, pack, result, rules=rules)
            term = rules.active_term(rule_out)
            if term:
                result.errors.append(
                    f"the alternative's rule-out recommends an active action ({term}); checks "
                    "are passive (third-party data only)"
                )
    # ADR-0007: the traits the LLM judges decisive or generic must be evidence it was shown.
    seen: dict[int, str] = {}
    for label, items in (("decisive", decisive), ("generic", generic)):
        for i, (ref, why) in enumerate(items, start=1):
            match = _JUDGED_ID.fullmatch(ref.strip())
            eid = int(match.group(1)) if match else None
            if eid is None or eid not in pack.items:
                result.errors.append(f"{label} item {i} names {ref[:20]!r}, not an evidence id")
                continue
            if seen.get(eid, label) != label:
                result.errors.append(f"E:{eid} is listed both as decisive and as generic")
            seen[eid] = label
            result.cited.add(eid)
            validate_text(f"{label} item {i}", why, pack, result, rules=rules)
    if not decisive:
        result.warnings.append(
            "no decisive trait named: say what ties the cluster, or why nothing does"
        )
    sentence_rule = rules.citation_per_sentence
    for name, text in (("summary", summary), ("narrative", narrative)):
        mode = (
            "error"
            if name in sentence_rule.error
            else "warn"
            if name in sentence_rule.warn
            else None
        )
        validate_text(name, text, pack, result, per_sentence=mode, rules=rules)
    validate_text("confidence justification", justification, pack, result, rules=rules)
    for i, gap in enumerate(gaps, start=1):
        validate_text(f"gap {i}", gap, pack, result, rules=rules)
    for i, step in enumerate(next_steps, start=1):
        validate_text(f"next step {i}", step, pack, result, rules=rules)
        term = rules.active_term(step)
        if term:
            # Spec §9 OPSEC: TIA hunts passively; a report never recommends touching the target.
            result.errors.append(
                f"next step {i} recommends an active action ({term}); next steps are passive "
                "(third-party data only)"
            )
    for name, text in (("summary", summary), ("narrative", narrative)):
        if not _cited_ids(text):
            result.errors.append(f"the {name} cites no evidence; every claim needs [E:id]")
    if argued not in LEVELS:
        result.errors.append(f"unknown confidence level {argued!r}")
    elif argued != computed and not _cited_ids(justification):
        # ADR-0007: the computed level is indicative; any judgment stands if it cites evidence.
        result.errors.append(
            f"arguing for {argued} instead of {computed} needs a justification citing evidence"
        )
    elif computed in LEVELS and (
        abs(LEVELS.index(argued) - LEVELS.index(computed)) >= rules.confidence_shift.levels
    ):
        # F-020: a jump across the whole scale needs more than one token citation.
        ids = {i for i in _cited_ids(justification) if i in pack.items}
        decisive_ids = {
            int(m.group(1)) for ref, _ in decisive if (m := _JUDGED_ID.fullmatch(ref.strip()))
        }
        if len(ids) < rules.confidence_shift.min_citations or not ids & decisive_ids:
            result.errors.append(
                f"arguing for {argued} instead of {computed} moves the confidence "
                f"{abs(LEVELS.index(argued) - LEVELS.index(computed))} levels: the justification "
                f"must cite at least {rules.confidence_shift.min_citations} evidence ids, one of "
                "them listed as decisive"
            )
    if not _ROW1.search(f"{summary} {narrative}"):
        result.warnings.append("no ICD 203 likelihood term in the summary or narrative")
    elif likelihood:
        terms = {_term(m) for m in _ROW1.findall(summary)}
        if terms and likelihood not in terms:
            result.warnings.append(
                f"the summary says {', '.join(sorted(terms))} but the likelihood field is "
                f"{likelihood}"
            )
    return result


def _term(match: str) -> str:
    lowered = match.lower()
    return "almost certain" if lowered.startswith("almost certain") else lowered
