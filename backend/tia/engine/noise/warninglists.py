"""MISP warning lists: is this value an indicator at all? (T1.46, ADR-0014).

The MISP project publishes lists of values that are not indicators however often reports name
them: public DNS resolvers, CRL/OCSP hosts, hashes of empty files, security vendors' blogs…
https://github.com/MISP/misp-warninglists (CC0-1.0, README "License", read 2026-11-28).

The lists the analyst selected in `config/noise/warninglists.yaml` (ANALYST TUNING) are read
live from GitHub by `tia.engine.noise.warninglist_feed` (T1.47: no copy in the repository). No
case value ever leaves the machine: TIA downloads the lists, it never asks anyone about an IOC.
This module only parses and matches; it does no I/O.

Matching follows the MISP reference implementation, PyMISPWarningLists `WarningList._slow_search`
(https://github.com/MISP/PyMISPWarningLists/blob/main/pymispwarninglists/api.py, read
2026-11-28) and the README's "type of warning list":
- `string`: exact match (case-insensitive here: every TIA type it applies to is);
- `hostname`: the value, or a URL's host, equals an entry or ends with `.` + entry;
- `cidr`: the IP address is inside an entry's network;
- `substring`: an entry occurs in the value. Can hit in the middle of a name, so code keeps it
  to `warn` whatever the configuration says;
- `regex`: not supported (a third-party pattern run on case data is a ReDoS risk).
`matching_attributes` (MISP attribute types) restrict a list to the TIA entity types below; a
list without them applies to every type, as in MISP.

Effects (ADR-0014): `block` tags the entity `noise:warninglist` (every pivot blocked, the entity
kept and flagged); `warn` only puts a warning on the seed. The analyst may lift a block on one
entity (`OVERRIDE_KEY`, written only by `tia.cases.service`); a source can never set it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.graph.vocabulary import EntityType

REPOSITORY = "MISP/misp-warninglists"
LICENCE = "CC0-1.0"
CONFIG_FILE = "warninglists.yaml"
WARNINGLIST_CATEGORY = "warninglist"
OVERRIDE_KEY = "warninglist_override"
SEED_HITS_KEY = "warninglists"

SUPPORTED_TYPES = frozenset({"string", "substring", "hostname", "cidr"})
MISP_CATEGORIES = frozenset({"false_positive", "known"})
MAX_ENTRIES = 200_000
MAX_ENTRY_CHARS = 2048
MAX_NAME_CHARS = 200
# A shorter substring hits almost anything ("io", "com").
MIN_SUBSTRING_CHARS = 4
MAX_SUBSTRING_ENTRIES = 20_000
MAX_OVERRIDE_REASON_CHARS = 500
MATCH_CACHE_SIZE = 50_000

# MISP list directory names: lower case, digits, `.`, `_`, `-`, and capitals (`mozilla-CA`).
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")

Effect = Literal["block", "warn"]
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_IP = frozenset({EntityType.IPV4.value, EntityType.IPV6.value})
_NAME = frozenset({EntityType.DOMAIN.value, EntityType.NAMESERVER.value})
_URL = frozenset({EntityType.URL.value})
_HASH = frozenset({EntityType.FILE_HASH.value})
_CERT = frozenset({EntityType.X509_CERTIFICATE.value})
_EMAIL = frozenset({EntityType.EMAIL.value})

# MISP attribute types (https://www.misp-project.org/datamodels/#types, read 2026-11-28) that
# name a TIA entity type. Types TIA does not model (filename, port, regkey…) select nothing.
MISP_ATTRIBUTE_TYPES: dict[str, frozenset[str]] = {
    "ip-src": _IP,
    "ip-dst": _IP,
    "ip-src|port": _IP,
    "ip-dst|port": _IP,
    "domain|ip": _IP | _NAME,
    "domain": _NAME,
    "hostname": _NAME,
    "url": _URL,
    "uri": _URL,
    "link": _URL,
    "md5": _HASH,
    "sha1": _HASH,
    "sha224": _HASH,
    "sha256": _HASH,
    "sha384": _HASH,
    "sha512": _HASH,
    "filename|md5": _HASH,
    "filename|sha1": _HASH,
    "filename|sha224": _HASH,
    "filename|sha256": _HASH,
    "filename|sha384": _HASH,
    "filename|sha512": _HASH,
    "x509-fingerprint-md5": _CERT,
    "x509-fingerprint-sha1": _CERT,
    "x509-fingerprint-sha256": _CERT,
    "email": _EMAIL,
    "email-src": _EMAIL,
    "email-dst": _EMAIL,
    "target-email": _EMAIL,
    "whois-registrant-email": _EMAIL,
    "dns-soa-email": _EMAIL,
}
ALL_TYPES = _IP | _NAME | _URL | _HASH | _CERT | _EMAIL


class WarningListError(ValueError):
    """A list that cannot be used (bad JSON, unsupported type, too large…)."""


# --- configuration (config/noise/warninglists.yaml, ANALYST TUNING) ---------------------------


class ListChoice(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    effect: Effect
    # A `warn` list may still block a few of its own entries (llm-council arbitration
    # 2026-11-28): the big anycast resolvers of `public-dns-v4`, never the residential open
    # resolvers that a compromised-router botnet is made of. Each one must be an entry of the
    # list (citable source); one that no longer is is ignored.
    block_only: tuple[str, ...] = Field(default=(), max_length=100)


class WarningListConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    repository: Literal["MISP/misp-warninglists"] = "MISP/misp-warninglists"
    # Branch, tag or commit the feed resolves to one commit SHA at each check.
    ref: str = Field(default="main", pattern=REF_RE.pattern)
    lists: dict[str, ListChoice] = Field(default_factory=dict)

    def model_post_init(self, _context: Any) -> None:
        bad = sorted(slug for slug in self.lists if not SLUG_RE.match(slug) or ".." in slug)
        if bad:
            raise ValueError(f"invalid list names: {bad}")
        if ".." in self.ref:
            raise ValueError("invalid ref")


def load_config(config_dir: Path) -> WarningListConfig:
    path = config_dir / CONFIG_FILE
    if not path.exists():
        return WarningListConfig()
    try:
        return WarningListConfig.model_validate(
            yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        )
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        raise ValueError(f"invalid {CONFIG_FILE}: {exc}") from exc


# --- one list -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class WarningList:
    slug: str
    name: str
    type: str
    misp_category: str
    entity_types: frozenset[str]
    entries: tuple[str, ...]
    version: int | None
    commit: str
    dropped: int = 0

    def effective(self, effect: Effect) -> Effect:
        """A substring list never blocks: it can hit in the middle of an unrelated name."""
        return "warn" if self.type == "substring" else effect


@dataclass(frozen=True)
class WarningHit:
    list: str
    name: str
    effect: Effect
    misp_category: str
    # Why a block became a warning (a guard of the noise filter), else "".
    note: str = ""
    # Blocked through `block_only`: chosen entry by entry, so no guard downgrades it.
    pinned: bool = False

    def as_dict(self) -> dict[str, str]:
        out = {
            "list": self.list,
            "name": self.name,
            "effect": self.effect,
            "misp_category": self.misp_category,
        }
        if self.note:
            out["note"] = self.note
        return out


def clean_text(value: object, limit: int = MAX_NAME_CHARS) -> str | None:
    """Third-party text kept for display: NFKC, no control or format character, clipped."""
    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFKC", value).strip()
    if not text or any(unicodedata.category(c)[0] == "C" for c in text):
        return None
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _entity_types(raw: object) -> frozenset[str]:
    if raw is None:
        return ALL_TYPES
    if not isinstance(raw, list) or not all(isinstance(a, str) for a in raw):
        raise WarningListError("matching_attributes must be a list of strings")
    out: set[str] = set()
    for attribute in raw:
        out |= MISP_ATTRIBUTE_TYPES.get(attribute, frozenset())
    return frozenset(out)


# Documentation names and ranges (RFC 2606, RFC 6761 §6.2, RFC 5737, RFC 3849) are never a
# public service, and TIA's eval worlds and tests use them: an entry that falls on one is dropped
# (`public-dns-hostname` lists `example.com` at commit 922dbb3e, found 2026-11-28).
DOCUMENTATION_NAMES = frozenset({"example.com", "example.net", "example.org"})
DOCUMENTATION_TLDS = frozenset({"example", "test", "invalid"})
DOCUMENTATION_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def is_documentation_name(name: str) -> bool:
    labels = name.strip(".").split(".")
    return labels[-1] in DOCUMENTATION_TLDS or any(
        ".".join(labels[i:]) in DOCUMENTATION_NAMES for i in range(len(labels))
    )


def _normalise(entry: str, kind: str) -> str | None:
    """One entry in the form `match` compares, or None when it cannot be one."""
    if len(entry) > MAX_ENTRY_CHARS or any(unicodedata.category(c)[0] == "C" for c in entry):
        return None
    text = entry.strip()
    if not text:
        return None
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None
        if any(net.version == doc.version and net.overlaps(doc) for doc in DOCUMENTATION_NETS):
            return None
        return net.compressed
    text = text.casefold()
    if kind == "hostname":
        # PyMISPWarningLists strips a leading dot (`.example.com` = the zone and below).
        text = text.strip(".")
        if not text or " " in text or is_documentation_name(text):
            return None
        return text
    if kind == "substring" and len(text) < MIN_SUBSTRING_CHARS:
        return None
    if kind == "string" and "." in text and is_documentation_name(text):
        return None
    return text


def parse_misp_list(raw: bytes, *, slug: str, commit: str) -> WarningList:
    """A MISP `list.json` (schema: https://github.com/MISP/misp-warninglists/blob/main/schema.json,
    read 2026-11-28) -> WarningList. Entries that cannot match are dropped and counted."""
    if not SLUG_RE.match(slug):
        raise WarningListError("invalid list name")
    if not COMMIT_RE.match(commit):
        raise WarningListError("invalid commit")
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WarningListError(f"{slug}: not JSON") from exc
    if not isinstance(data, dict):
        raise WarningListError(f"{slug}: not a JSON object")
    kind = data.get("type", "string")
    if kind == "regex":
        raise WarningListError(f"{slug}: regex lists are not supported (ReDoS)")
    if kind not in SUPPORTED_TYPES:
        raise WarningListError(f"{slug}: unknown list type")
    category = data.get("category", "false_positive")
    if category not in MISP_CATEGORIES:
        raise WarningListError(f"{slug}: unknown category")
    name = clean_text(data.get("name"))
    if name is None:
        raise WarningListError(f"{slug}: missing or unsafe name")
    items = data.get("list")
    if not isinstance(items, list) or not items:
        raise WarningListError(f"{slug}: empty list")
    if len(items) > MAX_ENTRIES or (kind == "substring" and len(items) > MAX_SUBSTRING_ENTRIES):
        raise WarningListError(f"{slug}: too many entries ({len(items)})")
    version = data.get("version")
    entries: set[str] = set()
    dropped = 0
    for item in items:
        value = _normalise(item, kind) if isinstance(item, str) else None
        if value is None:
            dropped += 1
        else:
            entries.add(value)
    if not entries:
        raise WarningListError(f"{slug}: no usable entry")
    return WarningList(
        slug=slug,
        name=name,
        type=kind,
        misp_category=category,
        entity_types=_entity_types(data.get("matching_attributes")),
        entries=tuple(sorted(entries)),
        version=version if isinstance(version, int) and not isinstance(version, bool) else None,
        commit=commit,
        dropped=dropped,
    )


# --- matching -----------------------------------------------------------------------------------


@dataclass
class WarningLists:
    """The selected lists, indexed for exact, suffix and CIDR lookups."""

    lists: dict[str, tuple[WarningList, Effect]] = field(default_factory=dict)
    # slug -> the entries that block although the list only warns (normalised, on the list).
    block_only: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._cache: dict[tuple[str, str], tuple[WarningHit, ...]] = {}
        self._pinned: dict[str, tuple[str, ...]] = {}
        for slug, entries in self.block_only.items():
            if slug not in self.lists:
                continue
            wl = self.lists[slug][0]
            on_list = set(wl.entries)
            kept = [e for e in (_normalise(x, wl.type) for x in entries) if e and e in on_list]
            if kept:
                self._pinned[slug] = tuple(kept)
        self._strings: dict[str, list[str]] = {}
        self._hosts: dict[str, list[str]] = {}
        self._nets: dict[tuple[int, int], dict[int, list[str]]] = {}
        self._substrings: list[tuple[str, tuple[str, ...]]] = []
        for slug, (wl, _) in self.lists.items():
            if wl.type == "cidr":
                for entry in wl.entries:
                    try:
                        net = ipaddress.ip_network(entry, strict=False)
                    except ValueError:
                        continue
                    bucket = self._nets.setdefault((net.version, net.prefixlen), {})
                    bucket.setdefault(int(net.network_address), []).append(slug)
            elif wl.type == "substring":
                self._substrings.append((slug, wl.entries))
            else:
                index = self._hosts if wl.type == "hostname" else self._strings
                for entry in wl.entries:
                    index.setdefault(entry, []).append(slug)

    def __len__(self) -> int:
        return len(self.lists)

    def _cidr(self, value: str) -> list[str]:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return []
        bits, number = ip.max_prefixlen, int(ip)
        found: list[str] = []
        for (version, length), bucket in self._nets.items():
            if version == ip.version:
                masked = number >> (bits - length) << (bits - length) if length else 0
                found += bucket.get(masked, [])
        return found

    def _hostname(self, host: str) -> list[str]:
        labels = host.strip(".").split(".")
        found: list[str] = []
        for i in range(len(labels)):
            found += self._hosts.get(".".join(labels[i:]), [])
        return found

    def match(self, entity_type: str, value: str) -> list[WarningHit]:
        """Every selected list the value is on, for its entity type (deduplicated)."""
        text = str(value).strip().casefold()
        if not text or len(text) > MAX_ENTRY_CHARS:
            return []
        # The digest asks for every (entity, transform) pair: cache the answer per value.
        key = (entity_type, text)
        cached = self._cache.get(key)
        if cached is not None:
            return list(cached)
        candidates: list[str] = []
        if entity_type in _IP:
            candidates += self._cidr(text)
        host = text
        if entity_type in _URL:
            try:
                host = (urlsplit(text).hostname or "").casefold()
            except ValueError:
                host = ""
        if entity_type in _NAME | _URL and host:
            candidates += self._hostname(host)
        candidates += self._strings.get(text, [])
        for slug, entries in self._substrings:
            # Type first: a substring scan is linear (e-mail domain lists hold ~10,000 entries).
            if entity_type in self.lists[slug][0].entity_types and any(e in text for e in entries):
                candidates.append(slug)
        hits: list[WarningHit] = []
        seen: set[str] = set()
        for slug in candidates:
            if slug in seen:
                continue
            wl, effect = self.lists[slug]
            if entity_type not in wl.entity_types:
                continue
            seen.add(slug)
            pinned = effect == "warn" and self._pinned_hit(slug, wl.type, text, host)
            if pinned:
                effect = "block"
            hits.append(
                WarningHit(slug, wl.name, wl.effective(effect), wl.misp_category, pinned=pinned)
            )
        result = tuple(sorted(hits, key=lambda h: (h.effect != "block", h.list)))
        if len(self._cache) >= MATCH_CACHE_SIZE:
            self._cache.clear()
        self._cache[key] = result
        return list(result)

    def _pinned_hit(self, slug: str, kind: str, text: str, host: str) -> bool:
        """Whether the value is one of the entries this `warn` list still blocks."""
        pinned = self._pinned.get(slug)
        if not pinned:
            return False
        if kind == "cidr":
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                return False
            return any(
                ip.version == net.version and ip in net
                for net in (ipaddress.ip_network(p, strict=False) for p in pinned)
            )
        if kind == "hostname":
            return any(host == p or host.endswith("." + p) for p in pinned)
        return text in pinned


class WarningListSource(Protocol):
    """What the noise filter matches against: fixed `WarningLists` (tests, eval) or the live
    `WarningListFeed`."""

    def match(self, entity_type: str, value: str) -> list[WarningHit]: ...

    def __len__(self) -> int: ...


# --- the analyst's lift (written by tia.cases.service only) ------------------------------------


def lifted(attrs: Mapping[str, Any]) -> bool:
    """Whether the analyst lifted the warning-list block on this entity."""
    override = attrs.get(OVERRIDE_KEY)
    return (
        isinstance(override, Mapping)
        and isinstance(override.get("reason"), str)
        and bool(override.get("reason"))
    )


def strip_override(entities: Iterable[dict[str, Any]]) -> None:
    """A source's output never carries the analyst's lift (defence in depth, ADR-0014)."""
    for entity in entities:
        attrs = entity.get("attributes")
        if isinstance(attrs, dict):
            attrs.pop(OVERRIDE_KEY, None)
