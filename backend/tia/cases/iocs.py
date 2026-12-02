"""Seed IOC parsing: refang, type detection, normalisation (spec §7.1 / T1.24).

Input is pasted analyst text (reports, tickets, chats): treat it as untrusted. Only values that
pass a type validator are returned; everything else is reported back as rejected (clipped), never
interpreted. Detection is deterministic and ordered, and an explicit ``type:value`` prefix
overrides it when a value is ambiguous (e.g. a SHA-256 that is a certificate, not a file).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from tia.graph.vocabulary import EntityType
from tia.trust.facts import FactValidationError, validate_domain

MAX_INPUT_CHARS = 1_000_000
MAX_SEEDS = 5_000
MAX_REJECTED_ECHO = 200
MAX_URL_LEN = 2048
MAX_ASN = 4_294_967_295

# Types an analyst may seed explicitly with a "type:value" prefix.
SEEDABLE_TYPES = frozenset(
    {
        EntityType.DOMAIN,
        EntityType.IPV4,
        EntityType.IPV6,
        EntityType.URL,
        EntityType.EMAIL,
        EntityType.ASN,
        EntityType.NETBLOCK,
        EntityType.FILE_HASH,
        EntityType.X509_CERTIFICATE,
        EntityType.JARM,
        EntityType.FAVICON_MMH3,
    }
)

_REFANG: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhxxp(s?)\b", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\[\s*:\s*/\s*/\s*\]|\[://\]"), "://"),
    (
        re.compile(
            r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.IGNORECASE
        ),
        ".",
    ),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.IGNORECASE), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
)
_SPLIT_RE = re.compile(r"[\s,;|]+")
_STRIP_CHARS = "\"'`<>()[]{}"
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_ASN_RE = re.compile(r"^as(\d{1,10})$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@(?P<domain>[^@\s]{1,253})$")
_PREFIX_RE = re.compile(r"^(?P<type>[a-z0-9_]{2,32}):(?P<value>.+)$")
# `host:port`, the form C2 trackers publish (abuse.ch Feodo Tracker and ThreatFox give
# `ip:port`): an IPv4 address or a domain before one colon, or a bracketed IPv6 address (RFC 3986
# authority form; the token splitter already stripped its opening bracket). A bare IPv6 address
# keeps its colons and never matches.
_HOST_PORT_RE = re.compile(
    r"^(?:\[?(?P<v6>[0-9a-f:.]+)\]|(?P<host>[^:\[\]/@]+)):(?P<port>\d{1,5})$", re.IGNORECASE
)
_HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}
# File extensions that are NOT IANA TLDs (checked against tlds-alpha-by-domain.txt version
# 2026103000): "payload.exe" in a pasted report is a filename, not a domain. Real TLDs that look
# like extensions (.zip, .py, .sh, .so, .one, .mov…) are deliberately absent.
FILENAME_EXTENSIONS = frozenset(
    [
        "7z",
        "apk",
        "asp",
        "aspx",
        "bat",
        "bin",
        "cfg",
        "cmd",
        "csv",
        "dat",
        "dll",
        "dmg",
        "doc",
        "docm",
        "docx",
        "dylib",
        "elf",
        "exe",
        "gz",
        "hta",
        "htm",
        "html",
        "img",
        "ini",
        "iso",
        "jar",
        "js",
        "jse",
        "json",
        "jsp",
        "lnk",
        "log",
        "msi",
        "pdf",
        "php",
        "pkg",
        "ppt",
        "pptx",
        "ps1",
        "psm1",
        "rar",
        "rtf",
        "scr",
        "sys",
        "tar",
        "tmp",
        "txt",
        "vbe",
        "vbs",
        "vhd",
        "wsf",
        "xls",
        "xlsm",
        "xlsx",
        "xml",
    ]
)


class IOCError(ValueError):
    pass


@dataclass(frozen=True)
class SeedIOC:
    type: str
    value: str
    normalised_value: str
    attributes: dict[str, object] = field(default_factory=dict)


@dataclass
class ParseResult:
    seeds: list[SeedIOC] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)
    duplicates: int = 0
    truncated: bool = False


def refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def _clip(token: str) -> str:
    return token if len(token) <= MAX_REJECTED_ECHO else token[: MAX_REJECTED_ECHO - 1] + "…"


def _ip(value: str) -> SeedIOC:
    addr = ipaddress.ip_address(value)
    etype = EntityType.IPV4 if addr.version == 4 else EntityType.IPV6
    attrs: dict[str, object] = {}
    if not addr.is_global:
        # Private, loopback, link-local, reserved…: kept (analyst may need it) but flagged.
        attrs["non_routable"] = True
    return SeedIOC(etype.value, str(addr), str(addr), attrs)


def _url(value: str) -> SeedIOC:
    if len(value) > MAX_URL_LEN:
        raise IOCError("URL too long")
    parts = urlsplit(value)
    if parts.scheme.lower() not in {"http", "https", "ftp"} or not parts.hostname:
        raise IOCError("unsupported URL")
    host = parts.hostname
    try:
        host_norm = str(ipaddress.ip_address(host))
    except ValueError:
        host_norm = validate_domain(host)
    netloc = host_norm if ":" not in host_norm else f"[{host_norm}]"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    normalised = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    return SeedIOC(EntityType.URL.value, value, normalised, {"host": host_norm})


def _hash(value: str, etype: EntityType = EntityType.FILE_HASH) -> SeedIOC:
    lowered = value.lower()
    algo = _HASH_ALGOS.get(len(lowered))
    if not algo or not _HEX_RE.match(lowered):
        raise IOCError("not a hash")
    if etype is EntityType.X509_CERTIFICATE and algo == "md5":
        raise IOCError("certificate fingerprints are SHA-1 or SHA-256")
    return SeedIOC(etype.value, value, lowered, {"algorithm": algo})


def _typed(etype: EntityType, value: str) -> SeedIOC:
    """Parse ``value`` as an explicitly requested type."""
    lowered = value.lower()
    if etype in (EntityType.IPV4, EntityType.IPV6):
        seed = _ip(value)
        if seed.type != etype.value:
            raise IOCError(f"not an {etype.value}")
        return seed
    if etype is EntityType.DOMAIN:
        domain = validate_domain(value[2:] if value.startswith("*.") else value)
        if domain.rsplit(".", 1)[-1] in FILENAME_EXTENSIONS:
            raise IOCError("looks like a filename")
        return SeedIOC(
            etype.value, value, domain, {"wildcard": True} if value.startswith("*.") else {}
        )
    if etype is EntityType.URL:
        return _url(value)
    if etype is EntityType.EMAIL:
        match = _EMAIL_RE.match(lowered)
        if not match:
            raise IOCError("not an email")
        validate_domain(match.group("domain"))
        return SeedIOC(etype.value, value, lowered)
    if etype is EntityType.ASN:
        match = _ASN_RE.match(lowered if lowered.startswith("as") else f"as{lowered}")
        if not match or int(match.group(1)) > MAX_ASN:
            raise IOCError("not an ASN")
        asn = f"AS{int(match.group(1))}"
        return SeedIOC(etype.value, value, asn)
    if etype is EntityType.NETBLOCK:
        net = ipaddress.ip_network(value, strict=False)
        return SeedIOC(etype.value, value, str(net))
    if etype in (EntityType.FILE_HASH, EntityType.X509_CERTIFICATE):
        return _hash(value, etype)
    if etype is EntityType.JARM:
        if len(lowered) != 62 or not _HEX_RE.match(lowered):
            raise IOCError("JARM is 62 hex characters")
        return SeedIOC(etype.value, value, lowered)
    if etype is EntityType.FAVICON_MMH3:
        if not re.fullmatch(r"-?\d{1,10}", value) or not -(2**31) <= int(value) < 2**31:
            raise IOCError("favicon hash is a signed 32-bit integer")
        return SeedIOC(etype.value, value, str(int(value)))
    raise IOCError("type not seedable")


def _host_port(token: str) -> SeedIOC | None:
    """The host of a `host:port` token, with the port it was given (`port`), or None."""
    match = _HOST_PORT_RE.match(token)
    if match is None:
        return None
    port = int(match.group("port"))
    if not 0 < port <= 65_535:
        raise IOCError("port out of range")
    v6 = match.group("v6")
    if v6 is not None:
        seed = _ip(v6)
        if seed.type != EntityType.IPV6.value:
            raise IOCError("only an IPv6 address goes between brackets")
    else:
        host = match.group("host")
        try:
            seed = _ip(host)
        except ValueError:
            seed = _typed(EntityType.DOMAIN, host)
    return SeedIOC(seed.type, seed.value, seed.normalised_value, {**seed.attributes, "port": port})


def detect(token: str) -> SeedIOC:
    """Detect the type of one refanged token. Raises IOCError/ValueError when nothing fits."""
    prefixed = _PREFIX_RE.match(token)
    if prefixed and prefixed.group("type") in SEEDABLE_TYPES:
        return _typed(EntityType(prefixed.group("type")), prefixed.group("value"))
    lowered = token.lower()
    if "://" in token:
        return _url(token)
    if "@" in token:
        return _typed(EntityType.EMAIL, token)
    if "/" in token:
        return _typed(EntityType.NETBLOCK, token)
    with_port = _host_port(token)
    if with_port is not None:
        return with_port
    try:
        return _ip(token)
    except ValueError:
        pass
    if _HEX_RE.match(lowered):
        if len(lowered) == 62:
            return _typed(EntityType.JARM, token)
        return _hash(token)
    if _ASN_RE.match(lowered):
        return _typed(EntityType.ASN, token)
    return _typed(EntityType.DOMAIN, token)


def url_host_seed(seed: SeedIOC) -> SeedIOC | None:
    """The host of a URL seed as a seed of its own (T2.27), or None.

    A URL is checked only by URL transforms (urlscan); its domain or IP is what the free
    enrichment (RDAP, certificate transparency, Shodan DNS, RIPEstat) can tell anything about.
    The host was validated when the URL was parsed; it goes through `detect` again so it gets
    the same type and flags (non-routable IP) as a host pasted on its own line.
    """
    if seed.type != EntityType.URL.value:
        return None
    host = seed.attributes.get("host")
    if not isinstance(host, str) or not host:
        return None
    try:
        companion = detect(host)
    except (IOCError, FactValidationError, ValueError):
        return None
    if companion.type not in {
        EntityType.DOMAIN.value,
        EntityType.IPV4.value,
        EntityType.IPV6.value,
    }:
        return None
    return SeedIOC(
        companion.type,
        companion.value,
        companion.normalised_value,
        {**companion.attributes, "from_seed_url": True},
    )


def parse_seeds(text: str) -> ParseResult:
    if len(text) > MAX_INPUT_CHARS:
        raise IOCError(f"input exceeds {MAX_INPUT_CHARS} characters")
    result = ParseResult()
    seen: set[tuple[str, str]] = set()
    for raw in _SPLIT_RE.split(refang(text)):
        # Trailing "." ends sentences; ":" is kept because IPv6 addresses may end with "::".
        token = raw.strip(_STRIP_CHARS).rstrip(".")
        if not token:
            continue
        try:
            seed = detect(token)
        except (IOCError, FactValidationError, ValueError):
            result.rejected.append(_clip(token))
            continue
        key = (seed.type, seed.normalised_value)
        if key in seen:
            result.duplicates += 1
            continue
        if len(result.seeds) >= MAX_SEEDS:
            result.truncated = True
            break
        seen.add(key)
        result.seeds.append(seed)
    return result
