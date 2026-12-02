"""The pinned Athar release and the vocabularies of its spec (ADR-0016 §1).

Pin: tag `v0.5.0` = commit `87055a803cee13011ea54511ff115d087fe3811c` (2026-11-26), where the
spec, the public rules and the checksummed binaries agree. Everything below is read from
`spec/athar-spec.md` and the CLI's checks at that tag (`cli/internal/rule/check.go`,
`cli/internal/fields/fields.go`, `cli/internal/eval/match.go`), read on 2026-11-29. Moving to a
later release changes this module and records a new golden set (`eval/athar/README.md`).

Every operator of the spec is supported (analyst, HR-44 1b, 2026-11-29). The caps below are
resource limits against hostile input, not limits of the language.
"""

from __future__ import annotations

from typing import Final

ATHAR_VERSION: Final = "v0.5.0"
ATHAR_COMMIT: Final = "87055a803cee13011ea54511ff115d087fe3811c"
SPEC_URL: Final = f"https://github.com/Athar-HQ/Athar/blob/{ATHAR_VERSION}/spec/athar-spec.md"

# Spec §2, in the spec's order (the writer keeps it).
TOP_LEVEL_KEYS: Final = (
    "title",
    "id",
    "related",
    "status",
    "description",
    "references",
    "author",
    "date",
    "modified",
    "tags",
    "target",
    "probes",
    "detection",
    "identifies",
    "extract",
    "confidence",
    "falsepositives",
    "tests",
    "native",
)
REQUIRED_KEYS: Final = frozenset(
    {"title", "id", "status", "target", "detection", "identifies", "confidence"}
)

STATUSES: Final = frozenset({"experimental", "test", "stable", "deprecated", "unsupported"})
CONFIDENCES: Final = ("low", "medium", "high", "certain")
TRANSPORTS: Final = frozenset({"tcp", "udp"})
TLS_MODES: Final = frozenset({"auto", "required", "none"})
EXPECTS: Final = frozenset({"match", "no_match"})
CATEGORIES: Final = frozenset(
    {
        "c2",
        "offensive-tool",
        "phishing-kit",
        "malware-panel",
        "remote-access",
        "ai-infrastructure",
        "network-appliance",
        "ics",
        "iot",
        "cms",
        "web-server",
        "database",
    }
)
RELATED_TYPES: Final = frozenset(
    {"derived", "obsolete", "merged", "renamed", "similar", "variant-of"}
)
IDENTIFIES_KEYS: Final = ("product", "vendor", "family", "category", "cpe")
TARGET_KEYS: Final = ("protocol", "transport", "tls", "ports")
TEST_KEYS: Final = ("name", "expect", "response", "probes", "extracted")
EXTRACT_KEYS: Final = frozenset({"field", "regex", "jsonpath"})
PROBE_KEYS: Final = frozenset({"protocol", "request", "send", "read"})
REQUEST_KEYS: Final = frozenset({"method", "path", "headers"})
READ_KEYS: Final = frozenset({"max_bytes", "timeout_ms"})
# Converters and `native` use these engine names (spec §9).
NATIVE_ENGINES: Final = frozenset({"fofa", "shodan", "censys", "zoomeye", "modat", "urlscan"})

DEFAULT_PROBE: Final = "default"
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})
UNSAFE_PROBE_HEADERS: Final = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "content-length",
        "transfer-encoding",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    }
)

# Spec §6: operators exclude each other; flags combine with them.
OPERATORS: Final = frozenset(
    {"contains", "startswith", "endswith", "re", "exists", "gt", "gte", "lt", "lte", "cidr"}
)
FLAGS: Final = frozenset({"all", "cased", "hex"})
TEXT_POSITIONS: Final = frozenset({"contains", "startswith", "endswith"})

# (ANALYST TUNING) Resource caps against hostile rules (not language limits).
MAX_RULE_BYTES: Final = 64 * 1024
MAX_YAML_DEPTH: Final = 24
MAX_YAML_NODES: Final = 20_000
MAX_SELECTIONS: Final = 64
MAX_VALUES_PER_FIELD: Final = 100
MAX_TESTS: Final = 50
MAX_CONDITION_TOKENS: Final = 256
MAX_CONDITION_DEPTH: Final = 16
MAX_PATTERN_BYTES: Final = 1024
MAX_TEXT_FIELD: Final = 4096  # title, description, a test response value…
MAX_RESPONSE_VALUE: Final = 1024 * 1024  # a test's http.body (the spec's first 1 MiB)
# Shodan cannot OR across filters: one query per DNF branch, above this the analyst picks.
MAX_BRANCHES: Final = 8
