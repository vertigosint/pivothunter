"""Structured logging with secret redaction."""

from __future__ import annotations

import logging
import re
from typing import Any

import structlog

# Common env var / header names and assignment patterns
_BUILTIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(api[_-]?key|secret|token|password|authorization)\s*[:=]\s*\S+"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    # GitHub tokens (fine-grained `github_pat_…`, classic `ghp_…` and the other `gh?_` kinds).
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    # Keys passed in URLs (Shodan `?key=`): keep the parameter name, drop the value.
    re.compile(r"(?i)(?<=[?&])(?:key|api_?key|apikey|token|access_token)=[^&\s'\"]+"),
    # VirusTotal's quota endpoint takes the API key as a path segment (`/users/<key>/...`).
    re.compile(r"(?i)(?<=/api/v3/users/)[^/\s?'\"]+"),
    # Anthropic keys (`sk-ant-api03-…`): the dashes stop the generic `sk-` pattern above.
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
)

# Exact values of the keys this process has read or written (T1.36). Most providers document
# no key format, so a pattern cannot catch them all: the secret store registers every value it
# handles and the redactor replaces it wherever it shows up. In memory only, never logged.
MIN_REGISTERED_CHARS = 8
_registered: frozenset[str] = frozenset()


def register_secret(value: str) -> None:
    """Redact this exact value from every log line from now on (short values are ignored)."""
    global _registered
    value = value.strip()
    if len(value) >= MIN_REGISTERED_CHARS and value not in _registered:
        _registered = _registered | {value}


def _compile_extra(patterns_csv: str) -> tuple[re.Pattern[str], ...]:
    out: list[re.Pattern[str]] = []
    for part in patterns_csv.split(","):
        part = part.strip()
        if part:
            out.append(re.compile(part))
    return tuple(out)


def redact_text(text: str, extra_patterns: tuple[re.Pattern[str], ...] = ()) -> str:
    """Replace likely secret substrings with [REDACTED]."""
    result = text
    for value in sorted(_registered, key=len, reverse=True):  # longest first: no partial leaks
        if value in result:
            result = result.replace(value, "[REDACTED]")
    for pattern in (*_BUILTIN_PATTERNS, *extra_patterns):
        result = pattern.sub("[REDACTED]", result)
    return result


class SecretRedactionFilter(logging.Filter):
    """Stdlib logging filter that redacts secrets from log messages."""

    def __init__(self, extra_patterns: tuple[re.Pattern[str], ...] = ()) -> None:
        super().__init__()
        self._extra = extra_patterns

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg, self._extra)
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(self._redact_arg(a) for a in record.args)
        return True

    def _redact_arg(self, arg: object) -> object:
        if arg is None or isinstance(arg, bool | int | float):
            return arg
        # Non-str args (httpx passes a URL object) are rendered so a key inside is caught.
        text = arg if isinstance(arg, str) else str(arg)
        redacted = redact_text(text, self._extra)
        return arg if redacted == text and not isinstance(arg, str) else redacted


# Libraries that log request URLs; some sources (Shodan) carry the key in the URL.
URL_LOGGERS = ("httpx", "httpcore")


def install_library_redaction() -> None:
    """Attach the redactor to library loggers themselves: a filter on the root *logger* never
    sees records propagated from child loggers. Idempotent; safe to call at import time."""
    for name in URL_LOGGERS:
        lib_logger = logging.getLogger(name)
        if not any(isinstance(f, SecretRedactionFilter) for f in lib_logger.filters):
            lib_logger.addFilter(SecretRedactionFilter())


def configure_logging(level: str = "INFO", extra_redact_csv: str = "") -> None:
    extra = _compile_extra(extra_redact_csv)
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO))
    root = logging.getLogger()
    redactor = SecretRedactionFilter(extra)
    root.addFilter(redactor)
    # Logger filters do not apply to propagated records: filter every root handler too.
    for handler in root.handlers:
        handler.addFilter(redactor)
    install_library_redaction()
    for noisy in URL_LOGGERS:  # request URLs at INFO are noise anyway
        logging.getLogger(noisy).setLevel(logging.WARNING)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso"),
            _structlog_redact_processor(extra),
            structlog.dev.ConsoleRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level.upper(), logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def _structlog_redact_processor(
    extra: tuple[re.Pattern[str], ...],
) -> structlog.types.Processor:
    def processor(
        _logger: Any, _method: str, event_dict: structlog.types.EventDict
    ) -> structlog.types.EventDict:
        for key, value in list(event_dict.items()):
            if isinstance(value, str):
                event_dict[key] = redact_text(value, extra)
        return event_dict

    return processor
