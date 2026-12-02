"""Pivot tokens for the source normalisers (ADR-0006 decision 1, T2.18.b).

A string a scanned server chose (certificate CN/O, the Server header) becomes an entity value only
when the screener calls it a `token`. Everything else stays as clipped untrusted text, as before.
A token that the rules alone cannot clear (`needs_classifier`) is marked `llm: pending`: the
digest withholds it until the agent's LLM classifier has checked it (tia.engine.agent).
"""

from __future__ import annotations

from typing import Any

from tia.trust.facts import FactValidationError, validate_domain
from tia.trust.tokens import needs_classifier, screen

# Longer inputs are `text` anyway; clipping first bounds the screening cost.
MAX_TOKEN_INPUT = 1024


def pivot_token(raw: Any) -> tuple[str, dict[str, Any]] | None:
    """(value, entity attributes) when `raw` screens as a token, else None."""
    if raw is None or isinstance(raw, bool | dict | list):
        return None
    verdict = screen(str(raw)[:MAX_TOKEN_INPUT])
    if verdict.kind != "token":
        return None
    check = verdict.as_attribute()
    if needs_classifier(verdict):
        check["llm"] = "pending"
    return verdict.value, {"token_check": check}


def cert_name_token(raw: Any) -> tuple[str, dict[str, Any]] | None:
    """A certificate CN as a `cert_cn` token, unless it is a domain (domains keep their own
    entity type and pivots: crt.sh, `ssl.cert.subject.cn` by domain)."""
    if raw is None:
        return None
    try:
        validate_domain(str(raw).strip().lower().removeprefix("*."))
    except FactValidationError:
        return pivot_token(raw)
    return None


def header_token(name: str, raw: Any) -> tuple[str, dict[str, Any]] | None:
    """`Name: value` as an `http_header` token (the name is ours, the value the server's)."""
    if raw is None or isinstance(raw, bool | dict | list) or not str(raw).strip():
        return None
    value = str(raw).strip()[:MAX_TOKEN_INPUT]
    token = pivot_token(f"{name}: {value}")
    if token and not needs_classifier(screen(value)):
        # Only the server's part decides whether the LLM must look (`Server: nginx` need not).
        token[1]["token_check"].pop("llm", None)
    return token


def role_edges(
    tokens: list[tuple[str, tuple[str, dict[str, Any]] | None]],
) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    """One certificate's (role, token) pairs -> (value, token attributes, edge attributes), one
    per token. The graph keeps one edge per (type, source, target), so a token that is both the
    subject and the issuer (a self-issued certificate) gets one edge whose `self_issued` keeps
    the issuer role (T2.19.a)."""
    edges: dict[str, tuple[str, dict[str, Any], dict[str, Any]]] = {}
    for role, token in tokens:
        if not token:
            continue
        if token[0] in edges:
            edges[token[0]][2]["self_issued"] = True
        else:
            edges[token[0]] = (token[0], token[1], {"role": role})
    return list(edges.values())
