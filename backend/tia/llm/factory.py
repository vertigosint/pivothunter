"""Wiring: providers and the router from config/ (models, egress policy) and the secret store."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.service import log_llm_call
from tia.contracts.llm import LLMProvider
from tia.llm.anthropic_provider import AnthropicProvider
from tia.llm.core import DEFAULT_MAX_TOKENS, Catalog, load_catalog
from tia.llm.egress import load_egress_policy
from tia.llm.errors import LLMUnavailableError
from tia.llm.mistral_provider import MISTRAL_READ_TIMEOUT_S, MistralProvider
from tia.llm.router import AuditSink, LLMRouter, Preferences
from tia.secrets.store import SecretStore


def build_provider(
    catalog: Catalog,
    ref: str,
    secrets: SecretStore,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    reasoning_effort: str | None = None,
    timeout_s: float | None = None,
) -> LLMProvider:
    provider, _, model = ref.partition("/")
    price = catalog.price(provider, model)  # raises LLMUnavailableError for unknown refs
    key = secrets.get_secret(catalog.providers[provider].secret)
    if provider == "anthropic":
        return AnthropicProvider(key, model, price, max_tokens=max_tokens)
    if provider == "mistral":
        # Mistral sends nothing until the answer is complete: a task allowed to wait longer
        # than the client's default read timeout (120 s) passes its own (`call_timeout_s`).
        return MistralProvider(
            key,
            model,
            price,
            max_tokens=max_tokens,
            reasoning_effort=reasoning_effort,
            timeout_s=timeout_s or MISTRAL_READ_TIMEOUT_S,
        )
    raise LLMUnavailableError(provider, "no adapter for this provider")


def db_audit_sink(
    session_factory: Callable[[], AsyncSession], case_id: uuid.UUID | None = None
) -> AuditSink:
    """Persist each routing attempt as an `llm/complete` audit row (own short transaction)."""

    async def sink(event: dict[str, Any]) -> None:
        provider, _, model = str(event["ref"]).partition("/")
        details = {k: v for k, v in event.items() if k not in {"ref", "task_type", "data_classes"}}
        async with session_factory() as session:
            await log_llm_call(
                session,
                provider=provider,
                model=model,
                task_type=str(event["task_type"]),
                data_classes=list(event["data_classes"]),
                case_id=case_id,
                details=details,
            )
            await session.commit()

    return sink


def build_router(
    repo_root: Path,
    secrets: SecretStore,
    *,
    audit: AuditSink | None = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    preferences: Preferences | None = None,
) -> LLMRouter:
    catalog = load_catalog(repo_root / "config" / "models.yaml")
    policy = load_egress_policy(repo_root / "config" / "egress_policy.yaml")
    return LLMRouter(
        catalog,
        policy,
        lambda ref, max_tokens=max_tokens, reasoning_effort=None, timeout_s=None: build_provider(
            catalog,
            ref,
            secrets,
            max_tokens=max_tokens,
            reasoning_effort=reasoning_effort,
            timeout_s=timeout_s,
        ),
        audit,
        preferences=preferences,
    )
