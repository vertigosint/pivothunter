"""Build observation provenance payloads from source queries (spec §6.2)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from tia.contracts.sources import SourceQuery

_SECRET_PARAM_KEYS = frozenset({"api_key", "key", "token", "secret", "password", "authorization"})


def sanitise_query_params(params: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in params.items():
        lowered = key.lower()
        if lowered in _SECRET_PARAM_KEYS or "secret" in lowered or "token" in lowered:
            out[key] = "***"
        else:
            out[key] = value
    return out


def format_query_for_audit(query: SourceQuery) -> str:
    payload = {
        "source": query.source,
        "normalised_key": query.normalised_key,
        "params": sanitise_query_params(query.params),
    }
    return json.dumps(payload, sort_keys=True)


class ProvenanceRecord(BaseModel):
    source: str
    transform_id: str | None = None
    query: str
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    reliability: str | None = None
    credibility: int | None = None
    raw_blob_ref: str | None = None

    @classmethod
    def from_fetch(
        cls,
        query: SourceQuery,
        *,
        transform_id: str | None = None,
        raw_blob_ref: str | None = None,
        reliability: str | None = None,
        credibility: int | None = None,
        retrieved_at: datetime | None = None,
    ) -> ProvenanceRecord:
        now = retrieved_at or datetime.now(UTC)
        return cls(
            source=query.source,
            transform_id=transform_id,
            query=format_query_for_audit(query),
            retrieved_at=now,
            first_seen=now,
            last_seen=now,
            reliability=reliability,
            credibility=credibility,
            raw_blob_ref=raw_blob_ref,
        )
