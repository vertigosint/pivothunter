"""A noise block is recomputed from today's settings, never final (code review 2026-11-30).

`transform_step` used to record a noise skip as non-retryable, so `done_pairs` held the pivot as
done for good and lifting a warning list changed nothing for pivots already tried.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

from tia.contracts.events import RunEventType
from tia.engine.steps import transform_step


class _Events:
    def __init__(self) -> None:
        self.emitted: list[tuple[RunEventType, dict[str, Any]]] = []

    async def emit(self, kind: RunEventType, data: dict[str, Any]) -> None:
        self.emitted.append((kind, data))


def _transform() -> Any:
    spec = SimpleNamespace(
        id="shodan.ip_host",
        source="shodan",
        description="Shodan host lookup",
        cost=SimpleNamespace(api_credits=0, quota_requests=0, uncounted=False),
        pivot_strength_prior=0.5,
    )
    return SimpleNamespace(spec=spec)


async def _skip(entity: dict[str, Any], blocked: str | None) -> dict[str, Any]:
    deps = SimpleNamespace(noise=SimpleNamespace(blocked=lambda _tid, _e: blocked))
    events = _Events()
    result = await transform_step(
        run_id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        transform=_transform(),
        entity=entity,
        entity_id="e1",
        deps=deps,  # type: ignore[arg-type]
        events=events,  # type: ignore[arg-type]
        wave=1,
        rationale="test",
    )
    assert result.skipped_reason
    return next(d for k, d in events.emitted if k is RunEventType.PIVOT_SKIPPED)


async def test_a_noise_block_is_skipped_as_retryable() -> None:
    skip = await _skip({"type": "ipv4", "value": "5.6.7.8"}, "noise:warninglist")
    assert skip["reason"] == "noise:warninglist" and skip["retryable"] is True


async def test_an_internal_value_stays_final_even_when_noise_also_blocks() -> None:
    skip = await _skip({"type": "ipv4", "value": "192.168.1.10"}, "noise:warninglist")
    assert skip["retryable"] is False and skip["reason"] != "noise:warninglist"
