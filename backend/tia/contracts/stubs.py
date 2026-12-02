"""Stub implementations that satisfy contracts until M1–M4."""

from __future__ import annotations

from tia.contracts.exporter import ExportRequest, ExportResult
from tia.contracts.hunt import HuntQueryRequest, HuntQueryResult
from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities


class StubLLMProvider:
    name = "stub"
    capabilities = ProviderCapabilities()

    async def complete(self, req: LLMRequest) -> LLMResponse:
        return LLMResponse(content="stub", usage={"input": 0, "output": 0})


class StubHuntExecutor:
    async def execute(self, req: HuntQueryRequest) -> HuntQueryResult:
        return HuntQueryResult(status="stub", row_count=0)

    async def check_scopes(self) -> dict[str, str]:
        return {"status": "stub"}


class StubExporter:
    name = "stub"

    async def export(self, req: ExportRequest) -> ExportResult:
        return ExportResult(content_ref="stub", metadata={"format": req.format})
