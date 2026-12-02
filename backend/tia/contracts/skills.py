from __future__ import annotations

from typing import Protocol


class SkillStore(Protocol):
    async def consult(self, pack: str, reference: str | None = None) -> str: ...

    async def search(self, pack: str, query: str) -> list[str]: ...

    def integrity_hash(self, pack: str) -> str: ...
