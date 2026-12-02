"""Export service (T2.08): load a case graph, render STIX 2.1 or CSV, audit the export.

HUMAN-REVIEW(HR-21): the STIX mapping table (tia/export/mapping.py) is reviewed by the analyst.
HUMAN-REVIEW(HR-23): before T2.08/T2.09 close, a real case's export must be imported into a live
OpenCTI instance (needs HR-22 credentials) and checked there.
"""

from __future__ import annotations

import hashlib
import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.audit.writer import record_audit
from tia.db.models import Case, Entity, RelationshipRow
from tia.export.csv_export import export_csv
from tia.export.stix_export import export_stix

FORMATS = ("stix", "csv")


class ExportError(RuntimeError):
    pass


_MEDIA = {"stix": "application/stix+json", "csv": "text/csv"}
_SUFFIX = {"stix": "stix21.json", "csv": "csv"}
_SLUG_RE = re.compile(r"[^a-z0-9]+")


async def export_case(
    session: AsyncSession, case_id: uuid.UUID, fmt: str
) -> tuple[bytes, str, str]:
    """Returns (content, media_type, filename). Every export is audited (append-only)."""
    if fmt not in FORMATS:
        raise ExportError(f"format must be one of {FORMATS}")
    case = await session.get(Case, case_id)
    if case is None:
        raise LookupError("case not found")
    entities = [
        {
            "id": str(e.id),
            "type": e.type,
            "value": e.value,
            "attributes": dict(e.attributes or {}),
        }
        for e in await session.scalars(select(Entity).where(Entity.case_id == case_id))
    ]
    relationships = [
        {
            "id": str(r.id),
            "type": r.type,
            "src_entity_id": str(r.src_entity_id),
            "dst_entity_id": str(r.dst_entity_id),
            "attributes": dict(r.attributes or {}),
        }
        for r in await session.scalars(
            select(RelationshipRow).where(RelationshipRow.case_id == case_id)
        )
    ]
    case_dict = {
        "id": str(case.id),
        "title": case.title,
        "tlp": str(case.tlp),
        "created_at": case.created_at,
    }
    skipped: list[str] = []
    if fmt == "stix":
        content, skipped = export_stix(case_dict, entities, relationships)
    else:
        content = export_csv(case_dict, entities, relationships)
    slug = _SLUG_RE.sub("-", (case.title or "case").lower()).strip("-") or "case"
    filename = f"{slug}.{_SUFFIX[fmt]}"
    await record_audit(
        session,
        category="export",
        action=fmt,
        case_id=case_id,
        payload={
            "format": fmt,
            "filename": filename,
            "sha256": hashlib.sha256(content).hexdigest(),
            "bytes": len(content),
            "entities": len(entities),
            "relationships": len(relationships),
            # STIX only: entities skipped because their value fails the STIX 2.1 formats
            # (e.g. `_dmarc.x` is valid DNS but not an idn-hostname) — they stay in the CSV.
            "stix_skipped": skipped[:50],
            "stix_skipped_count": len(skipped),
        },
    )
    await session.commit()
    return content, _MEDIA[fmt], filename
