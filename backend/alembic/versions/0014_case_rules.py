"""Case rules replace signatures (T2.29, ADR-0017).

The analyst, 2026-11-30: TIA proposes rules and the analyst validates them; it does not hunt.
`case_rules` holds the analyst's decisions (validated or dismissed rules); TIA's proposals are
computed on read. Each signature becomes a case rule, nothing is lost:

- an `athar_rule` signature is a validated rule, its text kept as is;
- a query signature (Shodan, Censys, urlscan, Modat, Netlas, ZoomEye) is converted to an Athar
  rule by the same code as T2.25.e's "Convert to Athar" (`tia.athar.produce.from_signature`),
  entity references resolved to their values in the signature's case;
- a signature that does not convert (a YARA rule, a query with no positive clause) is kept as a
  `dismissed` rule.
Every migrated row keeps the signature's type, name, body and last hit count under `legacy`.

`trend_snapshot_heuristics.signature_id` becomes `rule_id` (no foreign key: old snapshots keep
the signature's id). Downgrade recreates `signatures` from `legacy`.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

from alembic import op

revision = "0014_case_rules"
down_revision = "0013_audit_append_only"
branch_labels = None
depends_on = None

_SOURCES = {
    "shodan_query": "shodan",
    "censys_query": "censys",
    "urlscan_query": "urlscan",
    "modat_query": "modat",
    "netlas_query": "netlas",
    "zoomeye_query": "zoomeye",
}


def _now() -> datetime:
    return datetime.now(UTC)


def _convert(session: Session, row: Any, case: Any) -> str | None:
    """A query signature -> canonical Athar YAML, or None when it does not convert."""
    from tia.athar.convert import ConvertError
    from tia.athar.produce import (
        DEFAULT_CLUSTER_CATEGORY,
        DEFAULT_FRAMEWORK_CATEGORY,
        from_signature,
        tlp_tag,
    )
    from tia.athar.writer import dump
    from tia.db.models import Entity
    from tia.engine.query import FIELD_MAPS, CompositeQuery

    source = _SOURCES[row.sig_type]
    try:
        query = CompositeQuery.model_validate({**json.loads(row.body), "source": source})
        if query.same_service:
            return None
        fields = FIELD_MAPS[source]
        triples: list[tuple[str, Any, str]] = []
        for clause in query.clauses:
            if clause.entity_id is not None:
                entity = session.get(Entity, clause.entity_id)
                if entity is None or entity.case_id != row.case_id:
                    return None
                value: Any = fields[clause.field][1][entity.type](entity)
            else:
                value = clause.values if clause.op == "in" else clause.value
            triples.append((clause.field, value, clause.op))
        rule = from_signature(
            name=row.name or "Migrated signature",
            source=source,
            triples=triples,
            signature_id=str(row.id),
            tlp=tlp_tag(case.tlp),
            date=_now().date().isoformat(),
            category=DEFAULT_FRAMEWORK_CATEGORY
            if case.kind == "framework"
            else DEFAULT_CLUSTER_CATEGORY,
        )
        return dump(rule)
    except (ValueError, KeyError, ConvertError):
        return None


def upgrade() -> None:
    uuid_type = postgresql.UUID(as_uuid=True)
    json_type = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")
    op.create_table(
        "case_rules",
        sa.Column("id", uuid_type, nullable=False),
        sa.Column("case_id", uuid_type, sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("origin", sa.String(length=20), nullable=False),
        sa.Column("proposal_key", sa.String(length=200), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("proposed_yaml", sa.Text(), nullable=True),
        sa.Column("yaml", sa.Text(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "validated_by",
            uuid_type,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("validated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("counts", json_type, nullable=False, server_default="{}"),
        sa.Column("legacy", json_type, nullable=False, server_default="{}"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("status IN ('validated', 'dismissed')", name="ck_case_rules_status"),
        sa.CheckConstraint(
            "origin IN ('code_analysis', 'cluster', 'analyst', 'migrated')",
            name="ck_case_rules_origin",
        ),
    )
    op.create_index("ix_case_rules_case_status", "case_rules", ["case_id", "status"])

    bind = op.get_bind()
    signatures = sa.table(
        "signatures",
        sa.column("id", uuid_type),
        sa.column("case_id", uuid_type),
        sa.column("name", sa.String),
        sa.column("sig_type", sa.String),
        sa.column("body", sa.Text),
        sa.column("hit_count", sa.Integer),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    rules = sa.table(
        "case_rules",
        sa.column("id", uuid_type),
        sa.column("case_id", uuid_type),
        sa.column("status", sa.String),
        sa.column("origin", sa.String),
        sa.column("name", sa.String),
        sa.column("yaml", sa.Text),
        sa.column("version", sa.Integer),
        sa.column("validated_at", sa.DateTime(timezone=True)),
        sa.column("counts", json_type),
        sa.column("legacy", json_type),
    )
    from tia.db.models import Case

    with Session(bind=bind) as session:
        for row in bind.execute(sa.select(signatures).order_by(signatures.c.created_at)).all():
            case = session.get(Case, row.case_id)
            if case is None:
                continue
            if row.sig_type == "athar_rule":
                yaml: str | None = row.body
            elif row.sig_type in _SOURCES:
                yaml = _convert(session, row, case)
            else:
                yaml = None
            bind.execute(
                rules.insert().values(
                    id=uuid.uuid4(),
                    case_id=row.case_id,
                    status="validated" if yaml else "dismissed",
                    origin="migrated",
                    name=(row.name or "Migrated signature")[:200],
                    yaml=yaml,
                    version=1,
                    validated_at=_now() if yaml else None,
                    counts={},
                    legacy={
                        "signature_id": str(row.id),
                        "sig_type": row.sig_type,
                        "name": row.name,
                        "body": row.body,
                        "hit_count": row.hit_count,
                    },
                )
            )

    with op.batch_alter_table("trend_snapshot_heuristics") as batch:
        batch.alter_column("signature_id", new_column_name="rule_id")
    op.drop_table("signatures")


def downgrade() -> None:
    uuid_type = postgresql.UUID(as_uuid=True)
    json_type = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")
    op.create_table(
        "signatures",
        sa.Column("id", uuid_type, nullable=False),
        sa.Column("case_id", uuid_type, sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("sig_type", sa.String(length=50), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("validation_result", json_type, nullable=True),
        sa.Column("hit_count", sa.Integer(), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    bind = op.get_bind()
    rules = sa.table(
        "case_rules",
        sa.column("case_id", uuid_type),
        sa.column("legacy", json_type),
    )
    signatures = sa.table(
        "signatures",
        sa.column("id", uuid_type),
        sa.column("case_id", uuid_type),
        sa.column("name", sa.String),
        sa.column("sig_type", sa.String),
        sa.column("body", sa.Text),
        sa.column("validation_result", json_type),
        sa.column("hit_count", sa.Integer),
    )
    for row in bind.execute(sa.select(rules)).all():
        legacy = row.legacy or {}
        if not legacy.get("signature_id"):
            continue  # a rule decided after T2.29 had no signature
        bind.execute(
            signatures.insert().values(
                id=uuid.UUID(legacy["signature_id"]),
                case_id=row.case_id,
                name=str(legacy.get("name") or "")[:120],
                sig_type=legacy["sig_type"],
                body=legacy["body"],
                validation_result={},
                hit_count=legacy.get("hit_count"),
            )
        )
    with op.batch_alter_table("trend_snapshot_heuristics") as batch:
        batch.alter_column("rule_id", new_column_name="signature_id")
    op.drop_index("ix_case_rules_case_status", table_name="case_rules")
    op.drop_table("case_rules")
