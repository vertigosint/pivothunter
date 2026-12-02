"""Trends cases and their snapshots (T1.38, ADR-0013).

A third case kind, `trends`, lists the framework cases it reads (`trend_case_frameworks`); four
more tables hold its dated snapshots, the rules they read, the hosts they saw and the cached IP
metadata.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0010_trend_snapshots"
down_revision = "0009_case_kind"
branch_labels = None
depends_on = None


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    ]


def upgrade() -> None:
    with op.batch_alter_table("cases") as batch:
        batch.drop_constraint("ck_cases_kind", type_="check")
        batch.create_check_constraint("ck_cases_kind", "kind IN ('pivot', 'framework', 'trends')")

    op.create_table(
        "trend_case_frameworks",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("framework_case_id", postgresql.UUID(as_uuid=True), nullable=False),
        *_timestamps(),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
        sa.ForeignKeyConstraint(["framework_case_id"], ["cases.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("case_id", "framework_case_id", name="uq_trend_case_framework"),
    )
    op.create_index("ix_trend_case_frameworks_case_id", "trend_case_frameworks", ["case_id"])
    op.create_index(
        "ix_trend_case_frameworks_framework_case_id",
        "trend_case_frameworks",
        ["framework_case_id"],
    )

    op.create_table(
        "trend_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("params", postgresql.JSONB(), nullable=False),
        sa.Column("progress", postgresql.JSONB(), nullable=False),
        sa.Column("baseline", postgresql.JSONB(), nullable=False),
        sa.Column("tlp", sa.String(length=20), nullable=False),
        sa.Column("credits_used", sa.Integer(), nullable=False),
        sa.Column("ipdb_requests", sa.Integer(), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')", name="ck_trend_status"
        ),
    )
    op.create_index("ix_trend_snapshots_case_id", "trend_snapshots", ["case_id"])

    op.create_table(
        "trend_snapshot_heuristics",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("snapshot_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("signature_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("case_title", sa.String(length=500), nullable=False),
        sa.Column("case_tlp", sa.String(length=20), nullable=False),
        sa.Column("commits", postgresql.JSONB(), nullable=False),
        sa.Column("query", sa.Text(), nullable=False),
        sa.Column("total", sa.Integer(), nullable=True),
        sa.Column("facets", postgresql.JSONB(), nullable=False),
        sa.Column("outcome", sa.String(length=20), nullable=False),
        sa.Column("credits", sa.Integer(), nullable=False),
        *_timestamps(),
        sa.ForeignKeyConstraint(["snapshot_id"], ["trend_snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_trend_snapshot_heuristics_snapshot_id", "trend_snapshot_heuristics", ["snapshot_id"]
    )

    op.create_table(
        "trend_hosts",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("snapshot_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("heuristic_ids", postgresql.JSONB(), nullable=False),
        sa.Column("origins", postgresql.JSONB(), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id"], ["trend_snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "ip", name="uq_trend_host_snapshot_ip"),
    )
    op.create_index("ix_trend_hosts_snapshot_id", "trend_hosts", ["snapshot_id"])

    op.create_table(
        "ip_metadata",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("source", sa.String(length=20), nullable=False),
        sa.Column("fields", postgresql.JSONB(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ip", "source", name="uq_ip_metadata_ip_source"),
    )
    op.create_index("ix_ip_metadata_ip", "ip_metadata", ["ip"])


def downgrade() -> None:
    op.drop_index("ix_ip_metadata_ip", table_name="ip_metadata")
    op.drop_table("ip_metadata")
    op.drop_index("ix_trend_hosts_snapshot_id", table_name="trend_hosts")
    op.drop_table("trend_hosts")
    op.drop_index(
        "ix_trend_snapshot_heuristics_snapshot_id", table_name="trend_snapshot_heuristics"
    )
    op.drop_table("trend_snapshot_heuristics")
    op.drop_index("ix_trend_snapshots_case_id", table_name="trend_snapshots")
    op.drop_table("trend_snapshots")
    op.drop_index("ix_trend_case_frameworks_framework_case_id", table_name="trend_case_frameworks")
    op.drop_index("ix_trend_case_frameworks_case_id", table_name="trend_case_frameworks")
    op.drop_table("trend_case_frameworks")
    # A trends case holds nothing but its snapshots: it cannot outlive them.
    # The audit trail stays (append-only), unlinked like any deleted case's.
    op.execute(
        "UPDATE audit_events SET case_id = NULL"
        " WHERE case_id IN (SELECT id FROM cases WHERE kind = 'trends')"
    )
    op.execute("DELETE FROM cases WHERE kind = 'trends'")
    with op.batch_alter_table("cases") as batch:
        batch.drop_constraint("ck_cases_kind", type_="check")
        batch.create_check_constraint("ck_cases_kind", "kind IN ('pivot', 'framework')")
