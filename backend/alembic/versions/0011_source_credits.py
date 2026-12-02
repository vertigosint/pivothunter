"""Monthly credit budgets persisted per source (T1.41, code review F-009).

Shodan's and Censys's monthly caps were counted in each process's memory: they restarted at
every deploy and were doubled between the API and the worker. `source_credits` holds one row per
reservation (`reserved`, then `spent` or deleted), counted per UTC month.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0011_source_credits"
down_revision = "0010_trend_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_credits",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(length=80), nullable=False),
        sa.Column("units", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=10), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("state IN ('reserved', 'spent')", name="ck_source_credits_state"),
    )
    op.create_index("ix_source_credits_source_created", "source_credits", ["source", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_source_credits_source_created", table_name="source_credits")
    op.drop_table("source_credits")
