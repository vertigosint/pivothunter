"""Framework code analyses (T1.32, ADR-0008): one row per `code_analysis` run."""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0007_code_analyses"
down_revision = "0006_lessons"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "code_analyses",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner", sa.String(length=39), nullable=False),
        sa.Column("repo", sa.String(length=100), nullable=False),
        sa.Column("ref", sa.String(length=210), nullable=True),
        sa.Column("commit_sha", sa.String(length=40), nullable=True),
        sa.Column("tree_truncated", sa.Boolean(), nullable=False),
        sa.Column("files", postgresql.JSONB(), nullable=False),
        sa.Column("traits", postgresql.JSONB(), nullable=False),
        sa.Column("flags", postgresql.JSONB(), nullable=False),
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
        sa.ForeignKeyConstraint(["run_id"], ["runs.id"]),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id"),
    )
    op.create_index("ix_code_analyses_case_id", "code_analyses", ["case_id"])


def downgrade() -> None:
    op.drop_index("ix_code_analyses_case_id", table_name="code_analyses")
    op.drop_table("code_analyses")
