"""Signature name + last run timestamp (T2.07): continuous-hunting signatures are named."""

import sqlalchemy as sa

from alembic import op

revision = "0005_signature_name"
down_revision = "0004_users_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("signatures") as batch:
        batch.add_column(
            sa.Column("name", sa.String(length=120), server_default="", nullable=False)
        )
        batch.add_column(sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("signatures") as batch:
        batch.drop_column("last_run_at")
        batch.drop_column("name")
