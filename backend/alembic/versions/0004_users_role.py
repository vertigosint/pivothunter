"""users.role (T2.13.e): 'admin' manages accounts, 'analyst' works cases. Existing users are admins."""

import sqlalchemy as sa

from alembic import op

revision = "0004_users_role"
down_revision = "0003_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(
            sa.Column("role", sa.String(length=16), server_default="analyst", nullable=False)
        )
    # Bootstrap accounts (created via CLI while no UI existed) become admins.
    op.execute("UPDATE users SET role = 'admin'")


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("role")
