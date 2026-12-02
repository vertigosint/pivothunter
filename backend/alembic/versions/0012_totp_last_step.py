"""The last accepted TOTP time step per user (T1.43, code review F-025).

A TOTP code stays valid for about 90 seconds (the current step and one on each side), so a
captured code could be replayed. `totp_last_step` holds the step of the last accepted code; a
code of that step or an earlier one is refused (RFC 6238 §5.2).
"""

import sqlalchemy as sa

from alembic import op

revision = "0012_totp_last_step"
down_revision = "0011_source_credits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "totp_last_step")
