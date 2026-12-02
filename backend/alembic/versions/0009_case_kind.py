"""Case kind (T1.37, ADR-0012): every case is a pivot case or a framework case.

Existing cases: a case whose only runs are code analyses and that holds no entity becomes a
framework case; every other case stays a pivot case (its code analyses, if any, stay readable).
"""

import sqlalchemy as sa

from alembic import op

revision = "0009_case_kind"
down_revision = "0008_feedback"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("cases") as batch:
        batch.add_column(
            sa.Column("kind", sa.String(length=20), server_default="pivot", nullable=False)
        )
        batch.create_check_constraint("ck_cases_kind", "kind IN ('pivot', 'framework')")
    op.execute(
        """
        UPDATE cases SET kind = 'framework'
        WHERE EXISTS (SELECT 1 FROM runs r WHERE r.case_id = cases.id AND r.mode = 'code_analysis')
          AND NOT EXISTS (
            SELECT 1 FROM runs r WHERE r.case_id = cases.id AND r.mode <> 'code_analysis'
          )
          AND NOT EXISTS (SELECT 1 FROM entities e WHERE e.case_id = cases.id)
        """
    )


def downgrade() -> None:
    with op.batch_alter_table("cases") as batch:
        batch.drop_constraint("ck_cases_kind", type_="check")
        batch.drop_column("kind")
