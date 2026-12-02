"""Append-only audit trail (T1.44, code review F-024).

`audit_events.case_id` and `user_id` lose their foreign keys: deleting a case or a user no
longer rewrites the rows written before (their ids stay). A trigger then refuses UPDATE and
DELETE of the table (and TRUNCATE on Postgres): see `tia.db.append_only`.

The foreign-key names: `case_id`'s was never named (0001), so it is Postgres's default
`audit_events_case_id_fkey`; on SQLite, batch mode reflects it through a naming convention
(https://alembic.sqlalchemy.org/en/latest/batch.html, "Dropping Unnamed or Named Foreign Key
Constraints", checked 2026-11-22). `user_id`'s is `fk_audit_events_user_id` (0003).

Downgrade drops the triggers and restores the foreign keys; ids of deleted cases or users are
set to NULL first, as the old schema needs.
"""

from alembic import op
from tia.db.append_only import create_statements, drop_statements

revision = "0013_audit_append_only"
down_revision = "0012_totp_last_step"
branch_labels = None
depends_on = None

_CONVENTION = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.drop_constraint("audit_events_case_id_fkey", "audit_events", type_="foreignkey")
        op.drop_constraint("fk_audit_events_user_id", "audit_events", type_="foreignkey")
    else:
        with op.batch_alter_table("audit_events", naming_convention=_CONVENTION) as batch:
            batch.drop_constraint("fk_audit_events_case_id_cases", type_="foreignkey")
            batch.drop_constraint("fk_audit_events_user_id", type_="foreignkey")
    for statement in create_statements(dialect):
        op.execute(statement)


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    for statement in drop_statements(dialect):
        op.execute(statement)
    op.execute(
        "UPDATE audit_events SET case_id = NULL"
        " WHERE case_id IS NOT NULL AND case_id NOT IN (SELECT id FROM cases)"
    )
    op.execute(
        "UPDATE audit_events SET user_id = NULL"
        " WHERE user_id IS NOT NULL AND user_id NOT IN (SELECT id FROM users)"
    )
    with op.batch_alter_table("audit_events") as batch:
        batch.create_foreign_key(
            "audit_events_case_id_fkey" if dialect == "postgresql" else "fk_audit_events_case_id",
            "cases",
            ["case_id"],
            ["id"],
        )
        batch.create_foreign_key(
            "fk_audit_events_user_id", "users", ["user_id"], ["id"], ondelete="SET NULL"
        )
