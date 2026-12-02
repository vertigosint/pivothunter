"""Database-level append-only guard for `audit_events` (code review F-024).

The spec says the application never updates or deletes an audit row (spec §8.2). Code alone
cannot promise that to someone with database access, so a trigger refuses every UPDATE and
DELETE (and, on Postgres, TRUNCATE) of the table. The ids an audit row carries (`case_id`,
`user_id`) are plain columns without a foreign key: deleting a case or a user keeps them, and the
deletion is its own audit row.

The same statements serve `Base.metadata.create_all` (tests, SQLite) and migration 0013.
Postgres: https://www.postgresql.org/docs/16/sql-createtrigger.html and plpgsql
`RAISE EXCEPTION` (https://www.postgresql.org/docs/16/plpgsql-errors-and-messages.html).
SQLite: https://www.sqlite.org/lang_createtrigger.html (`RAISE(ABORT, ...)`). Checked 2026-11-22.
"""

from __future__ import annotations

MESSAGE = "audit_events is append-only"

POSTGRES_CREATE = (
    "CREATE OR REPLACE FUNCTION tia_audit_events_append_only() RETURNS trigger"
    " LANGUAGE plpgsql AS $$ BEGIN"
    f" RAISE EXCEPTION '{MESSAGE}' USING ERRCODE = 'insufficient_privilege';"
    " END $$",
    "CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events"
    " FOR EACH ROW EXECUTE FUNCTION tia_audit_events_append_only()",
    "CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events"
    " FOR EACH STATEMENT EXECUTE FUNCTION tia_audit_events_append_only()",
)
POSTGRES_DROP = (
    "DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events",
    "DROP TRIGGER IF EXISTS audit_events_no_update_delete ON audit_events",
    "DROP FUNCTION IF EXISTS tia_audit_events_append_only()",
)
SQLITE_CREATE = (
    "CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events"
    f" BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END",
    "CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events"
    f" BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END",
)
SQLITE_DROP = (
    "DROP TRIGGER IF EXISTS audit_events_no_update",
    "DROP TRIGGER IF EXISTS audit_events_no_delete",
)


def create_statements(dialect: str) -> tuple[str, ...]:
    return POSTGRES_CREATE if dialect == "postgresql" else SQLITE_CREATE


def drop_statements(dialect: str) -> tuple[str, ...]:
    return POSTGRES_DROP if dialect == "postgresql" else SQLITE_DROP
