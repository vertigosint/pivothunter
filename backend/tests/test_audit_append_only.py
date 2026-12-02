"""The audit trail is append-only at the database level (code review F-024)."""

from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DatabaseError

from tia.audit.writer import record_audit
from tia.db.models import AuditEvent, User


async def _one_row(factory: Any, **ids: Any) -> uuid.UUID:
    async with factory() as session:
        row = await record_audit(session, category="test", action="probe", payload={}, **ids)
        await session.commit()
        return row.id


@pytest.mark.parametrize(
    "statement",
    [
        lambda: update(AuditEvent).values(action="rewritten"),
        lambda: delete(AuditEvent),
    ],
    ids=["update", "delete"],
)
async def test_the_database_refuses_to_rewrite_an_audit_row(
    memory_app: Any, statement: Any
) -> None:
    _, factory = memory_app
    await _one_row(factory)
    async with factory() as session:
        with pytest.raises(DatabaseError, match="append-only"):
            await session.execute(statement())
        await session.rollback()
    async with factory() as session:
        assert (await session.scalars(select(AuditEvent.action))).all() == ["probe"]


async def test_a_deleted_user_keeps_its_id_in_the_audit(memory_app: Any) -> None:
    _, factory = memory_app
    async with factory() as session:
        user = User(
            username="gone",
            password_hash="x",
            role="analyst",
            disabled=False,
            totp_secret=None,
            totp_enabled=False,
            failed_logins=0,
            locked_until=None,
            last_login_at=None,
        )
        session.add(user)
        await session.commit()
        user_id = user.id
    await _one_row(factory, user_id=user_id)
    async with factory() as session:
        await session.execute(text("PRAGMA foreign_keys = ON"))
        await session.delete(await session.get(User, user_id))
        await session.commit()
    async with factory() as session:
        assert await session.scalar(select(AuditEvent.user_id)) == user_id


def test_the_migration_installs_the_guard(tmp_path: Path) -> None:
    from alembic.config import Config

    from alembic import command

    backend = Path(__file__).resolve().parents[1]
    db_path = tmp_path / "audit.db"
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")  # type: ignore[arg-type]
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_events (id, case_id, category, action, payload, created_at)"
            " VALUES ('a', 'not-a-case', 'test', 'probe', '{}', '2026-11-22')"
        )
        fks = conn.execute("PRAGMA foreign_key_list(audit_events)").fetchall()
        assert fks == []
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("UPDATE audit_events SET action = 'x'")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM audit_events")
        conn.rollback()
    command.downgrade(cfg, "0012_totp_last_step")  # type: ignore[arg-type]
    with sqlite3.connect(db_path) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert not {n for n in names if n.startswith("audit_events_")}
