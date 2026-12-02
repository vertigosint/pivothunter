from pathlib import Path


def test_initial_migration_has_entity_unique_constraint() -> None:
    migration = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0001_initial.py"
    text = migration.read_text(encoding="utf-8")
    assert "uq_entity_case_type_value" in text


async def test_metadata_create_all_sqlite(memory_app) -> None:
    _, session_factory = memory_app
    async with session_factory() as session:
        assert session is not None


def _alembic_config(db_path: Path) -> object:
    from alembic.config import Config

    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    cfg.attributes["configure_logger"] = False
    return cfg


def test_migration_upgrade_downgrade_roundtrip(tmp_path: Path) -> None:
    import sqlite3

    from alembic import command

    db_path = tmp_path / "migrate.db"
    cfg = _alembic_config(db_path)

    command.upgrade(cfg, "head")  # type: ignore[arg-type]
    with sqlite3.connect(db_path) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    import tia.db.models  # noqa: F401
    from tia.db.base import Base

    # The migration must create exactly the tables the ORM models declare (no drift).
    assert tables - {"alembic_version"} == set(Base.metadata.tables), tables

    command.downgrade(cfg, "base")  # type: ignore[arg-type]
    with sqlite3.connect(db_path) as conn:
        remaining = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    assert remaining <= {"alembic_version"}
