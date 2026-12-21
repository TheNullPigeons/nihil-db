from __future__ import annotations

import fcntl
import sqlite3
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from nihil_db.config import ensure_home, load_config, save_config


_engines: dict[tuple[Path, bool], Engine] = {}


def get_engine(write: bool = False) -> Engine:
    db_path = load_config().db_path
    key = (db_path, write)
    if key not in _engines:
        # Teammates share one SQLite file: wait for their write lock instead of failing after 5s.
        engine = create_engine(f"sqlite:///{db_path}", future=True, connect_args={"timeout": 30})
        if write:
            # BEGIN IMMEDIATE takes the write lock before the first read. With the default deferred
            # BEGIN, two concurrent imports both find a host missing, and the second INSERT fails.
            @event.listens_for(engine, "connect")
            def _driver_autocommit(dbapi_connection, _record) -> None:
                dbapi_connection.isolation_level = None  # let the event below issue BEGIN

            @event.listens_for(engine, "begin")
            def _begin_immediate(connection) -> None:
                connection.exec_driver_sql("BEGIN IMMEDIATE")

        _engines[key] = engine
    return _engines[key]


_migrated: set[Path] = set()


def head_revision() -> str:
    # Revision ids equal their file names (enforced by a test), so the newest file is the head.
    versions = resources.files("nihil_db").joinpath("alembic", "versions")
    return max(entry.name[:-3] for entry in versions.iterdir() if entry.name[:4].isdigit() and entry.name.endswith(".py"))


def _is_current(db_path: Path) -> bool:
    """True when the database is already at the head revision: Alembic need not even load."""
    if not db_path.is_file():
        return False
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
    except sqlite3.Error:
        return False
    return row is not None and row[0] == head_revision()


@contextmanager
def _migration_lock(db_path: Path):
    """Serialize migrations across processes sharing the database (teammates on one NIHIL_DB_HOME):
    two concurrent Alembic upgrades crash one of them and leave two rows in alembic_version."""
    try:
        handle = open(db_path.parent / ".nihil-db.migrate.lock", "a")
    except OSError:  # read-only directory: init_db falls back to a writable home anyway
        yield
        return
    with handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def init_db() -> None:
    # Migrations are checked once per database per process: nearly every
    # service call runs this, and Alembic costs milliseconds each time.
    cfg = load_config()
    if cfg.db_path in _migrated:
        return
    if _is_current(cfg.db_path):
        _migrated.add(cfg.db_path)
        return
    from alembic import command  # ~75 ms of imports, only paid when a migration is due
    from alembic.config import Config

    migration_dir = resources.files("nihil_db").joinpath("alembic")

    def _run(db_path: Path) -> None:
        alembic_cfg = Config()
        alembic_cfg.set_main_option("script_location", str(migration_dir))
        alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")
        engine = create_engine(f"sqlite:///{db_path}", future=True)
        db_inspector = inspect(engine)
        has_alembic = db_inspector.has_table("alembic_version")
        has_legacy_schema = db_inspector.has_table("workspaces")
        if has_legacy_schema and not has_alembic:
            # Created before Alembic adoption, so it holds the initial schema only.
            command.stamp(alembic_cfg, "0001_initial")
        try:
            command.upgrade(alembic_cfg, "head")
        except OperationalError as exc:
            if "already exists" in str(exc).lower():
                command.stamp(alembic_cfg, "head")
                return
            raise

    try:
        with _migration_lock(cfg.db_path):
            # Re-check under the lock: a teammate's process may have just migrated it.
            if not _is_current(cfg.db_path):
                _run(cfg.db_path)
        _migrated.add(cfg.db_path)
    except OperationalError as exc:
        if "readonly" in str(exc).lower():
            # Move to a writable fallback when the historical path is not writable.
            new_db = ensure_home() / "nihil-db.db"
            cfg.db_path = new_db
            save_config(cfg)
            _run(new_db)
            _migrated.add(new_db)
            return
        raise


def get_session(write: bool = False) -> Session:
    """A session; write=True for read-then-write work (upserts), which must hold the write lock."""
    return Session(bind=get_engine(write), future=True)
