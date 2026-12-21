"""Database manager providing WAL-mode SQLite sessions, backup, and restore."""

from __future__ import annotations

import logging
import shutil
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from sqlalchemy import Engine, create_engine, event, func, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.database.migrations.runner import run_migrations
from app.database.models import (
    AffectedProduct,
    AssessmentFinding,
    AssessmentSession,
    CPERecord,
    CVERecord,
    CVSSHistory,
    KEVEntry,
    Notification,
    ResearchReference,
    UserNote,
    VerificationResult,
    WatchlistItem,
)

logger = logging.getLogger("cvehunter.database")


class DatabaseManager:
    """Thread-safe SQLite database manager for CVEHUNTER."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine: Engine = self._create_engine(self.db_path)
        self._session_factory = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        self.initialize()

    @staticmethod
    def _create_engine(db_path: Path) -> Engine:
        url = f"sqlite:///{db_path.as_posix()}"
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False, "timeout": 30},
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA journal_mode = WAL")
            cursor.execute("PRAGMA synchronous = NORMAL")
            cursor.execute("PRAGMA busy_timeout = 15000")
            cursor.close()

        return engine

    def initialize(self) -> list[str]:
        """Run idempotent schema creation and migrations."""
        return run_migrations(self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session."""
        sess = self._session_factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def close(self) -> None:
        self.engine.dispose()

    def backup(self, destination: Path | str) -> Path:
        """Create a consistent online SQLite backup using sqlite3.Connection.backup()."""
        dest = Path(destination).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.resolve() == self.db_path.resolve():
            raise ValueError("Backup destination must differ from the active database file.")
        src_conn = sqlite3.connect(str(self.db_path), timeout=30)
        dst_conn = sqlite3.connect(str(dest), timeout=30)
        try:
            with dst_conn:
                src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        logger.info("Database backed up to %s", dest)
        return dest

    def restore(self, backup_file: Path | str) -> Path:
        """Restore the active database from a verified SQLite backup file."""
        src = Path(backup_file).expanduser().resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Backup file not found: {src}")

        # Verify integrity of backup before overwriting live database.
        test_conn = sqlite3.connect(str(src))
        try:
            result = test_conn.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0].lower() != "ok":
                raise ValueError(f"Backup failed integrity check: {result}")
        finally:
            test_conn.close()

        # Keep an automatic safety copy of current DB.
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safety_copy = self.db_path.parent / "backups" / f"pre_restore_{stamp}.db"
        if self.db_path.is_file():
            self.backup(safety_copy)

        self.engine.dispose()
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink()
        shutil.copy2(src, self.db_path)

        self.engine = self._create_engine(self.db_path)
        self._session_factory.configure(bind=self.engine)
        self.initialize()
        logger.info("Database restored from %s (safety copy at %s)", src, safety_copy)
        return safety_copy

    def vacuum_and_optimize(self) -> None:
        with self.engine.begin() as conn:
            conn.execute(text("PRAGMA optimize"))
            conn.execute(text("VACUUM"))

    def stats(self) -> dict[str, int | str]:
        """Return real table row counts and file size."""
        size_bytes = self.db_path.stat().st_size if self.db_path.is_file() else 0
        with self.session() as sess:
            counts = {
                "cve_records": sess.scalar(select(func.count()).select_from(CVERecord)) or 0,
                "affected_products": sess.scalar(select(func.count()).select_from(AffectedProduct)) or 0,
                "cpe_records": sess.scalar(select(func.count()).select_from(CPERecord)) or 0,
                "kev_entries": sess.scalar(select(func.count()).select_from(KEVEntry)) or 0,
                "assessment_sessions": sess.scalar(select(func.count()).select_from(AssessmentSession)) or 0,
                "assessment_findings": sess.scalar(select(func.count()).select_from(AssessmentFinding)) or 0,
                "verification_results": sess.scalar(select(func.count()).select_from(VerificationResult)) or 0,
                "research_references": sess.scalar(select(func.count()).select_from(ResearchReference)) or 0,
                "watchlist": sess.scalar(select(func.count()).select_from(WatchlistItem)) or 0,
                "notifications": sess.scalar(select(func.count()).select_from(Notification)) or 0,
                "user_notes": sess.scalar(select(func.count()).select_from(UserNote)) or 0,
                "cvss_history": sess.scalar(select(func.count()).select_from(CVSSHistory)) or 0,
                "db_path": str(self.db_path),
                "size_bytes": size_bytes,
            }
        return counts
