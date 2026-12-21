"""Versioned migration runner executed safely on database initialization."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import Engine, text

logger = logging.getLogger("cvehunter.migrations")

MigrationFn = Callable[[Engine], None]


def _ensure_column(engine: Engine, table: str, column: str, definition: str) -> None:
    """Add a column to an existing SQLite table if missing (idempotent)."""
    with engine.begin() as conn:
        cols = [row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()]
        if cols and column not in cols:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {definition}"))
            logger.info("Added column %s.%s", table, column)


def _migration_001_initial_schema(engine: Engine) -> None:
    from app.database.models import Base

    Base.metadata.create_all(bind=engine)


def _migration_002_ensure_indexes_and_fts_columns(engine: Engine) -> None:
    """Ensure forward-compatible columns and supplementary indexes exist."""
    _ensure_column(engine, "assessment_findings", "cvss_vector", "VARCHAR(256)")
    _ensure_column(engine, "watchlist", "last_seen_signature", "VARCHAR(256)")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_refs_cve_type "
                "ON research_references (cve_id, source_type)"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_verif_target_ts "
                "ON verification_results (target, timestamp)"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_findings_sev_status "
                "ON assessment_findings (severity, remediation_status)"
            )
        )


MIGRATIONS: list[tuple[int, str, MigrationFn]] = [
    (1, "initial_schema", _migration_001_initial_schema),
    (2, "supplementary_indexes_and_columns", _migration_002_ensure_indexes_and_fts_columns),
]


def run_migrations(engine: Engine) -> list[str]:
    """Run all pending schema migrations and record applied versions."""
    applied_now: list[str] = []
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name VARCHAR(200) NOT NULL,
                    applied_at DATETIME NOT NULL
                )
                """
            )
        )
        rows = conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        applied_versions = {int(r[0]) for r in rows}

    for version, name, fn in MIGRATIONS:
        if version in applied_versions:
            continue
        logger.info("Applying database migration %03d: %s", version, name)
        fn(engine)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, name, applied_at) "
                    "VALUES (:v, :n, :t)"
                ),
                {"v": version, "n": name, "t": datetime.now(timezone.utc).isoformat()},
            )
        applied_now.append(f"{version:03d}_{name}")
    return applied_now
