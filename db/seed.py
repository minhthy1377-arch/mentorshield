"""
Seed script for PivotGuard / MentorShield PostgreSQL database.
Applies db/schema.sql and db/seed_playbooks.sql idempotently.

Usage:
    set DATABASE_URL=postgresql://postgres:postgres@localhost:5432/pivotguard
    python -m db.seed
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BASE_DIR / "schema.sql"
SEED_PATH = BASE_DIR / "seed_playbooks.sql"


def load_sql(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _normalize_sync_dsn(dsn: str) -> str:
    """Allow both postgresql:// and backend's postgresql+asyncpg:// DSN formats."""
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


def run_seed(database_url: str | None = None) -> None:
    raw_dsn = database_url or os.getenv("DATABASE_URL")
    if not raw_dsn:
        raise RuntimeError(
            "DATABASE_URL is not set. Example: "
            "postgresql://postgres:postgres@localhost:5432/pivotguard"
        )
    dsn = _normalize_sync_dsn(raw_dsn)

    schema_sql = load_sql(SCHEMA_PATH)
    seed_sql = load_sql(SEED_PATH)

    try:
        import psycopg  # psycopg v3

        with psycopg.connect(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(schema_sql)
                cur.execute(seed_sql)
            conn.commit()
        print("[db.seed] Applied schema.sql and seed_playbooks.sql via psycopg3.")
        return
    except ImportError:
        pass

    try:
        import psycopg2  # psycopg2 fallback

        conn = psycopg2.connect(dsn)
        try:
            with conn.cursor() as cur:
                cur.execute(schema_sql)
                cur.execute(seed_sql)
            conn.commit()
        finally:
            conn.close()
        print("[db.seed] Applied schema.sql and seed_playbooks.sql via psycopg2.")
        return
    except ImportError as exc:
        raise RuntimeError(
            "Neither 'psycopg' nor 'psycopg2' is installed. "
            "Install one with: pip install psycopg[binary]"
        ) from exc


if __name__ == "__main__":
    run_seed()
