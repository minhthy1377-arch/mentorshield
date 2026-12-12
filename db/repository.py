"""
Lightweight PostgreSQL repository helpers (psycopg v3 compatible)
for artifact_intel, longcon_playbooks, and security_audit_logs.
"""

from __future__ import annotations

import json
from typing import Any


def lookup_artifact_intel(conn: Any, indicator_type: str, indicator_value: str) -> dict[str, Any] | None:
    """Query community intel by sha256 / etld_domain / oauth_client."""
    sql = """
        SELECT indicator_type, indicator_value, verdict, category, report_count, metadata
        FROM artifact_intel
        WHERE indicator_type = %s AND indicator_value = %s
        LIMIT 1
    """
    with conn.cursor() as cur:
        cur.execute(sql, (indicator_type, indicator_value))
        row = cur.fetchone()
    if not row:
        return None
    return {
        "indicator_type": row[0],
        "indicator_value": row[1],
        "verdict": row[2],
        "category": row[3],
        "report_count": row[4],
        "metadata": row[5],
    }


_VALID_ARTIFACT_CATEGORIES = {"CLEAN", "INFOSTEALER", "MULE_PORTAL", "OAUTH_PHISH", "UNKNOWN"}
_CATEGORY_ALIASES = {
    "CLEAN_TOOL": "CLEAN",
    "CLEAN_URL": "CLEAN",
    "SPYWARE_APK": "INFOSTEALER",
    "DROPPER": "INFOSTEALER",
    "ARCHIVE_ABUSE": "INFOSTEALER",
    "TYPOSQUATTING": "OAUTH_PHISH",
    "NEW_DOMAIN": "UNKNOWN",
    "SUSPICIOUS_ARTIFACT": "UNKNOWN",
}


def normalize_artifact_category(category: str) -> str:
    """Map scanner sub-categories to schema.sql artifact_intel CHECK values."""
    upper = category.strip().upper()
    if upper in _VALID_ARTIFACT_CATEGORIES:
        return upper
    return _CATEGORY_ALIASES.get(upper, "UNKNOWN")


def upsert_artifact_intel(
    conn: Any,
    indicator_type: str,
    indicator_value: str,
    verdict: str,
    category: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Insert or increment report_count when a malicious/suspicious indicator is confirmed."""
    safe_category = normalize_artifact_category(category)
    sql = """
        INSERT INTO artifact_intel (indicator_type, indicator_value, verdict, category, report_count, metadata)
        VALUES (%s, %s, %s, %s, 1, %s::jsonb)
        ON CONFLICT (indicator_value) DO UPDATE SET
            verdict = CASE
                WHEN artifact_intel.verdict = 'MALICIOUS' OR EXCLUDED.verdict = 'MALICIOUS' THEN 'MALICIOUS'
                ELSE EXCLUDED.verdict
            END,
            category = EXCLUDED.category,
            report_count = artifact_intel.report_count + 1,
            metadata = artifact_intel.metadata || EXCLUDED.metadata
    """
    with conn.cursor() as cur:
        cur.execute(sql, (indicator_type, indicator_value, verdict, safe_category, json.dumps(metadata or {})))
    conn.commit()


_EVENT_TYPE_ALIASES = {
    "PROMPT_INJECTION": "PROMPT_INJECTION_BLOCKED",
    "ZIP_BOMB": "ZIP_BOMB_BLOCKED",
    "ZIP_SLIP": "ZIP_BOMB_BLOCKED",
    "RATE_LIMIT": "RATE_LIMIT_HIT",
    "INVALID_ARTIFACT": "INVALID_UPLOAD_BLOCKED",
}


def normalize_security_event_type(event_type: str) -> str:
    """Normalize scanner/legacy event types to the 6 standard security_audit_logs types."""
    upper = event_type.strip().upper()
    return _EVENT_TYPE_ALIASES.get(upper, upper)


def log_security_event(
    conn: Any,
    event_type: str,
    ip_hash: str,
    details: dict[str, Any],
) -> None:
    """Persist defense telemetry into security_audit_logs."""
    normalized_event = normalize_security_event_type(event_type)
    sql = """
        INSERT INTO security_audit_logs (event_type, ip_hash, details)
        VALUES (%s, %s, %s::jsonb)
    """
    with conn.cursor() as cur:
        cur.execute(sql, (normalized_event, ip_hash, json.dumps(details)))
    conn.commit()


def fetch_playbooks(conn: Any) -> list[dict[str, Any]]:
    """Load seeded Long-Con playbooks for Engine 1 RAG/matching."""
    sql = """
        SELECT code, title, phase_patterns, risk_explanation, counter_questions
        FROM longcon_playbooks
        ORDER BY code ASC
    """
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    return [
        {
            "code": r[0],
            "title": r[1],
            "phase_patterns": r[2],
            "risk_explanation": r[3],
            "counter_questions": r[4],
        }
        for r in rows
    ]
