"""Standardized Security Audit Logger for PostgreSQL (`security_audit_logs`) + in-memory fallback.

Standard event types:
- PROMPT_INJECTION_BLOCKED
- SSRF_BLOCKED
- ZIP_BOMB_BLOCKED
- RATE_LIMIT_HIT
- BUDDY_ALERT_SENT
- INVALID_UPLOAD_BLOCKED
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any, Literal

from app.security.auth import hash_ip
from app.security.pii_masker import mask_pii_text

AuditEventType = Literal[
    "PROMPT_INJECTION_BLOCKED",
    "SSRF_BLOCKED",
    "ZIP_BOMB_BLOCKED",
    "RATE_LIMIT_HIT",
    "BUDDY_ALERT_SENT",
    "INVALID_UPLOAD_BLOCKED",
]

VALID_AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "PROMPT_INJECTION_BLOCKED",
        "SSRF_BLOCKED",
        "ZIP_BOMB_BLOCKED",
        "RATE_LIMIT_HIT",
        "BUDDY_ALERT_SENT",
        "INVALID_UPLOAD_BLOCKED",
    }
)


def normalize_zip_event_type(zip_event_type: str) -> AuditEventType:
    """Map low-level ZipSecurityError event types to standardized audit event types."""
    if zip_event_type in ("ZIP_BOMB", "ZIP_SLIP"):
        return "ZIP_BOMB_BLOCKED"
    return "INVALID_UPLOAD_BLOCKED"


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Redact any accidental PII inside string fields before persisting audit details."""
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, val in details.items():
        if isinstance(val, str):
            clean[key] = mask_pii_text(val)[:300]
        elif isinstance(val, (int, float, bool)) or val is None:
            clean[key] = val
        elif isinstance(val, list):
            clean[key] = [
                mask_pii_text(item)[:160] if isinstance(item, str) else item
                for item in val[:10]
            ]
        else:
            clean[key] = mask_pii_text(str(val))[:200]
    return clean


class SecurityAuditLogger:
    """Dual-mode security audit logger (in-memory ring buffer + asyncpg PostgreSQL)."""

    def __init__(self, max_memory_entries: int = 1000) -> None:
        self._records: deque[dict[str, Any]] = deque(maxlen=max_memory_entries)
        self._db_pool: Any | None = None

    def set_db_pool(self, pool: Any | None) -> None:
        self._db_pool = pool

    def _build_entry(
        self,
        event_type: AuditEventType,
        client_ip: str = "unknown",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if event_type not in VALID_AUDIT_EVENT_TYPES:
            raise ValueError(f"Unsupported security audit event_type: {event_type!r}")
        return {
            "event_type": event_type,
            "ip_hash": hash_ip(client_ip),
            "details": _sanitize_details(details),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    async def _persist_to_postgres(self, entry: dict[str, Any]) -> None:
        if self._db_pool is None:
            return
        try:
            async with self._db_pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO security_audit_logs (event_type, ip_hash, details)
                    VALUES ($1, $2, $3::jsonb)
                    """,
                    entry["event_type"],
                    entry["ip_hash"],
                    json.dumps(entry["details"], ensure_ascii=False),
                )
        except Exception:
            # Never crash API request path if optional DB audit write fails
            return

    def record(
        self,
        event_type: AuditEventType,
        *,
        client_ip: str = "unknown",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an audit event synchronously (and schedule async PostgreSQL insert if available)."""
        entry = self._build_entry(event_type, client_ip=client_ip, details=details)
        self._records.append(entry)

        if self._db_pool is not None:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self._persist_to_postgres(entry))
            except RuntimeError:
                pass
        return entry

    async def record_async(
        self,
        event_type: AuditEventType,
        *,
        client_ip: str = "unknown",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an audit event and await PostgreSQL persistence when a pool is attached."""
        entry = self._build_entry(event_type, client_ip=client_ip, details=details)
        self._records.append(entry)
        await self._persist_to_postgres(entry)
        return entry

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        items = list(self._records)
        return items[-limit:]

    def count(self) -> int:
        return len(self._records)

    def counts_by_type(self) -> dict[str, int]:
        return dict(Counter(r["event_type"] for r in self._records))

    def clear(self) -> None:
        self._records.clear()


audit_logger = SecurityAuditLogger()


def log_security_event(
    event_type: AuditEventType,
    *,
    client_ip: str = "unknown",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper around the global SecurityAuditLogger."""
    return audit_logger.record(event_type, client_ip=client_ip, details=details)
