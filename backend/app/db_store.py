"""Async PostgreSQL (asyncpg) persistence layer with automatic in-memory fallback.

Covers all 6 tables in `db/schema.sql`:
- `users` (including Guest Mode anchor user so `mentor_threads.user_id` FK stays valid)
- `mentor_threads` (cross-device PC <-> Mobile stateful trust tracking)
- `thread_events` (stores ONLY PII-masked text and structured analysis JSON)
- `artifact_intel` (community SHA-256 / eTLD+1 / OAuth threat intel lookup & upsert)
- `longcon_playbooks` (read seeded playbooks for RAG/matching)
- `security_audit_logs` (read counts/recent logs alongside `app.security.audit.audit_logger`)
"""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from app.engines.static_scanner import normalize_db_category
from app.security.audit import audit_logger
from app.security.auth import hash_password
from app.security.pii_masker import mask_pii_text

GUEST_USER_EMAIL = "guest@mentorshield.local"

# In-memory stores used automatically when PostgreSQL is offline or during unit tests
MEMORY_THREADS: dict[str, dict[str, Any]] = {}
MEMORY_USERS: dict[str, dict[str, Any]] = {}
MEMORY_INTEL: dict[tuple[str, str], dict[str, Any]] = {}


def _valid_uuid_or_none(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        return None


def prepare_asyncpg_pool_kwargs(database_url: str) -> dict[str, Any]:
    """Normalize DSN & pool kwargs for local Postgres, Neon, and Supabase poolers."""
    dsn = database_url.replace("postgresql+asyncpg://", "postgresql://", 1)
    parsed = urlparse(dsn)

    # Strip `channel_binding` query param that some Neon URLs include (unsupported by asyncpg)
    filtered_q = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() != "channel_binding"
    ]
    clean_dsn = urlunparse(parsed._replace(query=urlencode(filtered_q)))

    kwargs: dict[str, Any] = {
        "dsn": clean_dsn,
        "min_size": 1,
        "max_size": 5,
        "timeout": 10.0,
    }
    host = (parsed.hostname or "").lower()
    if parsed.port == 6543 or "pooler." in host:
        # PgBouncer / Supabase Transaction Pooler requires disabling prepared statement cache
        kwargs["statement_cache_size"] = 0
    return kwargs


class HybridDatabaseStore:
    """Unified async store backed by PostgreSQL (`asyncpg`) with automatic in-memory fallback."""

    def __init__(self) -> None:
        self._pool: Any | None = None
        self._guest_user_id: str | None = None

    @property
    def pool(self) -> Any | None:
        return self._pool

    @property
    def is_postgres_connected(self) -> bool:
        return self._pool is not None

    def set_pool(self, pool: Any | None) -> None:
        self._pool = pool
        self._guest_user_id = None

    def clear_memory(self) -> None:
        MEMORY_THREADS.clear()
        MEMORY_USERS.clear()
        MEMORY_INTEL.clear()

    async def _ensure_guest_user_id(self, conn: Any) -> str:
        if self._guest_user_id:
            return self._guest_user_id
        row = await conn.fetchrow("SELECT id::text AS id FROM users WHERE email = $1", GUEST_USER_EMAIL)
        if row:
            self._guest_user_id = row["id"]
            return self._guest_user_id
        locked_hash = hash_password(secrets.token_urlsafe(32))
        inserted = await conn.fetchrow(
            """
            INSERT INTO users (email, password_hash, full_name, major)
            VALUES ($1, $2, 'Guest Student', 'Guest Mode')
            ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
            RETURNING id::text AS id
            """,
            GUEST_USER_EMAIL,
            locked_hash,
        )
        self._guest_user_id = inserted["id"]
        return self._guest_user_id

    # ------------------------------------------------------------------
    # Threads & Events (PC <-> Mobile Sync, PII-Masked Only)
    # ------------------------------------------------------------------

    async def upsert_thread_event(
        self,
        *,
        thread_id: str | None,
        mentor_alias: str,
        platform: str,
        source_device: str,
        event_type: str,
        result: dict[str, Any],
        masked_content: str = "",
        amount_vnd: int = 0,
        owner_user_id: str | None = None,
    ) -> str:
        safe_alias = mask_pii_text(mentor_alias)[:120] or "Mentor"
        safe_content = mask_pii_text(masked_content)[:4000]
        phase = max(1, min(4, int(result.get("current_phase", 4 if result.get("verdict") == "MALICIOUS" else 1))))
        score = max(0, min(100, int(result.get("risk_score", 0))))
        pivot = bool(result.get("pivot_detected")) or (
            event_type in ("artifact", "url") and result.get("verdict") == "MALICIOUS"
        )
        safe_amount = max(0, int(amount_vnd or 0))
        engine_mode = str(result.get("engine_mode") or ("STATIC_SCAN" if event_type in ("artifact", "url") else "RULE_FALLBACK"))[:30]
        now = datetime.now(timezone.utc).isoformat()

        if self._pool is not None:
            try:
                async with self._pool.acquire(timeout=3.0) as conn:
                    uid = _valid_uuid_or_none(owner_user_id) or await self._ensure_guest_user_id(conn)
                    valid_tid = _valid_uuid_or_none(thread_id)
                    existing = None
                    if valid_tid:
                        existing = await conn.fetchrow(
                            "SELECT id::text AS id, current_phase, max_risk_score, pivot_detected FROM mentor_threads WHERE id = $1::uuid",
                            valid_tid,
                        )

                    if existing:
                        tid = existing["id"]
                        await conn.execute(
                            """
                            UPDATE mentor_threads
                            SET current_phase = GREATEST(current_phase, $2),
                                max_risk_score = GREATEST(max_risk_score, $3),
                                pivot_detected = (pivot_detected OR $4),
                                updated_at = NOW()
                            WHERE id = $1::uuid
                            """,
                            tid,
                            phase,
                            score,
                            pivot,
                        )
                    else:
                        row = await conn.fetchrow(
                            """
                            INSERT INTO mentor_threads (
                                user_id, mentor_alias, platform, current_phase, max_risk_score, pivot_detected
                            )
                            VALUES ($1::uuid, $2, $3, $4, $5, $6)
                            RETURNING id::text AS id
                            """,
                            uid,
                            safe_alias,
                            platform[:40],
                            phase,
                            score,
                            pivot,
                        )
                        tid = row["id"]

                    await conn.execute(
                        """
                        INSERT INTO thread_events (
                            thread_id, source_device, event_type, masked_content,
                            detected_phase, amount_vnd, result_json, engine_mode
                        )
                        VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8)
                        """,
                        tid,
                        source_device,
                        event_type,
                        safe_content,
                        phase,
                        safe_amount,
                        json.dumps(result, ensure_ascii=False),
                        engine_mode,
                    )
                    return tid
            except Exception:
                # Graceful fallback to in-memory store if transient DB error occurs
                pass

        tid = thread_id or str(uuid.uuid4())
        thread = MEMORY_THREADS.setdefault(
            tid,
            {
                "id": tid,
                "user_id": owner_user_id,
                "mentor_alias": safe_alias,
                "platform": platform,
                "current_phase": 1,
                "max_risk_score": 0,
                "pivot_detected": False,
                "updated_at": now,
                "events": [],
            },
        )
        thread["current_phase"] = max(thread["current_phase"], phase)
        thread["max_risk_score"] = max(thread["max_risk_score"], score)
        thread["pivot_detected"] = thread["pivot_detected"] or pivot
        thread["updated_at"] = now
        thread["events"].append(
            {
                "source_device": source_device,
                "event_type": event_type,
                "masked_content": safe_content,
                "result": result,
                "created_at": now,
            }
        )
        return tid

    async def list_threads(self, limit: int = 50) -> list[dict[str, Any]]:
        if self._pool is not None:
            try:
                async with self._pool.acquire(timeout=3.0) as conn:
                    rows = await conn.fetch(
                        """
                        SELECT id::text AS id, mentor_alias, platform,
                               current_phase, max_risk_score, pivot_detected, updated_at
                        FROM mentor_threads
                        ORDER BY updated_at DESC
                        LIMIT $1
                        """,
                        limit,
                    )
                    return [
                        {
                            "id": r["id"],
                            "mentor_alias": r["mentor_alias"],
                            "platform": r["platform"],
                            "current_phase": int(r["current_phase"]),
                            "max_risk_score": int(r["max_risk_score"]),
                            "pivot_detected": bool(r["pivot_detected"]),
                            "updated_at": r["updated_at"].isoformat(),
                        }
                        for r in rows
                    ]
            except Exception:
                pass

        return [
            {k: v for k, v in thread.items() if k not in ("events", "user_id")}
            for thread in MEMORY_THREADS.values()
        ]

    async def get_thread(self, thread_id: str) -> dict[str, Any] | None:
        if self._pool is not None:
            valid_tid = _valid_uuid_or_none(thread_id)
            if valid_tid:
                try:
                    async with self._pool.acquire(timeout=3.0) as conn:
                        t_row = await conn.fetchrow(
                            """
                            SELECT id::text AS id, mentor_alias, platform,
                                   current_phase, max_risk_score, pivot_detected, updated_at
                            FROM mentor_threads
                            WHERE id = $1::uuid
                            """,
                            valid_tid,
                        )
                        if not t_row:
                            return None
                        e_rows = await conn.fetch(
                            """
                            SELECT source_device, event_type, masked_content,
                                   detected_phase, amount_vnd, result_json, engine_mode, created_at
                            FROM thread_events
                            WHERE thread_id = $1::uuid
                            ORDER BY created_at ASC
                            """,
                            valid_tid,
                        )
                        events = []
                        for ev in e_rows:
                            res_obj = ev["result_json"]
                            if isinstance(res_obj, str):
                                res_obj = json.loads(res_obj)
                            events.append(
                                {
                                    "source_device": ev["source_device"],
                                    "event_type": ev["event_type"],
                                    "masked_content": ev["masked_content"] or "",
                                    "result": res_obj if isinstance(res_obj, dict) else {},
                                    "created_at": ev["created_at"].isoformat(),
                                }
                            )
                        return {
                            "id": t_row["id"],
                            "mentor_alias": t_row["mentor_alias"],
                            "platform": t_row["platform"],
                            "current_phase": int(t_row["current_phase"]),
                            "max_risk_score": int(t_row["max_risk_score"]),
                            "pivot_detected": bool(t_row["pivot_detected"]),
                            "updated_at": t_row["updated_at"].isoformat(),
                            "events": events,
                        }
                except Exception:
                    pass

        thread = MEMORY_THREADS.get(thread_id)
        if not thread:
            return None
        return {k: v for k, v in thread.items() if k != "user_id"}

    async def get_thread_prior_masked_messages(self, thread_id: str | None, *, limit: int = 12) -> list[str]:
        """Return prior PII-masked text snippets strictly isolated to `thread_id` (never mixes threads)."""
        if not thread_id:
            return []
        detail = await self.get_thread(thread_id)
        if not detail:
            return []
        lines: list[str] = []
        for ev in detail.get("events", []):
            mc = str(ev.get("masked_content") or "").strip()
            if not mc:
                continue
            for ln in mc.splitlines():
                clean = ln.strip()
                if clean:
                    lines.append(clean)
        return lines[-limit:]

    # ------------------------------------------------------------------
    # Community Threat Intel (`artifact_intel`)
    # ------------------------------------------------------------------

    async def lookup_artifact_intel(
        self, indicator_type: str, indicator_value: str
    ) -> dict[str, Any] | None:
        key = (indicator_type, indicator_value.strip().lower())
        if self._pool is not None:
            try:
                async with self._pool.acquire(timeout=3.0) as conn:
                    row = await conn.fetchrow(
                        """
                        SELECT indicator_type, indicator_value, verdict, category, report_count, metadata
                        FROM artifact_intel
                        WHERE indicator_type = $1 AND indicator_value = $2
                        LIMIT 1
                        """,
                        key[0],
                        key[1],
                    )
                    if row:
                        meta = row["metadata"]
                        if isinstance(meta, str):
                            meta = json.loads(meta)
                        return {
                            "indicator_type": row["indicator_type"],
                            "indicator_value": row["indicator_value"],
                            "verdict": row["verdict"],
                            "category": row["category"],
                            "report_count": int(row["report_count"]),
                            "metadata": meta if isinstance(meta, dict) else {},
                        }
            except Exception:
                pass

        return MEMORY_INTEL.get(key)

    async def upsert_artifact_intel(
        self,
        *,
        indicator_type: str,
        indicator_value: str,
        verdict: str,
        category: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        norm_val = indicator_value.strip().lower()[:255]
        safe_cat = normalize_db_category(category)
        safe_verdict = verdict if verdict in ("SAFE", "SUSPICIOUS", "MALICIOUS") else "SUSPICIOUS"
        meta = metadata or {}

        key = (indicator_type, norm_val)
        existing_mem = MEMORY_INTEL.get(key)
        if existing_mem:
            existing_mem["report_count"] = int(existing_mem["report_count"]) + 1
            if safe_verdict == "MALICIOUS":
                existing_mem["verdict"] = "MALICIOUS"
            existing_mem["category"] = safe_cat
        else:
            MEMORY_INTEL[key] = {
                "indicator_type": indicator_type,
                "indicator_value": norm_val,
                "verdict": safe_verdict,
                "category": safe_cat,
                "report_count": 1,
                "metadata": meta,
            }

        if self._pool is not None:
            try:
                async with self._pool.acquire(timeout=3.0) as conn:
                    await conn.execute(
                        """
                        INSERT INTO artifact_intel (
                            indicator_type, indicator_value, verdict, category, report_count, metadata
                        )
                        VALUES ($1, $2, $3, $4, 1, $5::jsonb)
                        ON CONFLICT (indicator_value) DO UPDATE SET
                            verdict = CASE
                                WHEN artifact_intel.verdict = 'MALICIOUS' OR EXCLUDED.verdict = 'MALICIOUS'
                                THEN 'MALICIOUS'
                                ELSE EXCLUDED.verdict
                            END,
                            category = EXCLUDED.category,
                            report_count = artifact_intel.report_count + 1,
                            metadata = artifact_intel.metadata || EXCLUDED.metadata,
                            updated_at = NOW()
                        """,
                        indicator_type,
                        norm_val,
                        safe_verdict,
                        safe_cat,
                        json.dumps(meta, ensure_ascii=False),
                    )
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Long-Con Playbooks & Dashboard Stats
    # ------------------------------------------------------------------

    async def upsert_playbook(self, playbook: dict[str, Any]) -> bool:
        """Persist a newly trained/updated playbook into PostgreSQL `longcon_playbooks` if connected."""
        if self._pool is None:
            return False
        code = str(playbook.get("code") or "").strip().upper()[:64]
        title = mask_pii_text(str(playbook.get("title") or "").strip())[:200]
        if not code or not title:
            return False
        phase_patterns = {
            "scam_category": playbook.get("scam_category", "PSYCHOLOGICAL_MANIPULATION"),
            "severity": playbook.get("severity", "HIGH"),
            "trigger_patterns": list(playbook.get("trigger_patterns") or []),
            "context_patterns": list(playbook.get("context_patterns") or []),
            "example_utterances": list(playbook.get("example_utterances") or []),
        }
        risk_explanation = mask_pii_text(str(playbook.get("risk_explanation") or "").strip())[:500]
        counter_questions = [mask_pii_text(str(q).strip())[:240] for q in (playbook.get("counter_questions") or [])]
        try:
            async with self._pool.acquire(timeout=3.0) as conn:
                await conn.execute(
                    """
                    INSERT INTO longcon_playbooks (code, title, phase_patterns, risk_explanation, counter_questions)
                    VALUES ($1, $2, $3::jsonb, $4, $5::jsonb)
                    ON CONFLICT (code) DO UPDATE SET
                        title = EXCLUDED.title,
                        phase_patterns = EXCLUDED.phase_patterns,
                        risk_explanation = EXCLUDED.risk_explanation,
                        counter_questions = EXCLUDED.counter_questions
                    """,
                    code,
                    title,
                    json.dumps(phase_patterns, ensure_ascii=False),
                    risk_explanation,
                    json.dumps(counter_questions, ensure_ascii=False),
                )
            return True
        except Exception:
            return False

    async def delete_playbook(self, code: str) -> bool:
        if self._pool is None:
            return False
        try:
            async with self._pool.acquire(timeout=3.0) as conn:
                await conn.execute("DELETE FROM longcon_playbooks WHERE code = $1", code.strip().upper()[:64])
            return True
        except Exception:
            return False

    async def fetch_playbooks(self) -> list[dict[str, Any]]:
        if self._pool is None:
            return []
        try:
            async with self._pool.acquire(timeout=3.0) as conn:
                rows = await conn.fetch(
                    """
                    SELECT code, title, phase_patterns, risk_explanation, counter_questions
                    FROM longcon_playbooks
                    ORDER BY code ASC
                    """
                )
                return [
                    {
                        "code": r["code"],
                        "title": r["title"],
                        "phase_patterns": json.loads(r["phase_patterns"]) if isinstance(r["phase_patterns"], str) else r["phase_patterns"],
                        "risk_explanation": r["risk_explanation"],
                        "counter_questions": json.loads(r["counter_questions"]) if isinstance(r["counter_questions"], str) else r["counter_questions"],
                    }
                    for r in rows
                ]
        except Exception:
            return []

    async def get_dashboard_stats(self) -> dict[str, Any]:
        if self._pool is not None:
            try:
                async with self._pool.acquire(timeout=3.0) as conn:
                    total_threads = int(await conn.fetchval("SELECT COUNT(*) FROM mentor_threads") or 0)
                    pivots = int(await conn.fetchval("SELECT COUNT(*) FROM mentor_threads WHERE pivot_detected = TRUE") or 0)
                    dev_rows = await conn.fetch(
                        "SELECT source_device, COUNT(*) AS cnt FROM thread_events GROUP BY source_device"
                    )
                    device_counts = {r["source_device"]: int(r["cnt"]) for r in dev_rows}

                    sec_rows = await conn.fetch(
                        "SELECT event_type, COUNT(*) AS cnt FROM security_audit_logs GROUP BY event_type"
                    )
                    sec_by_type = {r["event_type"]: int(r["cnt"]) for r in sec_rows}
                    sec_total = sum(sec_by_type.values())

                    recent_rows = await conn.fetch(
                        """
                        SELECT event_type, ip_hash, details, created_at
                        FROM security_audit_logs
                        ORDER BY created_at DESC
                        LIMIT 20
                        """
                    )
                    recent_logs = [
                        {
                            "event_type": r["event_type"],
                            "ip_hash": r["ip_hash"],
                            "details": json.loads(r["details"]) if isinstance(r["details"], str) else r["details"],
                            "created_at": r["created_at"].isoformat(),
                        }
                        for r in reversed(recent_rows)
                    ]
                    return {
                        "total_threads": total_threads,
                        "pivots_detected": pivots,
                        "events_by_device": device_counts,
                        "security_blocks": sec_total,
                        "security_blocks_by_type": sec_by_type,
                        "recent_security_logs": recent_logs,
                        "storage_mode": "postgresql",
                    }
            except Exception:
                pass

        device_counts = {}
        pivot_count = 0
        for thread in MEMORY_THREADS.values():
            if thread["pivot_detected"]:
                pivot_count += 1
            for ev in thread["events"]:
                dev = ev["source_device"]
                device_counts[dev] = device_counts.get(dev, 0) + 1

        return {
            "total_threads": len(MEMORY_THREADS),
            "pivots_detected": pivot_count,
            "events_by_device": device_counts,
            "security_blocks": audit_logger.count(),
            "security_blocks_by_type": audit_logger.counts_by_type(),
            "recent_security_logs": audit_logger.recent(20),
            "storage_mode": "memory_fallback",
        }


db_store = HybridDatabaseStore()
