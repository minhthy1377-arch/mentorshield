"""FastAPI application entrypoint for MentorShield / PivotGuard."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.engines.fsm_4phase import analyze_thread
from app.engines.static_scanner import scan_artifact_bytes, scan_url
from app.schemas import AnalyzeThreadRequest, AnalyzeUrlRequest
from app.security.ssrf_guard import SSRFBlockedError
from app.security.zip_guard import MAX_UPLOAD_BYTES, ZipSecurityError

app = FastAPI(
    title="MentorShield API",
    version="1.0.0",
    description="Stateful 4-Phase Trust Tracker & Static Onboarding Scanner",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# In-memory store for rapid hackathon/dev run before PostgreSQL pool is wired
_THREADS: dict[str, dict[str, Any]] = {}
_AUDIT_LOGS: list[dict[str, Any]] = []


def _hash_ip(request: Request) -> str:
    host = request.client.host if request.client else "unknown"
    return hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]


def _log_security_event(request: Request, event_type: str, details: dict[str, Any]) -> None:
    _AUDIT_LOGS.append(
        {
            "event_type": event_type,
            "ip_hash": _hash_ip(request),
            "details": details,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )


def _upsert_thread_event(
    *,
    thread_id: str | None,
    mentor_alias: str,
    platform: str,
    source_device: str,
    event_type: str,
    result: dict[str, Any],
) -> str:
    tid = thread_id or str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    thread = _THREADS.setdefault(
        tid,
        {
            "id": tid,
            "mentor_alias": mentor_alias,
            "platform": platform,
            "current_phase": 1,
            "max_risk_score": 0,
            "pivot_detected": False,
            "updated_at": now,
            "events": [],
        },
    )
    phase = int(result.get("current_phase", thread["current_phase"]))
    score = int(result.get("risk_score", 0))
    thread["current_phase"] = max(thread["current_phase"], phase)
    thread["max_risk_score"] = max(thread["max_risk_score"], score)
    thread["pivot_detected"] = thread["pivot_detected"] or bool(result.get("pivot_detected"))
    thread["updated_at"] = now
    thread["events"].append(
        {
            "source_device": source_device,
            "event_type": event_type,
            "result": result,
            "created_at": now,
        }
    )
    return tid


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/analyze/thread")
async def analyze_thread_endpoint(
    payload: AnalyzeThreadRequest, request: Request
) -> dict[str, Any]:
    result = analyze_thread(
        [m.model_dump() for m in payload.messages],
        mentor_alias=payload.mentor_alias,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
    )
    if result["prompt_injection_detected"]:
        _log_security_event(
            request,
            "PROMPT_INJECTION",
            {"mentor_alias": payload.mentor_alias, "source_device": payload.source_device},
        )
    tid = _upsert_thread_event(
        thread_id=payload.thread_id,
        mentor_alias=payload.mentor_alias,
        platform=payload.platform,
        source_device=payload.source_device,
        event_type="text",
        result=result,
    )
    result["thread_id"] = tid
    return result


@app.post("/api/v1/analyze/artifact")
async def analyze_artifact_endpoint(
    request: Request,
    file: UploadFile = File(...),
    thread_id: str | None = Form(default=None),
    source_device: str = Form(default="pc_web"),
) -> dict[str, Any]:
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        _log_security_event(
            request,
            "ZIP_BOMB",
            {"filename": file.filename, "size_bytes": len(raw_bytes)},
        )
        raise HTTPException(status_code=413, detail="Uploaded artifact exceeds 10MB limit.")

    try:
        result = scan_artifact_bytes(file.filename or "upload.bin", raw_bytes)
    except ZipSecurityError as exc:
        _log_security_event(
            request,
            exc.event_type,
            {"filename": file.filename, "detail": exc.detail},
        )
        raise HTTPException(status_code=400, detail=exc.detail) from exc
    finally:
        del raw_bytes  # Zero-retention: release payload from memory immediately

    if thread_id and thread_id in _THREADS:
        _upsert_thread_event(
            thread_id=thread_id,
            mentor_alias=_THREADS[thread_id]["mentor_alias"],
            platform=_THREADS[thread_id]["platform"],
            source_device=source_device,
            event_type="artifact",
            result=result,
        )
    result["thread_id"] = thread_id
    return result


@app.post("/api/v1/analyze/url")
async def analyze_url_endpoint(
    payload: AnalyzeUrlRequest, request: Request
) -> dict[str, Any]:
    try:
        result = scan_url(payload.url)
    except SSRFBlockedError as exc:
        _log_security_event(
            request,
            "SSRF_BLOCKED",
            {"url": payload.url[:200], "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=f"Blocked unsafe URL: {exc}") from exc

    if payload.thread_id and payload.thread_id in _THREADS:
        _upsert_thread_event(
            thread_id=payload.thread_id,
            mentor_alias=_THREADS[payload.thread_id]["mentor_alias"],
            platform=_THREADS[payload.thread_id]["platform"],
            source_device=payload.source_device,
            event_type="url",
            result=result,
        )
    result["thread_id"] = payload.thread_id
    return result


@app.get("/api/v1/threads")
async def list_threads() -> list[dict[str, Any]]:
    return [
        {k: v for k, v in thread.items() if k != "events"}
        for thread in _THREADS.values()
    ]


@app.get("/api/v1/threads/{thread_id}")
async def get_thread(thread_id: str) -> dict[str, Any]:
    thread = _THREADS.get(thread_id)
    if not thread:
        raise HTTPException(status_code=404, detail="Mentor thread not found.")
    return thread


@app.get("/api/v1/dashboard")
async def dashboard_stats() -> dict[str, Any]:
    device_counts: dict[str, int] = {}
    pivot_count = 0
    for thread in _THREADS.values():
        if thread["pivot_detected"]:
            pivot_count += 1
        for ev in thread["events"]:
            dev = ev["source_device"]
            device_counts[dev] = device_counts.get(dev, 0) + 1

    return {
        "total_threads": len(_THREADS),
        "pivots_detected": pivot_count,
        "events_by_device": device_counts,
        "security_blocks": len(_AUDIT_LOGS),
        "recent_security_logs": _AUDIT_LOGS[-20:],
    }
