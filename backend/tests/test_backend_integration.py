"""Integration tests for all 3 connected backend pieces:
1. Unified `scanner/` + Security Guards via FastAPI
2. Async `db_store` (PC <-> Mobile sync, community `artifact_intel`, Cloud Postgres DSN prep)
3. Telegram Companion Bot & PII-masked Buddy Alert dispatch
"""

from __future__ import annotations

import asyncio
import io
import sys
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

from app.config import settings
from app.db_store import MEMORY_INTEL, db_store, prepare_asyncpg_pool_kwargs
from app.main import app
from app.security.audit import audit_logger
from app.security.middleware import global_rate_limiter
from app.services.telegram_bot import handle_telegram_update, send_buddy_alert_telegram

VALID_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"


class _FakeHttpResponse:
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code


class _FakeAsyncClient:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []

    async def post(self, url: str, json: dict) -> _FakeHttpResponse:
        self.sent.append((url, json))
        return _FakeHttpResponse(200)


class BackendIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        global_rate_limiter.reset()
        audit_logger.clear()
        db_store.clear_memory()
        self.client = TestClient(app)

    # ------------------------------------------------------------------
    # Piece 1: Unified `scanner/` (Binary AXML + Leetspeak) + Hard Gates
    # ------------------------------------------------------------------
    def test_unified_scanner_catches_binary_axml_apk_and_populates_intel(self) -> None:
        # Simulate Android binary AXML (UTF-16LE embedded permission strings)
        axml_payload = (
            b"\x03\x00\x08\x00"
            + "android.permission.READ_SMS\x00".encode("utf-16-le")
            + "android.permission.BIND_ACCESSIBILITY_SERVICE\x00".encode("utf-16-le")
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml_payload)

        res = self.client.post(
            "/api/v1/analyze/artifact",
            files={"file": ("chamcong_binary.apk", buf.getvalue(), "application/vnd.android.package-archive")},
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["verdict"], "MALICIOUS")
        self.assertGreaterEqual(body["risk_score"], 80)
        self.assertTrue(body["zero_retention_verified"])

        # Auto-populated community intel should now recognize the SHA-256 on second upload
        key = ("sha256", body["sha256"])
        self.assertIn(key, MEMORY_INTEL)
        res2 = self.client.post(
            "/api/v1/analyze/artifact",
            files={"file": ("renamed_copy.apk", buf.getvalue(), "application/vnd.android.package-archive")},
        )
        self.assertEqual(res2.status_code, 200)
        rule_ids = {f["rule_id"] for f in res2.json()["findings"]}
        self.assertIn("COMMUNITY_KNOWN_MALWARE_HASH", rule_ids)
        self.assertEqual(MEMORY_INTEL[key]["report_count"], 2)

    def test_unified_url_scanner_catches_leetspeak_bank_typosquatting_and_blocks_cgnat(self) -> None:
        typo = self.client.post(
            "/api/v1/analyze/url",
            json={"url": "https://vietc0mbank-xacminh.top/ekyc"},
        )
        self.assertEqual(typo.status_code, 200)
        body = typo.json()
        self.assertEqual(body["verdict"], "MALICIOUS")
        self.assertGreaterEqual(body["risk_score"], 75)

        # Hard SSRF guard still blocks CGNAT 100.64.0.1 with HTTP 400 + SSRF_BLOCKED
        cgnat = self.client.post(
            "/api/v1/analyze/url",
            json={"url": "http://100.64.0.1/internal"},
        )
        self.assertEqual(cgnat.status_code, 400)
        self.assertEqual(audit_logger.counts_by_type().get("SSRF_BLOCKED"), 1)

    # ------------------------------------------------------------------
    # Piece 2: Cross-Device Thread Sync (PC -> Mobile) + Cloud DSN Prep
    # ------------------------------------------------------------------
    def test_cross_device_thread_sync_masks_pii_and_updates_dashboard(self) -> None:
        # Day 1-7 on PC Web (SAFE)
        r1 = self.client.post(
            "/api/v1/analyze/thread",
            json={
                "mentor_alias": "Anh Nam 0912.345.678",
                "platform": "zalo",
                "source_device": "pc_web",
                "messages": [
                    {"timestamp": "2026-12-01", "text": "Anh review CV miễn phí cho em nhé."},
                    {"timestamp": "2026-12-07", "text": "Anh gửi 400k tiền công, STK em là 1023456789 đúng không?"},
                ],
            },
        )
        self.assertEqual(r1.status_code, 200)
        tid = r1.json()["thread_id"]
        self.assertEqual(r1.json()["verdict"], "SAFE")

        # Day 14 on Mobile PWA (Phase 4 Pivot)
        r2 = self.client.post(
            "/api/v1/analyze/thread",
            json={
                "thread_id": tid,
                "mentor_alias": "Anh Nam 0912.345.678",
                "platform": "zalo",
                "source_device": "mobile_pwa",
                "messages": [
                    {"timestamp": "2026-12-14", "text": "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ chạy Ads 15 triệu và gửi CCCD 079204001234."}
                ],
            },
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["verdict"], "DANGER")

        # Thread detail reflects BOTH pc_web and mobile_pwa with ZERO leaked PII
        detail = self.client.get(f"/api/v1/threads/{tid}").json()
        self.assertTrue(detail["pivot_detected"])
        self.assertEqual(detail["current_phase"], 4)
        self.assertNotIn("0912.345.678", detail["mentor_alias"])
        devices = [ev["source_device"] for ev in detail["events"]]
        self.assertEqual(devices, ["pc_web", "mobile_pwa"])
        serialized = str(detail)
        self.assertNotIn("1023456789", serialized)
        self.assertNotIn("079204001234", serialized)

        dash = self.client.get("/api/v1/dashboard").json()
        self.assertEqual(dash["events_by_device"].get("pc_web"), 1)
        self.assertEqual(dash["events_by_device"].get("mobile_pwa"), 1)

    def test_prepare_asyncpg_pool_kwargs_handles_neon_and_supabase(self) -> None:
        neon = prepare_asyncpg_pool_kwargs(
            "postgresql+asyncpg://u:p@ep-cool.ap-southeast-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
        )
        self.assertTrue(neon["dsn"].startswith("postgresql://"))
        self.assertIn("sslmode=require", neon["dsn"])
        self.assertNotIn("channel_binding", neon["dsn"])
        self.assertGreaterEqual(neon["timeout"], 10.0)

        supa = prepare_asyncpg_pool_kwargs(
            "postgresql://postgres.abc:secret@aws-0-ap-southeast-1.pooler.supabase.com:6543/postgres"
        )
        self.assertEqual(supa.get("statement_cache_size"), 0)

    # ------------------------------------------------------------------
    # Piece 3: Telegram Companion Bot & PII-Masked Buddy Alert Dispatch
    # ------------------------------------------------------------------
    def test_auto_guardian_alert_only_sends_for_opted_in_phase4_pivot(self) -> None:
        payload = {
            "mentor_alias": "Anh Nam 0912.345.678",
            "platform": "zalo",
            "source_device": "pc_ext",
            "guardian_auto_enabled": True,
            "guardian_chat_id": "123456789",
            "messages": [
                {
                    "timestamp": "2026-12-12",
                    "text": "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ cá nhân chạy Ads 15 triệu.",
                    "amount_vnd": 15000000,
                }
            ],
        }

        with patch(
            "app.main.send_buddy_alert_telegram",
            new=AsyncMock(return_value=(True, "[MentorShield] masked", 2)),
        ) as sender:
            res = self.client.post("/api/v1/analyze/thread", json=payload)

        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["verdict"], "DANGER")
        self.assertEqual(body["guardian_auto_status"], "sent")
        sender.assert_awaited_once()
        serialized = str(body)
        self.assertNotIn("0912.345.678", serialized)

    def test_auto_guardian_alert_does_not_send_without_explicit_opt_in(self) -> None:
        payload = {
            "mentor_alias": "Anh Nam",
            "platform": "zalo",
            "source_device": "pc_web",
            "messages": [
                {
                    "timestamp": "2026-12-12",
                    "text": "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ cá nhân chạy Ads 15 triệu.",
                    "amount_vnd": 15000000,
                }
            ],
        }

        with patch(
            "app.main.send_buddy_alert_telegram",
            new=AsyncMock(return_value=(True, "[MentorShield] masked", 0)),
        ) as sender:
            res = self.client.post("/api/v1/analyze/thread", json=payload)

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["guardian_auto_status"], "threshold_not_met")
        sender.assert_not_awaited()

    def test_telegram_bot_handles_chat_url_ssrf_and_zero_retention_photos(self) -> None:
        # 1. /start onboarding
        start_reply = asyncio.run(handle_telegram_update({"message": {"text": "/start", "from": {"first_name": "An"}}}))
        self.assertIsNotNone(start_reply)
        assert start_reply is not None
        self.assertIn("MentorShield", start_reply)

        # 2. Forwarded Long-Con Phase 4 chat
        scam_reply = asyncio.run(
            handle_telegram_update(
                {
                    "message": {
                        "text": "Tuần trước anh chuyển 400k.\nHôm nay giữ kín đừng kể với lớp, em đứng tên gắn thẻ cá nhân chạy Ads 15 triệu.",
                        "from": {"first_name": "SinhVien"},
                    }
                }
            )
        )
        assert scam_reply is not None
        self.assertIn("ĐIỂM GÃY PHA 4", scam_reply)
        self.assertIn("Câu hỏi phản biện", scam_reply)

        # 3. SSRF link blocked & logged
        ssrf_reply = asyncio.run(
            handle_telegram_update(
                {"message": {"text": "http://169.254.169.254/latest/meta-data/", "from": {"first_name": "SV"}}}
            )
        )
        assert ssrf_reply is not None
        self.assertIn("SSRF", ssrf_reply)
        self.assertEqual(audit_logger.counts_by_type().get("SSRF_BLOCKED"), 1)

        # 4. Fake PNG photo blocked via Magic Bytes
        fake_photo_reply = asyncio.run(
            handle_telegram_update(
                {"message": {"photo": [{"file_id": "abc"}], "caption": "test", "from": {"first_name": "SV"}}},
                photo_bytes_override=b"MZ-fake-image-payload",
            )
        )
        assert fake_photo_reply is not None
        self.assertIn("Magic Bytes", fake_photo_reply)
        self.assertEqual(audit_logger.counts_by_type().get("INVALID_UPLOAD_BLOCKED"), 1)

        # 5. Valid PNG photo + Phase 4 caption -> DANGER + Zero-Retention
        ok_photo_reply = asyncio.run(
            handle_telegram_update(
                {
                    "message": {
                        "photo": [{"file_id": "ok1"}],
                        "caption": "Em chụp 2 mặt CCCD quay mặt trái phải và gửi mã OTP kích hoạt nhé",
                        "from": {"first_name": "SV"},
                    }
                },
                photo_bytes_override=VALID_PNG,
            )
        )
        assert ok_photo_reply is not None
        self.assertIn("ĐIỂM GÃY PHA 4", ok_photo_reply)
        self.assertIn("Zero-Retention", ok_photo_reply)

    def test_telegram_buddy_alert_masks_all_pii_before_sending(self) -> None:
        fake_client = _FakeAsyncClient()
        patched_settings = replace(
            settings,
            telegram_bot_token="123456:TEST_TOKEN",
            default_buddy_chat_id="99887766",
        )
        with patch("app.services.telegram_bot.settings", patched_settings):
            dispatched, masked_text, redactions = asyncio.run(
                send_buddy_alert_telegram(
                    "Mentor đòi CCCD 079204001234, mã OTP là 482910 và STK 19034567890123",
                    mentor_alias="Anh Nam 0912.345.678",
                    client=fake_client,
                )
            )

        self.assertTrue(dispatched)
        self.assertGreaterEqual(redactions, 4)
        self.assertEqual(len(fake_client.sent), 1)
        sent_payload = fake_client.sent[0][1]["text"]
        for secret in ("079204001234", "482910", "19034567890123", "0912.345.678"):
            self.assertNotIn(secret, sent_payload)
            self.assertNotIn(secret, masked_text)


if __name__ == "__main__":
    unittest.main()
