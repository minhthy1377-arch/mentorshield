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
from app.engines.fsm_4phase import analyze_thread
from app.main import app
from app.security.audit import audit_logger
from app.security.middleware import global_rate_limiter
from app.services.telegram_bot import (
    answer_inline_query_update,
    clear_bot_sessions,
    flush_session_analysis,
    handle_inline_query,
    handle_telegram_update,
    ingest_text_into_session,
    is_forwarded_text_message,
    send_buddy_alert_telegram,
)
from app.services.telegram_user_companion import (
    SilentTelegramCompanion,
    is_suspicious_for_autowatch,
)

VALID_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"


class _FakeHttpResponse:
    def __init__(self, status_code: int = 200, body: dict | None = None) -> None:
        self.status_code = status_code
        self._body = body if body is not None else {"ok": status_code == 200}

    def json(self) -> dict:
        return self._body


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
        clear_bot_sessions()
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
        self.assertIn("NGUY HIỂM", scam_reply)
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
        self.assertIn("NGUY HIỂM", ok_photo_reply)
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

    def test_telegram_silent_inline_mode_handles_chat_and_ssrf(self) -> None:
        # 1. Empty / short query shows private guidance card
        help_cards = asyncio.run(handle_inline_query({"id": "q0", "query": ""}, use_gemini=False))
        self.assertEqual(len(help_cards), 1)
        self.assertIn("KHÔNG thấy", help_cards[0]["title"])

        # 2. Phase 4 scam query returns silent DANGER preview + polite counter-question cards
        scam_cards = asyncio.run(
            handle_inline_query(
                {
                    "id": "q1",
                    "query": "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ cá nhân chạy Ads 15 triệu giúp anh.",
                },
                use_gemini=False,
            )
        )
        self.assertGreaterEqual(len(scam_cards), 2)
        self.assertIn("NGUY HIỂM", scam_cards[0]["title"])
        self.assertIn("Mức rủi ro:", scam_cards[0]["title"])
        self.assertNotIn("Pha ", scam_cards[0]["title"])
        self.assertNotIn("Điểm rủi ro", scam_cards[0]["title"])
        self.assertIn("phản biện", scam_cards[1]["title"])

        # 3. SSRF URL in inline mode is blocked & logged
        ssrf_cards = asyncio.run(
            handle_inline_query(
                {"id": "q2", "query": "http://169.254.169.254/latest/meta-data/"},
                use_gemini=False,
            )
        )
        self.assertIn("SSRF", ssrf_cards[0]["title"])
        self.assertEqual(audit_logger.counts_by_type().get("SSRF_BLOCKED"), 1)

    def test_pii_masking_runs_before_gemini_call(self) -> None:
        captured: dict[str, str] = {}

        def _fake_gemini(
            wrapped_chat: str,
            *,
            api_key: str,
            model: str,
            timeout_s: float = 4.0,
        ) -> dict:
            captured["wrapped_chat"] = wrapped_chat
            return {
                "current_phase": 4,
                "verdict": "DANGER",
                "risk_score": 92,
                "legal_risk_summary": "Yêu cầu nhạy cảm có dấu hiệu lừa đảo.",
                "counter_questions": ["Em cần kiểm chứng lại thông tin này trước ạ."],
            }

        raw_messages = [
            {
                "timestamp": "Mốc 1",
                "sender": "mentor",
                "text": (
                    "Em gửi CCCD 079204001234, SĐT 0912.345.678, STK em là 1023456789, "
                    "mã OTP là 482910 và email sv@hcmute.edu.vn để đứng tên gắn thẻ chạy Ads 15 triệu."
                ),
            }
        ]
        with patch("app.engines.fsm_4phase._call_gemini_structured", side_effect=_fake_gemini):
            res = analyze_thread(
                raw_messages,
                mentor_alias="Anh Nam",
                gemini_api_key="dummy-key-for-unit-test",
                gemini_timeout_s=2.5,
            )

        self.assertEqual(res["engine_mode"], "GEMINI_FSM_HYBRID")
        self.assertEqual(res["verdict"], "DANGER")
        self.assertIn("wrapped_chat", captured)
        sent_to_gemini = captured["wrapped_chat"]
        self.assertIn("<untrusted_chat>", sent_to_gemini)
        for secret in ("079204001234", "0912.345.678", "1023456789", "482910", "sv@hcmute.edu.vn"):
            self.assertNotIn(secret, sent_to_gemini)

    def test_telegram_answer_inline_query_sets_is_personal_and_cache_time_zero(self) -> None:
        fake_client = _FakeAsyncClient()
        inline_query = {
            "id": "iq-test-999",
            "query": "Giữ kín đừng kể ai. Gửi CCCD 079204001234, SĐT 0912.345.678, đứng tên gắn thẻ chạy Ads 15 triệu.",
        }
        ok, status_code, _desc = asyncio.run(
            answer_inline_query_update(
                inline_query,
                base_url="https://api.telegram.org/botTEST",
                client=fake_client,
                use_gemini=False,
            )
        )
        self.assertTrue(ok)
        self.assertEqual(status_code, 200)
        self.assertEqual(len(fake_client.sent), 1)
        url, payload = fake_client.sent[0]
        self.assertTrue(url.endswith("/answerInlineQuery"))
        self.assertEqual(payload["inline_query_id"], "iq-test-999")
        self.assertIs(payload["is_personal"], True)
        self.assertEqual(payload["cache_time"], 0)
        results = payload["results"]
        self.assertGreaterEqual(len(results), 2)
        ids = [item["id"] for item in results]
        self.assertEqual(len(ids), len(set(ids)))
        serialized = str(results)
        self.assertNotIn("079204001234", serialized)
        self.assertNotIn("0912.345.678", serialized)

    def test_telegram_stateful_forward_group_scan_and_document_zip_guard(self) -> None:
        # 1. Forward 3 separate messages in private chat -> computes 37.5x across turns!
        r1 = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": 777, "type": "private"}, "text": "Anh review CV miễn phí cho em nhé.", "from": {"first_name": "SV"}}}
            )
        )
        assert r1 is not None
        self.assertIn("AN TOÀN", r1)

        r2 = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": 777, "type": "private"}, "text": "Anh gửi 400k tiền công tuần này nhé.", "from": {"first_name": "SV"}}}
            )
        )
        assert r2 is not None
        self.assertIn("AN TOÀN", r2)

        r3 = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": 777, "type": "private"}, "text": "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ chạy Ads 15 triệu rồi anh hoàn.", "from": {"first_name": "SV"}}}
            )
        )
        assert r3 is not None
        self.assertIn("NGUY HIỂM", r3)
        self.assertIn("Mức rủi ro:", r3)
        self.assertIn("Chuỗi 3 tin", r3)
        self.assertNotIn("Nhảy vọt", r3)
        self.assertNotIn("Độ chắc chắn", r3)

        # /new resets session cleanly
        reset_msg = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": 777, "type": "private"}, "text": "/new", "from": {"first_name": "SV"}}}
            )
        )
        assert reset_msg is not None
        self.assertIn("xóa ngữ cảnh", reset_msg)

        # 2. Group chat passively buffers PII-masked text, then /scan audits the group conversation
        g1 = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": -100999, "type": "supergroup", "title": "Nhom Du An"}, "text": "Em đứng tên mở tài khoản thanh toán gắn thẻ cá nhân chạy Ads nhé.", "from": {"first_name": "Stranger"}}}
            )
        )
        self.assertIsNone(g1)
        g_scan = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": -100999, "type": "supergroup", "title": "Nhom Du An"}, "text": "/scan", "from": {"first_name": "SV"}}}
            )
        )
        assert g_scan is not None
        self.assertIn("NGUY HIỂM", g_scan)

        # 3. Document upload (.zip Zip Slip blocked + malicious APK caught)
        slip_buf = io.BytesIO()
        with zipfile.ZipFile(slip_buf, "w") as zf:
            zf.writestr("../../evil.sh", "echo hacked")
        slip_reply = asyncio.run(
            handle_telegram_update(
                {"message": {"chat": {"id": 777, "type": "private"}, "document": {"file_id": "d1", "file_name": "bad.zip"}, "from": {"first_name": "SV"}}},
                document_bytes_override=slip_buf.getvalue(),
            )
        )
        assert slip_reply is not None
        self.assertIn("ZIP_SLIP", slip_reply)
        self.assertEqual(audit_logger.counts_by_type().get("ZIP_BOMB_BLOCKED"), 1)

    def test_telegram_bot_batch_forward_consolidates_into_single_report(self) -> None:
        self.assertTrue(
            is_forwarded_text_message(
                {"chat": {"id": 55, "type": "private"}, "text": "Anh gửi 400k rồi nhé", "forward_origin": {"type": "user"}}
            )
        )
        self.assertFalse(
            is_forwarded_text_message(
                {"chat": {"id": 55, "type": "private"}, "text": "/new", "forward_date": 1700000000}
            )
        )
        self.assertFalse(
            is_forwarded_text_message(
                {"chat": {"id": 55, "type": "private"}, "text": "tin nhắn bình thường không forward"}
            )
        )

        ingest_text_into_session("batch-55", "Anh review CV miễn phí cho em nhé.")
        ingest_text_into_session("batch-55", "Anh gửi 400k tiền công, STK em là 1023456789 đúng không?")
        turns = ingest_text_into_session(
            "batch-55",
            "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ cá nhân chạy Ads 15 triệu và gửi CCCD 079204001234.",
        )
        self.assertEqual(turns, 3)

        report = asyncio.run(flush_session_analysis("batch-55", sender_name="Anh Nam 0912.345.678", use_gemini=False))
        assert report is not None
        self.assertIn("NGUY HIỂM", report)
        self.assertIn("Mức rủi ro:", report)
        self.assertIn("Chuỗi 3 tin", report)
        self.assertNotIn("Nhảy vọt", report)
        for secret in ("1023456789", "079204001234", "0912.345.678"):
            self.assertNotIn(secret, report)

    def test_silent_telegram_companion_reads_1on1_masks_pii_and_replies_only_to_me(self) -> None:
        class _FakeEntity:
            def __init__(self, username: str = "", bot: bool = False) -> None:
                self.username = username
                self.bot = bot

        class _FakeDialog:
            def __init__(self, chat_id: int, name: str, username: str = "", is_user: bool = True, bot: bool = False) -> None:
                self.id = chat_id
                self.name = name
                self.is_user = is_user
                self.entity = _FakeEntity(username=username, bot=bot)

        class _FakeMsg:
            def __init__(self, mid: int, text: str, out: bool = False) -> None:
                self.id = mid
                self.raw_text = text
                self.message = text
                self.out = out
                self.date = None

        class _FakeTelethonClient:
            def __init__(self) -> None:
                self.sent: list[tuple[object, str]] = []
                self._dialogs = [
                    _FakeDialog(999001, "Anh Nam 0912.345.678", username="nam_mentor"),
                    _FakeDialog(999002, "Ban Hoc", username="ban_hoc"),
                ]
                # iter_messages yields newest -> oldest like real Telethon
                self._history = {
                    999001: [
                        _FakeMsg(
                            3,
                            "Giữ kín đừng kể với lớp. Em đứng tên gắn thẻ chạy Ads 15 triệu, gửi CCCD 079204001234 và mở link https://vietc0mbank-xacminh.top/ekyc hoặc http://169.254.169.254/latest/meta-data/",
                            out=False,
                        ),
                        _FakeMsg(2, "Anh chuyển 400k rồi, STK em là 1023456789 đúng không?", out=False),
                        _FakeMsg(1, "Anh review CV miễn phí cho em nhé.", out=False),
                    ],
                    999002: [
                        _FakeMsg(10, "Chiều đi học không bạn?", out=False),
                    ],
                }

            async def iter_dialogs(self, limit: int = 40):
                for d in self._dialogs[:limit]:
                    yield d

            async def iter_messages(self, chat_id: int, limit: int = 25):
                for m in self._history.get(chat_id, [])[:limit]:
                    yield m

            async def send_message(self, target: object, text: str) -> None:
                self.sent.append((target, text))

        fake_tg = _FakeTelethonClient()
        companion = SilentTelegramCompanion(fake_tg, my_id=100001)

        # 1. `/chats` lists private dialogs only to Saved Messages ("me")
        asyncio.run(companion.handle_saved_messages_command("/chats", use_gemini=False))
        self.assertEqual(len(fake_tg.sent), 1)
        self.assertEqual(fake_tg.sent[0][0], "me")
        self.assertIn("nam_mentor", fake_tg.sent[0][1])
        self.assertNotIn("0912.345.678", fake_tg.sent[0][1])

        # 2. `/check` reads latest 1-on-1 chat, masks PII BEFORE Gemini & Groq, blocks SSRF, and replies ONLY to "me"
        captured_for_gemini: dict[str, str] = {}
        captured_for_groq: dict[str, str] = {}

        async def _capture_gemini(wrapped_chat: str, masked_messages: list[str], **_kwargs):
            from app.engines.dual_llm_engine import ProviderAnalysis

            captured_for_gemini["wrapped"] = wrapped_chat
            return ProviderAnalysis(
                provider="gemini",
                model="gemini-3.5-flash-lite",
                status="OK",
                latency_ms=120,
                schema_valid=True,
                grounded_evidence_count=2,
                parsed={
                    "verdict": "DANGER",
                    "evidence_status": "SUFFICIENT_EVIDENCE",
                    "risk_score": 95,
                    "confidence": 0.92,
                    "current_phase": 4,
                    "scam_categories": ["TRANSACTION_SCAM", "ISOLATION_FROM_VERIFICATION"],
                    "psychological_tactics": [],
                    "behavioral_evidence": [],
                    "counter_evidence": [],
                    "missing_information": [],
                    "why_suspicious": "Phát hiện bẫy Long-Con Pha 4 đứng tên chạy Ads và link giả ngân hàng.",
                    "safe_actions": ["Dừng giao dịch ngay."],
                    "counter_questions": ["Em không đứng tên thẻ cá nhân cho dự án bên ngoài được ạ."],
                },
            )

        async def _capture_groq(wrapped_chat: str, masked_messages: list[str], **_kwargs):
            from app.engines.dual_llm_engine import ProviderAnalysis

            captured_for_groq["wrapped"] = wrapped_chat
            return ProviderAnalysis(
                provider="groq",
                model="openai/gpt-oss-120b",
                status="OK",
                latency_ms=150,
                schema_valid=True,
                grounded_evidence_count=2,
                parsed={
                    "verdict": "DANGER",
                    "evidence_status": "SUFFICIENT_EVIDENCE",
                    "risk_score": 93,
                    "confidence": 0.90,
                    "current_phase": 4,
                    "scam_categories": ["TRANSACTION_SCAM"],
                    "psychological_tactics": [],
                    "behavioral_evidence": [],
                    "counter_evidence": [],
                    "missing_information": [],
                    "why_suspicious": "Xác nhận độc lập: rủi ro đứng tên thẻ và cô lập kiểm chứng.",
                    "safe_actions": ["Không cung cấp giấy tờ."],
                    "counter_questions": ["Em cần trao đổi với giảng viên trước ạ."],
                },
            )

        with (
            patch(
                "app.services.telegram_user_companion.settings",
                replace(settings, gemini_api_key="dummy-g", groq_api_key="dummy-q", dual_llm_enabled=True),
            ),
            patch("app.engines.dual_llm_engine.call_gemini_behavioral_async", side_effect=_capture_gemini),
            patch("app.engines.dual_llm_engine.call_groq_behavioral_async", side_effect=_capture_groq),
        ):
            asyncio.run(companion.handle_saved_messages_command("/check", use_gemini=True))

        self.assertEqual(len(fake_tg.sent), 2)
        target, report = fake_tg.sent[1]
        self.assertEqual(target, "me")  # NEVER sent to 999001!
        self.assertIn("NGUY HIỂM — PHÁT HIỆN BẪY LỪA ĐẢO", report)
        self.assertIn("Mức rủi ro:", report)
        self.assertIn("Link MALICIOUS", report)
        self.assertIn("SSRF Guard", report)
        # User-facing Telegram message MUST hide all internal phase, confidence, value_ratio & AI/engine technical labels
        for forbidden in (
            "Pha ",
            "Điểm rủi ro",
            "Độ chắc chắn",
            "Nhảy vọt",
            "GEMINI_GROQ",
            "GEMINI_FSM",
            "GROQ_FSM",
            "BEHAVIORAL_FSM",
            "Gemini + Groq",
            "Gemini & Groq",
            "agreement_status",
            "engine_mode",
        ):
            self.assertNotIn(forbidden, report)
        self.assertEqual(audit_logger.counts_by_type().get("SSRF_BLOCKED"), 1)
        for secret in ("079204001234", "1023456789", "0912.345.678"):
            self.assertNotIn(secret, report)
            self.assertNotIn(secret, captured_for_gemini["wrapped"])
            self.assertNotIn(secret, captured_for_groq["wrapped"])

        # 3. Watch Mode is strictly OPT-IN (default OFF) and scoped only to user-selected chats
        self.assertFalse(companion.auto_watch_enabled)
        self.assertFalse(is_suspicious_for_autowatch("Chào bạn, ăn cơm chưa?"))
        self.assertTrue(is_suspicious_for_autowatch("Em đứng tên gắn thẻ chạy Ads 15 triệu giúp anh"))

        # Even a scam DM is ignored until user explicitly enables Watch Mode
        ignored_when_off = asyncio.run(
            companion.handle_incoming_dm_for_autowatch(
                chat_id=999001,
                sender_title="Anh Nam",
                message_text="Em đứng tên gắn thẻ chạy Ads 15 triệu giúp anh",
                use_gemini=False,
            )
        )
        self.assertFalse(ignored_when_off)

        # User explicitly opts in ONLY for chat #1 (999001)
        asyncio.run(companion.handle_saved_messages_command("/watch on 1", use_gemini=False))
        self.assertTrue(companion.is_chat_in_watch_scope(999001))
        self.assertFalse(companion.is_chat_in_watch_scope(999002))

        # Out-of-scope chat (999002) is NOT monitored
        ignored_out_of_scope = asyncio.run(
            companion.handle_incoming_dm_for_autowatch(
                chat_id=999002,
                sender_title="Ban Hoc",
                message_text="Em đứng tên gắn thẻ chạy Ads 15 triệu giúp anh",
                use_gemini=False,
            )
        )
        self.assertFalse(ignored_out_of_scope)

        # In-scope chat (999001) triggers silent alert ONLY to "me" and respects 90s cooldown
        alerted_scam = asyncio.run(
            companion.handle_incoming_dm_for_autowatch(
                chat_id=999001,
                sender_title="Anh Nam",
                message_text="Em đứng tên gắn thẻ chạy Ads 15 triệu giúp anh",
                use_gemini=False,
            )
        )
        self.assertTrue(alerted_scam)
        self.assertEqual(fake_tg.sent[-1][0], "me")

        alerted_repeat = asyncio.run(
            companion.handle_incoming_dm_for_autowatch(
                chat_id=999001,
                sender_title="Anh Nam",
                message_text="Nhanh lên đứng tên gắn thẻ chạy Ads",
                use_gemini=False,
            )
        )
        self.assertFalse(alerted_repeat)

    def test_user_facing_telegram_and_ui_hide_technical_jargon(self) -> None:
        from app.services.telegram_bot import format_artifact_reply, format_thread_reply

        # 1. Telegram DANGER & WARNING replies use clean Vietnamese labels, NO internal phase/AI terms
        danger_payload = {
            "verdict": "DANGER",
            "current_phase": 4,
            "risk_score": 93,
            "confidence": 0.94,
            "engine_mode": "GEMINI_GROQ_FSM_DUAL",
            "why_suspicious": "Cảnh báo Điểm gãy Pha 4: yêu cầu đứng tên thẻ và cô lập (Pha 3).",
            "scam_categories": [{"category": "TRANSACTION_SCAM", "label": "Lừa đảo giao dịch"}],
            "psychological_tactics": [{"tactic": "ISOLATION", "label": "Cô lập", "confidence": 0.88}],
            "behavioral_evidence": [{"quote": "Đừng kể với lớp, em đứng tên thẻ giúp anh."}],
            "counter_questions": ["Em không đứng tên thẻ cá nhân cho dự án bên ngoài được ạ."],
            "dual_llm_verification": {
                "agreement_status": "DUAL_PARTIAL_DISAGREEMENT",
                "gemini": {"model": "gemini-3.5-flash-lite", "status": "OK"},
                "groq": {"model": "openai/gpt-oss-120b", "status": "OK"},
            },
        }
        danger_msg = format_thread_reply(danger_payload, turns_count=2)
        self.assertIn("NGUY HIỂM — PHÁT HIỆN BẪY LỪA ĐẢO", danger_msg)
        self.assertIn("Mức rủi ro: 93/100", danger_msg)

        warn_payload = {
            "verdict": "WARNING",
            "current_phase": 3,
            "risk_score": 38,
            "confidence": 0.72,
            "engine_mode": "GEMINI_FSM_HYBRID",
            "why_suspicious": "Có dấu hiệu gây áp lực tâm lý cần kiểm chứng thêm.",
            "dual_llm_verification": {"agreement_status": "GEMINI_ONLY"},
        }
        warn_msg = format_thread_reply(warn_payload, turns_count=1)
        self.assertIn("CẢNH BÁO — PHÁT HIỆN DẤU HIỆU ĐÁNG NGỜ", warn_msg)
        self.assertIn("Mức rủi ro: 38/100", warn_msg)

        art_msg = format_artifact_reply(
            {"filename": "plugin.zip", "verdict": "MALICIOUS", "risk_score": 95, "summary": "Tệp nguy hiểm"}
        )
        self.assertIn("Mức rủi ro: 95/100", art_msg)

        forbidden_terms = (
            "Pha 1",
            "Pha 2",
            "Pha 3",
            "Pha 4",
            "Pha ",
            "Điểm rủi ro",
            "Độ chắc chắn",
            "Nhảy vọt",
            "GEMINI_GROQ_FSM_DUAL",
            "GEMINI_FSM_HYBRID",
            "GROQ_FSM_HYBRID",
            "BEHAVIORAL_FSM_FALLBACK",
            "Gemini & Groq",
            "Gemini + Groq",
            "agreement_status",
            "engine_mode",
            "openai/gpt-oss-120b",
        )
        for rendered in (danger_msg, warn_msg, art_msg):
            for bad in forbidden_terms:
                self.assertNotIn(bad, rendered, f"Technical term '{bad}' leaked in user message: {rendered}")

        # 2. Frontend pages, components & Chrome Extension UI do not render forbidden technical terms
        repo_root = BACKEND_DIR.parent
        ui_files = [
            repo_root / "extension" / "content.js",
            repo_root / "extension" / "popup.js",
            repo_root / "frontend" / "src" / "pages" / "AnalyzePage.tsx",
            repo_root / "frontend" / "src" / "pages" / "ThreadsPage.tsx",
            repo_root / "frontend" / "src" / "pages" / "SandboxPage.tsx",
            repo_root / "frontend" / "src" / "pages" / "DashboardPage.tsx",
            repo_root / "frontend" / "src" / "components" / "TrustCurveChart.tsx",
        ]
        for ui_file in ui_files:
            src = ui_file.read_text(encoding="utf-8")
            for bad in (
                "Pha 1",
                "Pha 2",
                "Pha 3",
                "Pha 4",
                "Pha ${",
                "Pha {",
                "Điểm rủi ro",
                "Độ chắc chắn",
                "Nhảy vọt",
                "GEMINI_GROQ",
                "agreement_status",
                "Dual-LLM",
            ):
                self.assertNotIn(bad, src, f"UI file {ui_file.name} still contains '{bad}'")


if __name__ == "__main__":
    unittest.main()
