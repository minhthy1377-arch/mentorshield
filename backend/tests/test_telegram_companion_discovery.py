"""Tests for Telegram User Companion Conversation Discovery, Pagination, Filters, Archive & Mapping."""

from __future__ import annotations

import asyncio
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.telegram_user_companion import SilentTelegramCompanion


class _FakeEntity:
    def __init__(self, *, eid: int, username: str = "", bot: bool = False, first_name: str = "", megagroup: bool = False) -> None:
        self.id = eid
        self.username = username
        self.bot = bot
        self.first_name = first_name
        self.last_name = ""
        self.megagroup = megagroup


class _FakeDialog:
    def __init__(
        self,
        *,
        chat_id: int,
        name: str,
        username: str = "",
        is_user: bool = True,
        is_group: bool = False,
        is_channel: bool = False,
        bot: bool = False,
        date: datetime | None = None,
        unread_count: int = 0,
        archived: bool = False,
        pinned: bool = False,
        secret_last_msg_text: str = "PRIVATE_SECRET_BODY_DO_NOT_SHOW",
    ) -> None:
        self.id = chat_id
        self.name = name
        self.title = name
        self.is_user = is_user
        self.is_group = is_group
        self.is_channel = is_channel
        self.date = date
        self.unread_count = unread_count
        self.archived = archived
        self.pinned = pinned
        self.entity = _FakeEntity(eid=chat_id, username=username, bot=bot, first_name=name)
        self.message = type("Msg", (), {"date": date, "raw_text": secret_last_msg_text})()


class _FakeMsg:
    def __init__(self, mid: int, text: str, *, out: bool = False, date: datetime | None = None) -> None:
        self.id = mid
        self.raw_text = text
        self.message = text
        self.out = out
        self.date = date


class _RichFakeTelethonClient:
    """Simulates Telethon's `iter_dialogs(limit, archived, ignore_migrated)`, `iter_messages`, `get_entity`."""

    def __init__(self) -> None:
        self.active_dialogs: list[_FakeDialog] = []
        self.archived_dialogs: list[_FakeDialog] = []
        self.histories: dict[int, list[_FakeMsg]] = {}
        self.entities_by_username: dict[str, _FakeEntity] = {}
        self.sent: list[tuple[object, str]] = []
        self.audited_chat_ids: list[int] = []
        self.read_ack_called: bool = False

    async def iter_dialogs(
        self,
        limit: int | None = None,
        *,
        archived: bool | None = None,
        ignore_migrated: bool = False,
    ):
        if archived is True:
            pool = list(self.archived_dialogs)
        elif archived is False:
            pool = list(self.active_dialogs)
        else:
            pool = list(self.active_dialogs) + list(self.archived_dialogs)

        count = 0
        for d in pool:
            yield d
            count += 1
            if limit is not None and count >= limit:
                break

    async def iter_messages(self, chat_id: int, limit: int = 25):
        self.audited_chat_ids.append(chat_id)
        for m in self.histories.get(chat_id, [])[:limit]:
            yield m

    async def get_entity(self, key: str):
        clean = key.lstrip("@").lower()
        if clean in self.entities_by_username:
            return self.entities_by_username[clean]
        raise ValueError("Entity not found")

    async def send_message(self, target: object, text: str) -> None:
        self.sent.append((target, text))

    async def send_read_acknowledge(self, *args, **kwargs) -> None:
        self.read_ack_called = True


class TelegramCompanionDiscoveryTests(unittest.TestCase):
    def _build_realistic_client(self) -> _RichFakeTelethonClient:
        client = _RichFakeTelethonClient()
        base_now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)

        # Put 45 old pinned Channels, Groups, and Bots FIRST (simulating the real bug where limit=40 starved personal chats!)
        for i in range(1, 21):
            client.active_dialogs.append(
                _FakeDialog(
                    chat_id=-1002000 - i,
                    name=f"Channel Tin Tuc {i}",
                    is_user=False,
                    is_group=False,
                    is_channel=True,
                    pinned=(i <= 5),
                    date=base_now - timedelta(days=10 + i),
                )
            )
        for i in range(1, 16):
            # Supergroup in Telethon has BOTH is_group=True AND is_channel=True!
            client.active_dialogs.append(
                _FakeDialog(
                    chat_id=-1003000 - i,
                    name=f"Nhom Hoc Tap {i}",
                    username=f"nhom_{i}",
                    is_user=False,
                    is_group=True,
                    is_channel=True,
                    date=base_now - timedelta(hours=30 + i),
                    unread_count=2 if i == 1 else 0,
                )
            )
        for i in range(1, 11):
            client.active_dialogs.append(
                _FakeDialog(
                    chat_id=5000 + i,
                    name=f"Helper Bot {i}",
                    username=f"helper_{i}_bot",
                    is_user=True,
                    bot=True,
                    date=base_now - timedelta(hours=20 + i),
                    unread_count=1 if i == 1 else 0,
                )
            )

        # Now add 24 personal user chats AFTER those 45 non-user dialogs!
        for i in range(1, 25):
            client.active_dialogs.append(
                _FakeDialog(
                    chat_id=10000 + i,
                    name=f"Nguoi Dung {i:02d}" + (" 0912.345.678" if i == 1 else ""),
                    username=f"user_{i:02d}",
                    is_user=True,
                    bot=False,
                    date=base_now - timedelta(minutes=i * 5),
                    unread_count=3 if i in (1, 2) else 0,
                )
            )
            client.histories[10000 + i] = [
                _FakeMsg(1, f"Tin nhan cua user {i:02d}", out=False, date=base_now - timedelta(minutes=i * 5))
            ]

        # Add a BRAND-NEW Archived personal chat (e.g., Auto-Archived stranger!) that is NEWER than everything else!
        client.archived_dialogs.append(
            _FakeDialog(
                chat_id=29999,
                name="Nguoi La Luu Tru",
                username="stranger_archived",
                is_user=True,
                bot=False,
                archived=True,
                date=base_now + timedelta(minutes=2),
                unread_count=4,
            )
        )
        client.histories[29999] = [
            _FakeMsg(
                2,
                "Em khong tin anh a? Dung ke voi gia dinh, qua Telegram nhan rieng cho kin xong xoa lich su chat di nhe. CCCD 079204001234",
                out=False,
                date=base_now + timedelta(minutes=2),
            ),
            _FakeMsg(
                1,
                "Nhin em co tiem nang khac han cac ban, anh quy em nen muon keo em vao co hoi hiem doi doi.",
                out=False,
                date=base_now + timedelta(minutes=1),
            ),
        ]

        # Older @username reachable only via get_entity
        client.entities_by_username["old_mentor_handle"] = _FakeEntity(
            eid=88888, username="old_mentor_handle", first_name="Old Mentor"
        )
        client.histories[88888] = [
            _FakeMsg(1, "Anh review CV mien phi cho em nhe.", out=False, date=base_now - timedelta(days=30))
        ]
        return client

    def test_chats_fetches_fresh_past_40_non_users_includes_archived_and_paginates(self) -> None:
        client = self._build_realistic_client()
        comp = SilentTelegramCompanion(client, my_id=1)

        # 1. `/chats` -> 20 most recent personal users (including Archived stranger at #1!), sorted by timestamp
        asyncio.run(comp.handle_saved_messages_command("/chats", use_gemini=False))
        page1 = client.sent[-1][1]
        self.assertEqual(client.sent[-1][0], "me")
        self.assertIn("Trang 1/2", page1)
        self.assertIn("1–20/25", page1)
        # Archived newest stranger appears right at #1 with [Lưu trữ] & unread count!
        self.assertIn("1. 👤 Cá nhân | Nguoi La Luu Tru (@stranger_archived) [Lưu trữ]", page1)
        self.assertIn("4 chưa đọc", page1)
        # PII in display name is masked & private message body is NEVER leaked in `/chats`!
        self.assertNotIn("0912.345.678", page1)
        self.assertNotIn("PRIVATE_SECRET_BODY_DO_NOT_SHOW", page1)
        self.assertFalse(client.read_ack_called)

        # 2. `/chats next` -> Page 2 shows items 21..25 (no truncation at 8!)
        asyncio.run(comp.handle_saved_messages_command("/chats next", use_gemini=False))
        page2 = client.sent[-1][1]
        self.assertIn("Trang 2/2", page2)
        self.assertIn("21–25/25", page2)
        self.assertIn("25. 👤 Cá nhân | Nguoi Dung 24 (@user_24)", page2)

        # 3. Past last page handles gracefully
        asyncio.run(comp.handle_saved_messages_command("/chats next", use_gemini=False))
        self.assertIn("trang cuối", client.sent[-1][1])

        # 4. Brand-new conversation appears IMMEDIATELY when calling `/chats` or `/refresh` (zero stale cache!)
        newer_ts = datetime(2026, 12, 12, 12, 30, tzinfo=timezone.utc)
        client.active_dialogs.append(
            _FakeDialog(
                chat_id=30001,
                name="Nguoi Moi Nhan Vua Xong",
                username="brand_new_chat",
                is_user=True,
                date=newer_ts,
                unread_count=1,
            )
        )
        asyncio.run(comp.handle_saved_messages_command("/refresh", use_gemini=False))
        refreshed = client.sent[-1][1]
        self.assertIn("1. 👤 Cá nhân | Nguoi Moi Nhan Vua Xong (@brand_new_chat)", refreshed)
        self.assertIn("1–20/26", refreshed)

    def test_chat_filters_all_users_bots_groups_unread_archived(self) -> None:
        client = self._build_realistic_client()
        comp = SilentTelegramCompanion(client, my_id=1)

        # `/chats bots` -> ONLY bots
        asyncio.run(comp.handle_saved_messages_command("/chats bots", use_gemini=False))
        bots_msg = client.sent[-1][1]
        self.assertIn("🤖 Bot", bots_msg)
        self.assertNotIn("👤 Cá nhân", bots_msg)
        self.assertNotIn("👥 Nhóm", bots_msg)

        # `/chats groups` -> ONLY groups (supergroups properly classified as group!)
        asyncio.run(comp.handle_saved_messages_command("/chats groups", use_gemini=False))
        groups_msg = client.sent[-1][1]
        self.assertIn("👥 Nhóm | Nhom Hoc Tap 1", groups_msg)
        self.assertNotIn("📢 Kênh", groups_msg)
        self.assertNotIn("👤 Cá nhân", groups_msg)

        # `/chats unread` -> ONLY unread dialogs across all types
        asyncio.run(comp.handle_saved_messages_command("/chats unread", use_gemini=False))
        unread_msg = client.sent[-1][1]
        self.assertIn("Nguoi La Luu Tru", unread_msg)
        self.assertIn("Helper Bot 1", unread_msg)
        self.assertIn("Nhom Hoc Tap 1", unread_msg)
        self.assertNotIn("Nguoi Dung 03", unread_msg)

        # `/chats all` -> includes users, bots, groups, channels with pagination (total = 70 -> 4 pages)
        asyncio.run(comp.handle_saved_messages_command("/chats all", use_gemini=False))
        all_msg = client.sent[-1][1]
        self.assertIn("Trang 1/4", all_msg)
        self.assertIn("1–20/70", all_msg)

        # `/chats archived` -> ONLY archived chats
        asyncio.run(comp.handle_saved_messages_command("/chats archived", use_gemini=False))
        arch_msg = client.sent[-1][1]
        self.assertIn("Nguoi La Luu Tru", arch_msg)
        self.assertNotIn("Nguoi Dung 01", arch_msg)

    def test_check_by_index_preserves_exact_displayed_peer_mapping_and_runs_behavioral_ai(self) -> None:
        client = self._build_realistic_client()
        comp = SilentTelegramCompanion(client, my_id=1)

        # Display Page 1: #1 = 29999 (Nguoi La Luu Tru), #2 = 10001 (Nguoi Dung 01)
        asyncio.run(comp.handle_saved_messages_command("/chats", use_gemini=False))
        self.assertEqual(comp.displayed_index_map[1].chat_id, 29999)
        self.assertEqual(comp.displayed_index_map[2].chat_id, 10001)

        # Simulate a brand-new dialog arriving BEFORE the user types `/check 1` or `/check 2`
        client.active_dialogs.append(
            _FakeDialog(
                chat_id=44444,
                name="Someone Arrived Later",
                username="late_arrival",
                is_user=True,
                date=datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc),
            )
        )

        # `/check 1` MUST still audit chat_id=29999 (the EXACT #1 displayed!), NOT 44444!
        asyncio.run(comp.handle_saved_messages_command("/check 1", use_gemini=False))
        self.assertEqual(client.audited_chat_ids[-1], 29999)
        report = client.sent[-1][1]
        self.assertEqual(client.sent[-1][0], "me")
        # Verifies Behavioral Intelligence caught indirect NO-financial-keyword manipulation & masked PII!
        self.assertIn("Nguoi La Luu Tru", report)
        self.assertTrue("NGUY HIỂM" in report or "CẢNH BÁO" in report)
        self.assertNotIn("079204001234", report)
        self.assertFalse(client.read_ack_called)

        # Out-of-range `/check 99` refuses cleanly without auditing any peer
        prev_audits = len(client.audited_chat_ids)
        asyncio.run(comp.handle_saved_messages_command("/check 99", use_gemini=False))
        self.assertEqual(len(client.audited_chat_ids), prev_audits)
        self.assertIn("không nằm trong danh sách vừa hiển thị", client.sent[-1][1])

        # `/check @old_mentor_handle` resolves via get_entity even outside recent dialogs
        asyncio.run(comp.handle_saved_messages_command("/check @old_mentor_handle", use_gemini=False))
        self.assertEqual(client.audited_chat_ids[-1], 88888)
        self.assertIn("Old Mentor", client.sent[-1][1])

        # `/help` documents all newly added commands
        asyncio.run(comp.handle_saved_messages_command("/help", use_gemini=False))
        help_text = client.sent[-1][1]
        for cmd in ("/chats all", "/chats users", "/chats bots", "/chats groups", "/chats unread", "/chats next", "/refresh", "/check @username"):
            self.assertIn(cmd, help_text)


if __name__ == "__main__":
    unittest.main()
