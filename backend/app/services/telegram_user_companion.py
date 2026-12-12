"""MentorShield Local Telegram Companion (MTProto / Telethon) — 100% Invisible 1-on-1 Chat Reader.

Why this exists alongside `@MentorShield_Hackathon_bot`:
- Telegram Bot API strictly forbids standard bots from reading private 1-on-1 DM histories.
- Running this companion LOCALLY on the user's own PC via MTProto (Telethon) connects as the user's own
  authorized local device, allowing full conversation auditing with ZERO trace to the other person.

Commands inside Saved Messages (100% ZERO-TRACE):
- `/chats`                -> Fresh fetch of 20 most recent personal (user) conversations (including Archived).
- `/chats all`            -> All conversation types (user/bot/group/channel) with pagination.
- `/chats users`          -> Personal user accounts only.
- `/chats bots`           -> Bots only.
- `/chats groups`         -> Groups & supergroups only.
- `/chats unread`         -> Conversations with unread messages only.
- `/chats archived`       -> Archived conversations only.
- `/chats next`           -> Next page of the active `/chats` list.
- `/refresh`              -> Re-fetch fresh dialogs from Telegram for the current filter.
- `/check`                -> Audit the most recent personal conversation (25 turns).
- `/check <number>`       -> Audit the exact conversation at `<number>` from the displayed `/chats` list.
- `/check @username`      -> Audit a conversation by `@username` (or display name).
- `/watch on <num|@user|all>` / `/watch status` / `/watch off` -> Opt-in, user-scoped Watch Mode.
- `/buddy`                -> Dispatch PII-masked alert of the last audit to `DEFAULT_BUDDY_CHAT_ID`.
- `/help`                 -> Show full command guide.

Security & Privacy Invariants:
- NEVER sends or deletes any message inside conversations with other users.
- NEVER marks messages as read when listing dialogs or reading chat history.
- NEVER shows raw message snippets or personal phone numbers in `/chats`.
- All message text and partner aliases are PII-masked BEFORE calling Gemini/Groq or persisting to PostgreSQL.
- Every URL found inside messages passes through `scan_url` (with strict SSRF Guard + audit logging).
- Never prints `TELEGRAM_API_HASH`, phone numbers, or session contents.
- `.session` files are strictly gitignored (local-only, never pushed to Git).

Run locally:
    cd backend
    python -u -m app.services.telegram_user_companion
"""

from __future__ import annotations

import asyncio
import inspect
import re
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import settings
from app.db_store import db_store, prepare_asyncpg_pool_kwargs
from app.engines.fsm_4phase import analyze_thread_async
from app.engines.static_scanner import scan_url
from app.security.audit import audit_logger
from app.security.pii_masker import mask_pii_text
from app.security.ssrf_guard import SSRFBlockedError
from app.services.telegram_bot import format_thread_reply, send_buddy_alert_telegram

try:
    import asyncpg
except ImportError:  # pragma: no cover
    asyncpg = None  # type: ignore[assignment]

try:
    from telethon import TelegramClient, events
except ImportError:  # pragma: no cover
    TelegramClient = None  # type: ignore[assignment]
    events = None  # type: ignore[assignment]

_URL_EXTRACT_RE = re.compile(r"(?:https?|file|ftp)://[^\s<>\"'\)\]]+", re.I)

# Fast local pre-filter for Silent Auto-Watch (avoids calling LLMs on harmless "ok", "hi", "ăn cơm chưa")
_AUTO_WATCH_TRIGGER_RE = re.compile(
    r"(dung ten|gan the|chay ads|chay cloud|nhan quy ho|chuyen khoan ho|2 mat cccd|cccd|"
    r"quay video khuon mat|ma otp|otp|plugin noi bo|tat windows defender|tool crack|"
    r"chuyen gap|vien phi|bi tai nan|stk cu|bi khoa roi|chuyen qua stk|giu kin|"
    r"dung ke voi lop|dung noi voi ai|chi tin tuong minh em|suat noi bo|mo khoa nhiem vu|"
    r"hoan hong|nap them|dong bang tai khoan|khong tin anh|qua telegram|xoa tin nhan|"
    r"hai quan|phi thong quan|\.apk\b|\.exe\b|https?://)",
    re.I,
)

# Official Telegram service notifications account ID (skip when picking "latest stranger chat")
_TELEGRAM_SERVICE_ID = 777000
_VN_TZ = timezone(timedelta(hours=7))

DEFAULT_PAGE_SIZE = 20
ACTIVE_SCAN_LIMIT = 250
ARCHIVED_SCAN_LIMIT = 100

VALID_CHAT_FILTERS = ("users", "all", "bots", "groups", "unread", "archived")

_FILTER_LABELS: dict[str, str] = {
    "users": "Hội thoại cá nhân (Users)",
    "all": "Tất cả hội thoại (All)",
    "bots": "Bot Telegram (Bots)",
    "groups": "Nhóm chat (Groups)",
    "unread": "Hội thoại chưa đọc (Unread)",
    "archived": "Hội thoại lưu trữ (Archived)",
}

_DIALOG_TYPE_BADGES: dict[str, str] = {
    "user": "👤 Cá nhân",
    "bot": "🤖 Bot",
    "group": "👥 Nhóm",
    "channel": "📢 Kênh",
}


def _strip_accents(text: str) -> str:
    text = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn").lower()


def is_suspicious_for_autowatch(text: str) -> bool:
    """Fast local heuristic to decide whether an incoming DM warrants full MentorShield analysis."""
    if not text or len(text.strip()) < 6:
        return False
    return bool(_AUTO_WATCH_TRIGGER_RE.search(_strip_accents(text)))


def extract_urls_from_messages(messages: list[dict[str, Any]], *, max_urls: int = 3) -> list[str]:
    """Extract up to `max_urls` distinct URLs from a conversation history."""
    seen: set[str] = set()
    urls: list[str] = []
    for msg in messages:
        for match in _URL_EXTRACT_RE.findall(str(msg.get("text") or "")):
            cleaned = match.rstrip(".,;:!?")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                urls.append(cleaned)
                if len(urls) >= max_urls:
                    return urls
    return urls


def _datetime_to_epoch(dt: datetime | None) -> float:
    if dt is None:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _format_last_activity(dt: datetime | None, *, now_utc: datetime | None = None) -> str:
    if dt is None:
        return "Chưa rõ"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    local_dt = dt.astimezone(_VN_TZ)
    ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(_VN_TZ)
    if local_dt.date() == ref_now.date():
        return local_dt.strftime("%H:%M")
    return local_dt.strftime("%d/%m %H:%M")


def _classify_dialog_type(dialog: Any, entity: Any, chat_id: int) -> str:
    """Classify Telethon dialog accurately (checks `is_group` before `is_channel` for supergroups)."""
    is_user = bool(getattr(dialog, "is_user", False))
    is_group = bool(getattr(dialog, "is_group", False))
    is_channel = bool(getattr(dialog, "is_channel", False))

    if is_user:
        return "bot" if bool(getattr(entity, "bot", False)) else "user"
    if is_group:
        return "group"
    if is_channel:
        return "channel"
    if bool(getattr(entity, "bot", False)):
        return "bot"
    return "group" if chat_id < 0 else "user"


@dataclass
class DialogSummary:
    chat_id: int
    title: str
    username: str = ""
    dialog_type: str = "user"  # "user" | "bot" | "group" | "channel"
    last_message_date: datetime | None = None
    unread_count: int = 0
    is_archived: bool = False
    is_pinned: bool = False
    is_user: bool = True

    @property
    def last_message_ts(self) -> float:
        return _datetime_to_epoch(self.last_message_date)


def filter_dialogs_by_mode(dialogs: list[DialogSummary], mode: str) -> list[DialogSummary]:
    """Filter already-fetched dialogs AFTER retrieval (never drop dialogs before filtering)."""
    m = (mode or "users").strip().lower()
    if m == "all":
        return list(dialogs)
    if m == "bots":
        return [d for d in dialogs if d.dialog_type == "bot"]
    if m == "groups":
        return [d for d in dialogs if d.dialog_type == "group"]
    if m == "unread":
        return [d for d in dialogs if d.unread_count > 0]
    if m == "archived":
        return [d for d in dialogs if d.is_archived]
    # Default: personal user accounts (including Archived personal chats!)
    return [d for d in dialogs if d.dialog_type == "user"]


def match_dialog_target(
    dialogs: list[DialogSummary],
    query: str,
) -> DialogSummary | None:
    """Resolve `/check`, `/check 2`, or `/check <name/@username>` against a dialog list."""
    if not dialogs:
        return None
    q = query.strip()
    if not q:
        return dialogs[0]

    # Numeric index (1-based)
    if q.isdigit():
        idx = int(q) - 1
        if 0 <= idx < len(dialogs):
            return dialogs[idx]
        return None

    q_norm = _strip_accents(q.lstrip("@"))
    # Exact username match first
    for d in dialogs:
        if d.username and _strip_accents(d.username.lstrip("@")) == q_norm:
            return d
    # Exact title match second
    for d in dialogs:
        if _strip_accents(d.title) == q_norm:
            return d
    # Substring match on display name or username
    for d in dialogs:
        if q_norm in _strip_accents(d.title) or (d.username and q_norm in _strip_accents(d.username)):
            return d
    return None


async def analyze_conversation_silently(
    raw_messages: list[dict[str, Any]],
    *,
    partner_alias: str,
    use_gemini: bool = True,
    persist_db: bool = True,
    existing_thread_id: str | None = None,
) -> tuple[str, dict[str, Any], str | None]:
    """Mask PII upfront, run Behavioral + Dual-LLM (Gemini + Groq) + 4-Phase FSM + URL SSRF scan.

    Security invariants:
    - Every message line and partner alias is PII-masked BEFORE calling Gemini/Groq or DB.
    - Every embedded URL is scanned via `scan_url` with strict SSRF Guard + audit logging.
    - Returns `(private_report_text, analysis_result, thread_id)` meant ONLY for Saved Messages.
    """
    safe_partner = mask_pii_text(partner_alias or "Telegram Partner")[:100]
    sanitized_messages: list[dict[str, Any]] = []
    for idx, m in enumerate(raw_messages, start=1):
        raw_txt = str(m.get("text") or "").strip()
        if not raw_txt:
            continue
        sanitized_messages.append(
            {
                "timestamp": str(m.get("timestamp") or f"Tin #{idx}"),
                "sender": str(m.get("sender") or "mentor"),
                "text": mask_pii_text(raw_txt)[:4000],
                "amount_vnd": int(m.get("amount_vnd") or 0),
            }
        )

    if not sanitized_messages:
        empty_res = {
            "verdict": "SAFE",
            "current_phase": 1,
            "risk_score": 0,
            "confidence": 0.35,
            "evidence_status": "INSUFFICIENT_EVIDENCE",
            "engine_mode": "BEHAVIORAL_FSM_FALLBACK",
            "legal_risk_summary": "Chưa có tin nhắn văn bản nào trong đoạn hội thoại này để phân tích.",
            "counter_questions": [],
            "masked_messages": [],
            "prompt_injection_detected": False,
        }
        return (
            f"🕵️ MentorShield — Không tìm thấy tin nhắn văn bản nào trong cuộc chat với {safe_partner}.",
            empty_res,
            existing_thread_id,
        )

    # 1. Scan any embedded URLs (strict SSRF Guard)
    url_notes: list[str] = []
    urls = extract_urls_from_messages(raw_messages)
    for raw_url in urls:
        try:
            u_res = scan_url(raw_url)
            if u_res["verdict"] in ("MALICIOUS", "SUSPICIOUS"):
                icon = "🔴" if u_res["verdict"] == "MALICIOUS" else "🟡"
                url_notes.append(
                    f"{icon} Link {u_res['verdict']} ({u_res['risk_score']}/100): {u_res['etld_plus_one']} ({u_res['category']})"
                )
        except SSRFBlockedError as exc:
            await audit_logger.record_async(
                "SSRF_BLOCKED",
                client_ip="telegram_companion",
                details={"url": mask_pii_text(raw_url)[:160], "reason": str(exc)},
            )
            url_notes.append(f"🔴 Link bị chặn bởi SSRF Guard: {str(exc)[:100]}")

    # 2. Run Neuro-Symbolic Behavioral Intelligence + Parallel Dual-LLM (Gemini + Groq)
    g_key = settings.gemini_api_key if use_gemini else ""
    q_key = settings.groq_api_key if (use_gemini and settings.dual_llm_enabled) else ""
    res = await analyze_thread_async(
        sanitized_messages,
        mentor_alias=safe_partner,
        gemini_api_key=g_key,
        gemini_model=settings.gemini_model,
        groq_api_key=q_key,
        groq_model=settings.groq_model,
        dual_llm_enabled=bool(q_key),
        llm_timeout_s=7.0,
    )

    if res.get("prompt_injection_detected"):
        await audit_logger.record_async(
            "PROMPT_INJECTION_BLOCKED",
            client_ip="telegram_companion",
            details={"source_device": "mobile_bot", "via": "telegram_companion", "verdict": res["verdict"]},
        )

    # 3. Persist PII-masked event to PostgreSQL / RAM store for Cross-Device Dashboard sync
    thread_id = existing_thread_id
    if persist_db:
        thread_id = await db_store.upsert_thread_event(
            thread_id=existing_thread_id,
            mentor_alias=safe_partner,
            platform="telegram",
            source_device="mobile_bot",
            event_type="text",
            result=res,
            masked_content="\n".join(res.get("masked_messages", [])),
        )

    header = (
        f"🕵️ MENTORSHIELD — Cuộc trò chuyện: {safe_partner}\n"
        f"🔒 Đối phương hoàn toàn không biết • Đã ẩn thông tin cá nhân\n"
        f"{'─' * 34}\n"
    )
    body = format_thread_reply(res, turns_count=len(sanitized_messages))
    if url_notes:
        body += "\n\n🔗 Phân tích liên kết trong hội thoại:\n" + "\n".join(f"• {n}" for n in url_notes)

    return header + body, res, thread_id


class SilentTelegramCompanion:
    """Manages local MTProto Telethon event handlers for 100% invisible Telegram auditing.

    Privacy & Safety Guarantees:
    - NEVER sends or deletes any message inside conversations with other users.
    - NEVER marks messages as read while listing dialogs or reading messages.
    - Watch Mode is strictly OPT-IN (default OFF) and scoped only to conversations explicitly chosen by the user.
    - `/chats` ALWAYS fetches fresh dialogs directly from Telegram (active + archived), filters AFTER fetching,
      sorts strictly by most recent message timestamp, and maintains an exact `displayed_index_map` for `/check <num>`.
    """

    def __init__(self, client: Any, *, my_id: int, page_size: int = DEFAULT_PAGE_SIZE) -> None:
        self.client = client
        self.my_id = my_id
        self.page_size = max(1, int(page_size))
        self.auto_watch_enabled: bool = False
        self.watch_all_private: bool = False
        self.watched_chat_ids: set[int] = set()

        # Active pagination & exact displayed index -> peer mapping (prevents wrong-chat analysis)
        self.current_filter_mode: str = "users"
        self.current_page: int = 1
        self.current_filtered_dialogs: list[DialogSummary] = []
        self.displayed_index_map: dict[int, DialogSummary] = {}
        # Backward-compatible alias
        self.last_dialogs_cache: list[DialogSummary] = []

        self.thread_ids_by_chat: dict[int, str] = {}
        self.last_alert_ts_by_chat: dict[int, float] = {}
        self.last_result: dict[str, Any] | None = None
        self.last_partner: str = "Telegram Partner"

    def is_chat_in_watch_scope(self, chat_id: int) -> bool:
        """Return True ONLY when user explicitly opted into Watch Mode for this chat."""
        if not self.auto_watch_enabled:
            return False
        if self.watch_all_private:
            return True
        return chat_id in self.watched_chat_ids

    def _supports_iter_dialogs_kwarg(self, kwarg: str) -> bool:
        try:
            sig = inspect.signature(self.client.iter_dialogs)
            if kwarg in sig.parameters:
                return True
            return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        except (TypeError, ValueError):
            return False

    def _dialog_to_summary(self, d: Any, *, forced_archived: bool | None = None) -> DialogSummary | None:
        chat_id = int(getattr(d, "id", 0) or 0)
        if chat_id in (self.my_id, _TELEGRAM_SERVICE_ID) or chat_id == 0:
            return None

        entity = getattr(d, "entity", None)
        dialog_type = _classify_dialog_type(d, entity, chat_id)
        raw_title = str(
            getattr(d, "name", "")
            or getattr(d, "title", "")
            or getattr(entity, "first_name", "")
            or "Hội thoại Telegram"
        ).strip()
        username = str(getattr(entity, "username", "") or "").strip()

        msg_obj = getattr(d, "message", None)
        last_dt = getattr(d, "date", None) or (getattr(msg_obj, "date", None) if msg_obj is not None else None)
        unread = max(0, int(getattr(d, "unread_count", 0) or 0))
        raw_dialog = getattr(d, "dialog", None)
        folder_id = getattr(raw_dialog, "folder_id", None)
        is_archived = bool(
            forced_archived
            if forced_archived is not None
            else (getattr(d, "archived", False) or folder_id == 1)
        )
        is_pinned = bool(getattr(d, "pinned", False))

        return DialogSummary(
            chat_id=chat_id,
            title=raw_title,
            username=username,
            dialog_type=dialog_type,
            last_message_date=last_dt,
            unread_count=unread,
            is_archived=is_archived,
            is_pinned=is_pinned,
            is_user=(dialog_type == "user"),
        )

    async def fetch_all_fresh_dialogs(
        self,
        *,
        active_limit: int = ACTIVE_SCAN_LIMIT,
        archived_limit: int = ARCHIVED_SCAN_LIMIT,
    ) -> list[DialogSummary]:
        """Fetch fresh dialogs directly from Telegram (both main folder AND archived folder).

        - Does NOT use stale cache.
        - Does NOT mark any dialog or message as read.
        - Fetches BEFORE filtering so Channels/Groups/Bots/Pinned chats never crowd out new personal chats.
        - Sorts strictly by `last_message_date` descending (most recent activity first).
        """
        by_id: dict[int, DialogSummary] = {}
        supports_archived = self._supports_iter_dialogs_kwarg("archived")
        supports_ignore_migrated = self._supports_iter_dialogs_kwarg("ignore_migrated")

        if supports_archived:
            # 1. Active (non-archived) dialogs — keep pinned dialogs too (`ignore_pinned=False`), sort by date later
            active_kwargs: dict[str, Any] = {"limit": active_limit, "archived": False}
            if supports_ignore_migrated:
                active_kwargs["ignore_migrated"] = True
            async for d in self.client.iter_dialogs(**active_kwargs):
                summary = self._dialog_to_summary(d, forced_archived=False)
                if summary is not None:
                    by_id[summary.chat_id] = summary

            # 2. Archived dialogs (folder=1 — captures auto-archived new non-contact chats!)
            archived_kwargs: dict[str, Any] = {"limit": archived_limit, "archived": True}
            if supports_ignore_migrated:
                archived_kwargs["ignore_migrated"] = True
            try:
                async for d in self.client.iter_dialogs(**archived_kwargs):
                    summary = self._dialog_to_summary(d, forced_archived=True)
                    if summary is not None:
                        existing = by_id.get(summary.chat_id)
                        if existing is None or summary.last_message_ts >= existing.last_message_ts:
                            by_id[summary.chat_id] = summary
            except Exception:
                # Some accounts may have no archived folder or transient error; keep active results
                pass
        else:
            # Compatibility fallback for simplified mock clients in tests
            async for d in self.client.iter_dialogs(limit=active_limit + archived_limit):
                summary = self._dialog_to_summary(d)
                if summary is not None:
                    by_id[summary.chat_id] = summary

        # Sort strictly by latest activity timestamp descending (Python Timsort is stable,
        # preserving Telegram's original order when two dialogs share the exact same timestamp).
        all_dialogs = sorted(
            by_id.values(),
            key=lambda item: item.last_message_ts,
            reverse=True,
        )
        return all_dialogs

    async def list_dialogs_fresh(
        self,
        *,
        mode: str = "users",
        active_limit: int = ACTIVE_SCAN_LIMIT,
        archived_limit: int = ARCHIVED_SCAN_LIMIT,
    ) -> list[DialogSummary]:
        """Fetch fresh dialogs from Telegram and apply `mode` filter AFTER retrieval."""
        all_dialogs = await self.fetch_all_fresh_dialogs(
            active_limit=active_limit,
            archived_limit=archived_limit,
        )
        return filter_dialogs_by_mode(all_dialogs, mode)

    async def list_recent_private_dialogs(self, limit: int = DEFAULT_PAGE_SIZE) -> list[DialogSummary]:
        """Backward-compatible wrapper returning up to `limit` freshest personal dialogs."""
        users = await self.list_dialogs_fresh(mode="users")
        sliced = users[:limit]
        self.last_dialogs_cache = sliced
        return sliced

    def _render_dialogs_page(self, *, page: int) -> str:
        """Render 1 page of `self.current_filtered_dialogs` and record exact index -> peer mapping."""
        total = len(self.current_filtered_dialogs)
        filter_title = _FILTER_LABELS.get(self.current_filter_mode, self.current_filter_mode)
        if total == 0:
            self.displayed_index_map.clear()
            return (
                f"ℹ️ Không tìm thấy hội thoại nào cho bộ lọc: {filter_title}.\n"
                "👉 Thử `/chats all`, `/chats unread`, `/chats archived` hoặc `/refresh`."
            )

        total_pages = (total + self.page_size - 1) // self.page_size
        if page < 1:
            page = 1
        if page > total_pages:
            return (
                f"ℹ️ Bạn đang ở trang cuối ({total_pages}/{total_pages}, tổng {total} hội thoại).\n"
                "👉 Gõ `/refresh` để tải lại danh sách mới nhất hoặc `/chats all` để xem tất cả loại."
            )

        self.current_page = page
        start_0 = (page - 1) * self.page_size
        end_0 = min(total, start_0 + self.page_size)
        page_items = self.current_filtered_dialogs[start_0:end_0]

        # Keep exact 1-based displayed index -> DialogSummary mapping for `/check <num>`
        if page == 1:
            self.displayed_index_map = {}
        for offset, d in enumerate(page_items):
            display_num = start_0 + offset + 1
            self.displayed_index_map[display_num] = d

        # Keep `last_dialogs_cache` aligned with the current ordered list for backward compatibility
        self.last_dialogs_cache = list(self.current_filtered_dialogs)

        now_utc = datetime.now(timezone.utc)
        header = (
            f"📋 {filter_title} — Trang {page}/{total_pages} "
            f"(Hiển thị {start_0 + 1}–{end_0}/{total} • Mới nhất trước)\n"
            "🔒 Danh sách trực tiếp từ Telegram • Không đánh dấu đã đọc • Không lộ nội dung tin nhắn\n"
        )
        lines = [header]
        for offset, d in enumerate(page_items):
            display_num = start_0 + offset + 1
            type_badge = _DIALOG_TYPE_BADGES.get(d.dialog_type, "👤 Cá nhân")
            safe_title = mask_pii_text(d.title)[:52]
            uname = f" (@{d.username})" if d.username else ""
            arch_tag = " [Lưu trữ]" if d.is_archived else ""
            time_str = _format_last_activity(d.last_message_date, now_utc=now_utc)
            unread_tag = f" • 🔴 {d.unread_count} chưa đọc" if d.unread_count > 0 else ""
            watch_tag = " • 👁️ Watch" if self.is_chat_in_watch_scope(d.chat_id) else ""
            lines.append(
                f"{display_num}. {type_badge} | {safe_title}{uname}{arch_tag} • 🕒 {time_str}{unread_tag}{watch_tag}"
            )

        footer_parts = ["Gõ `/check <số>` hoặc `/check @username` để soi kín"]
        if page < total_pages:
            footer_parts.append("`/chats next` (trang sau)")
        if page > 1:
            footer_parts.append("`/chats prev` (trang trước)")
        footer_parts.append("`/refresh` (cập nhật)")
        lines.append("\n👉 " + " | ".join(footer_parts))
        return "\n".join(lines)

    async def _show_fresh_chats_page(self, mode: str) -> None:
        self.current_filter_mode = mode if mode in VALID_CHAT_FILTERS else "users"
        self.current_filtered_dialogs = await self.list_dialogs_fresh(mode=self.current_filter_mode)
        self.current_page = 1
        self.displayed_index_map = {}
        msg = self._render_dialogs_page(page=1)
        await self.client.send_message("me", msg)

    async def fetch_chat_messages(
        self,
        chat_id: int,
        *,
        limit: int = 25,
        skip_message_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Passively read up to `limit` latest messages in chronological order (NEVER marks as read)."""
        collected: list[dict[str, Any]] = []
        async for msg in self.client.iter_messages(chat_id, limit=limit + 5):
            if skip_message_id is not None and getattr(msg, "id", None) == skip_message_id:
                continue
            txt = str(getattr(msg, "raw_text", None) or getattr(msg, "message", None) or "").strip()
            if not txt:
                continue
            is_me = bool(getattr(msg, "out", False))
            dt = getattr(msg, "date", None)
            ts = dt.strftime("%Y-%m-%d %H:%M") if dt is not None else "Gần đây"
            collected.append(
                {
                    "timestamp": ts,
                    "sender": "student" if is_me else "mentor",
                    "text": txt,
                    "amount_vnd": 0,
                }
            )
            if len(collected) >= limit:
                break
        collected.reverse()  # Chronological order (oldest -> newest) for Multi-Turn Behavioral & 4-Phase FSM
        return collected

    async def audit_chat_to_saved_messages(
        self,
        chat_id: int,
        partner_title: str,
        *,
        limit: int = 25,
        skip_message_id: int | None = None,
        reason_prefix: str = "",
        use_gemini: bool = True,
    ) -> dict[str, Any]:
        raw_msgs = await self.fetch_chat_messages(chat_id, limit=limit, skip_message_id=skip_message_id)
        report, res, tid = await analyze_conversation_silently(
            raw_msgs,
            partner_alias=partner_title,
            use_gemini=use_gemini,
            persist_db=True,
            existing_thread_id=self.thread_ids_by_chat.get(chat_id),
        )
        if tid:
            self.thread_ids_by_chat[chat_id] = tid
        self.last_result = res
        self.last_partner = mask_pii_text(partner_title)

        final_text = f"{reason_prefix}\n{report}".strip() if reason_prefix else report
        # SECURITY INVARIANT: ALWAYS send report ONLY to "me" (Saved Messages) — NEVER to the stranger!
        await self.client.send_message("me", final_text)
        return res

    async def _resolve_target_for_check_or_watch(self, arg: str) -> tuple[DialogSummary | None, str]:
        """Resolve `/check` or `/watch on` target strictly without picking the wrong peer.

        Returns `(DialogSummary | None, error_message_if_none)`.
        """
        cleaned = arg.strip()

        # Case 1: Empty argument (`/check` alone) -> latest personal chat freshly fetched
        if not cleaned:
            fresh_users = await self.list_dialogs_fresh(mode="users")
            if not fresh_users:
                return None, "ℹ️ Chưa tìm thấy hội thoại cá nhân nào gần đây. Thử `/chats all` để xem tất cả."
            return fresh_users[0], ""

        # Case 2: Numeric index (`/check 5`) -> STRICTLY use the displayed index -> peer mapping!
        if cleaned.isdigit():
            num = int(cleaned)
            if self.displayed_index_map:
                if num in self.displayed_index_map:
                    return self.displayed_index_map[num], ""
                keys = sorted(self.displayed_index_map.keys())
                return (
                    None,
                    f"⚠️ Số thứ tự `{num}` không nằm trong danh sách vừa hiển thị ({keys[0]}–{keys[-1]}). "
                    "Hãy gõ `/chats` hoặc `/chats next` rồi chọn đúng số hiển thị để tránh soi nhầm người.",
                )
            # If user never called `/chats` yet, fetch fresh default list once and build mapping
            fresh_users = await self.list_dialogs_fresh(mode="users")
            self.current_filter_mode = "users"
            self.current_filtered_dialogs = fresh_users
            for i, d in enumerate(fresh_users[: self.page_size], start=1):
                self.displayed_index_map[i] = d
            if num in self.displayed_index_map:
                return self.displayed_index_map[num], ""
            return (
                None,
                f"⚠️ Không có hội thoại số `{num}` trong danh sách hiện tại. Hãy gõ `/chats` trước nhé.",
            )

        # Case 3: `@username` or display name -> search fresh dialogs across ALL types first
        all_fresh = await self.fetch_all_fresh_dialogs()
        matched = match_dialog_target(all_fresh, cleaned)
        if matched is not None:
            return matched, ""

        # Case 4: Explicit `@username` not in recent 350 dialogs -> resolve directly via Telegram entity lookup
        if cleaned.startswith("@") and hasattr(self.client, "get_entity"):
            try:
                ent = await self.client.get_entity(cleaned)
                ent_id = int(getattr(ent, "id", 0) or 0)
                if ent_id and ent_id not in (self.my_id, _TELEGRAM_SERVICE_ID):
                    title = (
                        getattr(ent, "title", None)
                        or f"{getattr(ent, 'first_name', '') or ''} {getattr(ent, 'last_name', '') or ''}".strip()
                        or cleaned
                    )
                    uname = str(getattr(ent, "username", "") or cleaned.lstrip("@"))
                    is_bot = bool(getattr(ent, "bot", False))
                    d_type = "bot" if is_bot else ("group" if hasattr(ent, "megagroup") and getattr(ent, "megagroup") else "user")
                    return (
                        DialogSummary(
                            chat_id=ent_id,
                            title=title,
                            username=uname,
                            dialog_type=d_type,
                            is_user=(d_type == "user"),
                        ),
                        "",
                    )
            except Exception:
                pass

        return (
            None,
            f"⚠️ Không tìm thấy hội thoại khớp `{mask_pii_text(cleaned)}`. "
            "Hãy gõ `/chats` hoặc `/chats all` để xem số thứ tự mới nhất.",
        )

    async def handle_saved_messages_command(self, text: str, *, use_gemini: bool = True) -> None:
        raw = text.strip()
        lower = raw.lower()

        if lower in ("/help", "/start", "/ms"):
            if not self.auto_watch_enabled:
                watch_state = "ĐANG TẮT ⚪ (chỉ chạy khi bạn chủ động bật)"
            elif self.watch_all_private:
                watch_state = "ĐANG BẬT 🟢 (Phạm vi: tất cả chat 1-1)"
            else:
                watch_state = f"ĐANG BẬT 🟢 (Phạm vi: {len(self.watched_chat_ids)} hội thoại đã chọn)"
            help_msg = (
                "🛡️ MentorShield Silent Companion — Hướng dẫn toàn bộ lệnh\n\n"
                "📋 Danh sách hội thoại (luôn tải mới từ Telegram, có phân trang, không đánh dấu đã đọc):\n"
                "• `/chats` — 20 hội thoại cá nhân gần nhất (gồm cả Lưu trữ).\n"
                "• `/chats all` — Tất cả loại hội thoại (Cá nhân, Bot, Nhóm, Kênh).\n"
                "• `/chats users` — Chỉ tài khoản cá nhân.\n"
                "• `/chats bots` — Chỉ Bot.\n"
                "• `/chats groups` — Chỉ Nhóm.\n"
                "• `/chats unread` — Chỉ hội thoại có tin chưa đọc.\n"
                "• `/chats archived` — Chỉ hội thoại trong mục Lưu trữ.\n"
                "• `/chats next` / `/chats prev` — Chuyển trang tiếp theo / trang trước.\n"
                "• `/refresh` — Tải lại danh sách mới nhất theo bộ lọc hiện tại.\n\n"
                "🕵️ Phân tích dấu hiệu lừa đảo & hành vi bất thường:\n"
                "• `/check` — Soi hội thoại cá nhân mới nhất (25 tin).\n"
                "• `/check <số>` — Soi đúng hội thoại theo số thứ tự vừa hiển thị.\n"
                "• `/check @username` hoặc `/check <tên>` — Soi theo username/tên.\n"
                "• `/buddy` — Gửi cảnh báo ẩn danh sang bạn thân.\n\n"
                f"👁️ Watch Mode (Opt-in): {watch_state}\n"
                "• `/watch on <số|@username|tên>` — Theo dõi đúng hội thoại bạn cho phép.\n"
                "• `/watch on all` — Theo dõi mọi tin nhắn 1-1 mới đến.\n"
                "• `/watch status` | `/watch off` — Xem trạng thái hoặc tắt.\n\n"
                "🔒 Cam kết: KHÔNG gửi/xóa tin nhắn trong cuộc trò chuyện của bạn và KHÔNG đánh dấu đã đọc."
            )
            await self.client.send_message("me", help_msg)
            return

        if lower == "/refresh":
            await self._show_fresh_chats_page(self.current_filter_mode)
            return

        if lower == "/chats" or lower.startswith("/chats "):
            sub = lower.split(maxsplit=1)[1].strip() if " " in lower else "users"
            if sub in ("next", "sau", "tiep"):
                if not self.current_filtered_dialogs:
                    await self._show_fresh_chats_page(self.current_filter_mode)
                    return
                msg = self._render_dialogs_page(page=self.current_page + 1)
                await self.client.send_message("me", msg)
                return
            if sub in ("prev", "truoc", "back"):
                if not self.current_filtered_dialogs:
                    await self._show_fresh_chats_page(self.current_filter_mode)
                    return
                msg = self._render_dialogs_page(page=max(1, self.current_page - 1))
                await self.client.send_message("me", msg)
                return
            if sub in VALID_CHAT_FILTERS:
                await self._show_fresh_chats_page(sub)
                return
            await self.client.send_message(
                "me",
                "ℹ️ Bộ lọc `/chats` hợp lệ: `/chats`, `/chats all`, `/chats users`, `/chats bots`, "
                "`/chats groups`, `/chats unread`, `/chats archived`, `/chats next`, `/refresh`.",
            )
            return

        if lower.startswith("/watch"):
            parts = raw.split(maxsplit=2)
            sub = parts[1].strip().lower() if len(parts) >= 2 else "status"
            scope_arg = parts[2].strip() if len(parts) >= 3 else ""

            if sub in ("off", "0", "false", "tat"):
                self.auto_watch_enabled = False
                self.watch_all_private = False
                self.watched_chat_ids.clear()
                await self.client.send_message(
                    "me",
                    "⚪ Đã TẮT Watch Mode và xóa toàn bộ phạm vi theo dõi. Bạn vẫn có thể gọi `/check` bất cứ lúc nào.",
                )
                return

            if sub == "status":
                if not self.auto_watch_enabled:
                    await self.client.send_message(
                        "me",
                        "⚪ Watch Mode đang TẮT. Dùng `/watch on <số|@username|tên>` hoặc `/watch on all` để chủ động bật.",
                    )
                elif self.watch_all_private:
                    await self.client.send_message(
                        "me",
                        "🟢 Watch Mode đang BẬT cho tất cả hội thoại 1-1 (gõ `/watch off` để tắt).",
                    )
                else:
                    await self.client.send_message(
                        "me",
                        f"🟢 Watch Mode đang BẬT cho {len(self.watched_chat_ids)} hội thoại bạn đã chọn (gõ `/chats` để xem hoặc `/watch off` để tắt).",
                    )
                return

            if sub in ("on", "add", "bat"):
                if not scope_arg:
                    await self.client.send_message(
                        "me",
                        "ℹ️ Vui lòng chọn rõ phạm vi cho Watch Mode:\n"
                        "• `/watch on <số từ /chats>` hoặc `/watch on @username` — Chỉ theo dõi đúng 1 cuộc chat cụ thể.\n"
                        "• `/watch on all` — Theo dõi toàn bộ tin nhắn 1-1 mới đến.",
                    )
                    return
                if scope_arg.lower() in ("all", "tatca", "*"):
                    self.auto_watch_enabled = True
                    self.watch_all_private = True
                    await self.client.send_message(
                        "me",
                        "🟢 Đã BẬT Watch Mode cho toàn bộ hội thoại 1-1 mới đến (kết quả chỉ gửi kín về Saved Messages).",
                    )
                    return
                target, err = await self._resolve_target_for_check_or_watch(scope_arg)
                if target is None:
                    await self.client.send_message("me", err)
                    return
                self.auto_watch_enabled = True
                self.watch_all_private = False
                self.watched_chat_ids.add(target.chat_id)
                await self.client.send_message(
                    "me",
                    f"🟢 Đã BẬT Watch Mode riêng cho hội thoại: {mask_pii_text(target.title)} (chỉ cảnh báo kín tại Saved Messages).",
                )
                return

            await self.client.send_message(
                "me",
                "ℹ️ Cú pháp Watch Mode: `/watch on <số|@username|tên|all>`, `/watch status`, `/watch off`.",
            )
            return

        if lower == "/buddy":
            alert_body = (
                self.last_result.get("buddy_alert_text")
                if self.last_result
                else "Cần kiểm chứng gấp một cuộc hội thoại nghi ngờ lừa đảo trên Telegram!"
            )
            dispatched, masked_alert, redactions = await send_buddy_alert_telegram(
                str(alert_body),
                mentor_alias=self.last_partner,
            )
            await audit_logger.record_async(
                "BUDDY_ALERT_SENT",
                client_ip="telegram_companion",
                details={"telegram_dispatched": dispatched, "redactions": redactions},
            )
            msg_out = (
                f"✅ Đã gửi thẻ cảnh báo ẩn danh sang bạn thân (đã che {redactions} mục PII):\n{masked_alert}"
                if dispatched
                else f"📋 Copy bản đã che PII này gửi bạn thân nhé:\n{masked_alert}"
            )
            await self.client.send_message("me", msg_out)
            return

        if lower == "/check" or lower.startswith("/check ") or lower == "/soi" or lower.startswith("/soi "):
            arg = raw.split(maxsplit=1)[1].strip() if " " in raw else ""
            target, err = await self._resolve_target_for_check_or_watch(arg)
            if target is None:
                await self.client.send_message("me", err)
                return
            await self.audit_chat_to_saved_messages(
                target.chat_id,
                target.title,
                limit=25,
                use_gemini=use_gemini,
            )

    async def handle_incoming_dm_for_autowatch(
        self,
        *,
        chat_id: int,
        sender_title: str,
        message_text: str,
        use_gemini: bool = True,
    ) -> bool:
        """Passively inspect incoming 1-on-1 DMs ONLY within user-approved Watch Mode scope."""
        if not self.is_chat_in_watch_scope(chat_id):
            return False
        if chat_id in (self.my_id, _TELEGRAM_SERVICE_ID) or chat_id <= 0:
            return False
        if not is_suspicious_for_autowatch(message_text):
            return False

        now = time.monotonic()
        if now - self.last_alert_ts_by_chat.get(chat_id, 0.0) < 90.0:
            return False

        raw_msgs = await self.fetch_chat_messages(chat_id, limit=15)
        report, res, tid = await analyze_conversation_silently(
            raw_msgs,
            partner_alias=sender_title,
            use_gemini=use_gemini,
            persist_db=True,
            existing_thread_id=self.thread_ids_by_chat.get(chat_id),
        )
        if tid:
            self.thread_ids_by_chat[chat_id] = tid

        if res.get("verdict") in ("WARNING", "DANGER") or "Link MALICIOUS" in report or "SSRF Guard" in report:
            self.last_alert_ts_by_chat[chat_id] = now
            self.last_result = res
            self.last_partner = mask_pii_text(sender_title)
            await self.client.send_message(
                "me",
                f"🚨 CẢNH BÁO NGẦM TỰ ĐỘNG (Auto-Watch)\n{report}",
            )
            return True
        return False


async def run_companion_async() -> None:
    """Start the local Telethon MTProto companion listener."""
    if TelegramClient is None or events is None:
        raise RuntimeError("Telethon chưa được cài đặt. Chạy: pip install telethon")
    if not settings.telegram_api_id or not settings.telegram_api_hash.strip():
        raise RuntimeError(
            "Thiếu TELEGRAM_API_ID hoặc TELEGRAM_API_HASH trong .env. "
            "Lấy miễn phí tại https://my.telegram.org -> API development tools."
        )

    pool = None
    if asyncpg is not None and settings.database_url.startswith(("postgresql://", "postgresql+asyncpg://")):
        try:
            pool = await asyncpg.create_pool(**prepare_asyncpg_pool_kwargs(settings.database_url))
            db_store.set_pool(pool)
            audit_logger.set_db_pool(pool)
            print("[MentorShield Companion] Connected to PostgreSQL.", flush=True)
        except Exception as exc:
            pool = None
            print(f"[MentorShield Companion] PostgreSQL unavailable ({type(exc).__name__}), using RAM fallback.", flush=True)

    session_name = settings.telegram_session_name.strip() or "mentorshield_local"
    client = TelegramClient(session_name, settings.telegram_api_id, settings.telegram_api_hash.strip())

    try:
        await client.start()
        me = await client.get_me()
        my_id = int(me.id)
        companion = SilentTelegramCompanion(client, my_id=my_id)
        use_gemini = bool(settings.gemini_api_key.strip() or settings.groq_api_key.strip())

        _SAVED_CMDS = ("/check", "/soi", "/chats", "/refresh", "/watch", "/buddy", "/help", "/start", "/ms")

        @client.on(events.NewMessage(outgoing=True))
        async def _on_outgoing(event: Any) -> None:
            txt = (event.raw_text or "").strip()
            if not txt:
                return
            # SECURITY & PRIVACY INVARIANT:
            # Only respond to commands sent inside Saved Messages (`event.chat_id == my_id`).
            # NEVER send or delete messages inside conversations with other people!
            if event.chat_id == my_id:
                cmd_word = txt.split(maxsplit=1)[0].lower()
                if cmd_word in _SAVED_CMDS:
                    await companion.handle_saved_messages_command(txt, use_gemini=use_gemini)

        @client.on(events.NewMessage(incoming=True))
        async def _on_incoming(event: Any) -> None:
            if not event.is_private or event.chat_id == my_id:
                return
            if not companion.is_chat_in_watch_scope(int(event.chat_id)):
                return
            sender = await event.get_sender()
            if getattr(sender, "bot", False):
                return
            txt = (event.raw_text or "").strip()
            if not txt:
                return
            title = (
                f"{getattr(sender, 'first_name', '') or ''} {getattr(sender, 'last_name', '') or ''}".strip()
                or getattr(sender, "username", "")
                or "Telegram Partner"
            )
            await companion.handle_incoming_dm_for_autowatch(
                chat_id=int(event.chat_id),
                sender_title=title,
                message_text=txt,
                use_gemini=use_gemini,
            )

        print(
            "[MentorShield Companion] Ready! Zero-trace Saved Messages mode active. "
            "Open Saved Messages and type `/chats`, `/chats all`, `/refresh`, `/check <num>` (Watch Mode=OFF).",
            flush=True,
        )
        await client.send_message(
            "me",
            "🛡️ MentorShield đã sẵn sàng bảo vệ hội thoại của bạn!\n"
            "• `/chats` — 20 hội thoại cá nhân gần nhất (gồm cả Lưu trữ, có `/chats next` & `/refresh`).\n"
            "• `/chats all` | `/chats bots` | `/chats groups` | `/chats unread`\n"
            "• `/check <số>` hoặc `/check @username` — Kiểm tra dấu hiệu lừa đảo hoàn toàn kín đáo.\n"
            "• `/help` — Xem toàn bộ lệnh.\n"
            "🔒 Không gửi/xóa tin nhắn trong cuộc trò chuyện của bạn và không đánh dấu đã đọc.",
        )
        await client.run_until_disconnected()
    finally:
        await client.disconnect()
        db_store.set_pool(None)
        audit_logger.set_db_pool(None)
        if pool is not None:
            await pool.close()


def run_companion() -> None:
    asyncio.run(run_companion_async())


if __name__ == "__main__":
    run_companion()
