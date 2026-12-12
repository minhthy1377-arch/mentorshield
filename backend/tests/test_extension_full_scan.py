"""Automated verification for Chrome Extension MV3 full-chat scan integration (PR #9 + PR #10).

Verifies:
1. manifest.json JSON validity, MV3 schema, minimal permissions, and clean wording.
2. Lexical & bracket balance syntax checks for extension/content.js, background.js, popup.js.
3. Zero XSS sinks and zero passive data exfiltration outside explicit user clicks.
4. 200-line DOM extraction limit & honest "currently displayed lines" copy (no unloaded-history claims).
5. Strict isolation of 3 scan modes (highlight, tick-selected messages, full visible conversation)
   ensuring "Soi X tin đã chọn" NEVER falls back to scanning the full conversation.
6. Active conversation pane guards (Zalo, Messenger, Facebook News Feed vs Chat Popup vs /messages,
   Discord, Telegram Web, Gmail Inbox vs Open Thread) and zero-duplicate dock lifecycle.
7. Standardized user-facing wording ("Mức rủi ro", zero "Pha x/x", zero "Độ chắc chắn", zero AI/engine codes).
8. End-to-end Backend API Contract compatibility for 200-line chunked Extension payloads.
"""

from __future__ import annotations

import json
import math
import re
import sys
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
EXT_DIR = REPO_ROOT / "extension"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


def _extract_js_function_body(src: str, func_name: str) -> str:
    """Extract a JS function body by tracking balanced braces (ignoring strings & comments)."""
    m = re.search(rf"function\s+{re.escape(func_name)}\s*\([^)]*\)\s*\{{", src)
    if not m:
        raise AssertionError(f"Function '{func_name}' not found")
    start = m.end() - 1
    depth = 0
    i = start
    n = len(src)
    in_single = False
    in_double = False
    in_template = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_single:
            if ch == "\\":
                i += 1
            elif ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_double = False
        elif in_template:
            if ch == "\\":
                i += 1
            elif ch == "`":
                in_template = False
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "`":
                in_template = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start : i + 1]
        i += 1
    raise AssertionError(f"Unclosed function '{func_name}'")


def _check_js_lexical_syntax(src: str, filename: str) -> None:
    """Validate JS lexical integrity: comments, quotes, templates, regexes, and balanced delimiters."""
    stack: list[tuple[str, int]] = []
    matching = {")": "(", "}": "{", "]": "["}
    i = 0
    n = len(src)
    line = 1
    prev_sig_token = ""  # Last non-whitespace significant char or keyword for regex detection
    word_buf = ""

    regex_preceding_chars = set("(=,:[!&|?{};+*-~^%<>")
    regex_preceding_words = {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new"}

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            word_buf = ""
            i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            start_line = line
            i += 2
            closed = False
            while i + 1 < n:
                if src[i] == "\n":
                    line += 1
                if src[i] == "*" and src[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"{filename}:{start_line}: Unterminated block comment")
            continue

        # Single / Double quoted string
        if ch in ("'", '"'):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    raise AssertionError(f"{filename}:{start_line}: Unterminated string literal")
                if c == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"{filename}:{start_line}: Unterminated string literal")
            prev_sig_token = "STR"
            word_buf = ""
            continue

        # Template literal (supports nested ${ ... })
        if ch == "`":
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                    i += 1
                    continue
                if c == "$" and i + 1 < n and src[i + 1] == "{":
                    # Consume balanced template expression
                    i += 2
                    expr_depth = 1
                    while i < n and expr_depth > 0:
                        ec = src[i]
                        if ec == "\n":
                            line += 1
                        elif ec in ("'", '"'):
                            q = ec
                            i += 1
                            while i < n:
                                if src[i] == "\\":
                                    i += 2
                                    continue
                                if src[i] == q:
                                    break
                                i += 1
                        elif ec == "{":
                            expr_depth += 1
                        elif ec == "}":
                            expr_depth -= 1
                        i += 1
                    if expr_depth != 0:
                        raise AssertionError(f"{filename}:{start_line}: Unterminated template expression")
                    continue
                if c == "`":
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"{filename}:{start_line}: Unterminated template literal")
            prev_sig_token = "STR"
            word_buf = ""
            continue

        # Regex literal heuristic
        if ch == "/" and (prev_sig_token in regex_preceding_chars or prev_sig_token in regex_preceding_words or prev_sig_token == ""):
            start_line = line
            i += 1
            in_char_class = False
            closed = False
            while i < n:
                rc = src[i]
                if rc == "\\":
                    i += 2
                    continue
                if rc == "\n":
                    raise AssertionError(f"{filename}:{start_line}: Unterminated regex literal")
                if rc == "[":
                    in_char_class = True
                elif rc == "]":
                    in_char_class = False
                elif rc == "/" and not in_char_class:
                    i += 1
                    while i < n and src[i].isalpha():
                        i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"{filename}:{start_line}: Unterminated regex literal")
            prev_sig_token = "REGEX"
            word_buf = ""
            continue

        if ch in "({[":
            stack.append((ch, line))
            prev_sig_token = ch
            word_buf = ""
            i += 1
            continue

        if ch in ")}]":
            if not stack or stack[-1][0] != matching[ch]:
                raise AssertionError(f"{filename}:{line}: Unmatched closing delimiter '{ch}'")
            stack.pop()
            prev_sig_token = ch
            word_buf = ""
            i += 1
            continue

        if ch.isalnum() or ch in ("_", "$"):
            word_buf += ch
            prev_sig_token = word_buf
        elif not ch.isspace():
            prev_sig_token = ch
            word_buf = ""
        else:
            word_buf = ""
        i += 1

    if stack:
        opener, open_line = stack[-1]
        raise AssertionError(f"{filename}:{open_line}: Unclosed delimiter '{opener}'")


class ExtensionFullScanIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest_raw = (EXT_DIR / "manifest.json").read_text(encoding="utf-8")
        cls.manifest = json.loads(cls.manifest_raw)
        cls.content_js = (EXT_DIR / "content.js").read_text(encoding="utf-8")
        cls.background_js = (EXT_DIR / "background.js").read_text(encoding="utf-8")
        cls.popup_js = (EXT_DIR / "popup.js").read_text(encoding="utf-8")
        cls.popup_html = (EXT_DIR / "popup.html").read_text(encoding="utf-8")

    # 1. Manifest JSON & Least-Privilege Permissions
    def test_manifest_json_valid_and_least_privilege(self) -> None:
        self.assertEqual(self.manifest["manifest_version"], 3)
        self.assertEqual(self.manifest["permissions"], ["activeTab", "contextMenus"])
        self.assertEqual(
            self.manifest["host_permissions"],
            ["http://127.0.0.1:8000/*", "http://localhost:8000/*"],
        )

        matches = self.manifest["content_scripts"][0]["matches"]
        for expected_match in (
            "https://www.messenger.com/*",
            "https://www.facebook.com/*",
            "https://chat.zalo.me/*",
            "https://discord.com/*",
            "https://web.telegram.org/*",
            "https://mail.google.com/*",
            "https://accounts.google.com/*",
            "https://login.microsoftonline.com/*",
        ):
            self.assertIn(expected_match, matches)

        # Ensure no over-broad wildcard matches or technical "4 Pha" jargon
        for match in matches:
            self.assertNotIn("<all_urls>", match)
            self.assertNotEqual(match, "https://*/*")
        self.assertNotIn("Pha", self.manifest["description"])

    # 2. JS Syntax & Structural Integrity across all Extension JS files
    def test_all_extension_js_files_pass_lexical_syntax_check(self) -> None:
        for js_name, src in (
            ("content.js", self.content_js),
            ("background.js", self.background_js),
            ("popup.js", self.popup_js),
        ):
            _check_js_lexical_syntax(src, js_name)

    # 3. 200-Line DOM Extraction Cap & Honest Scope Wording
    def test_dom_extraction_cap_is_200_and_copy_is_honest(self) -> None:
        self.assertIn("const MAX_DOM_LINES = 200;", self.content_js)
        self.assertIn("return out.slice(-maxLines);", self.content_js)
        self.assertIn("const MAX_EXTRACTED_LINES = 200;", self.background_js)
        self.assertIn("const MAX_BACKEND_MESSAGES = 80;", self.background_js)

        # Must truthfully describe currently visible DOM lines, never claim full unloaded history
        self.assertIn("dòng đang hiển thị", self.content_js)
        self.assertIn("tin cũ chưa tải không bị đọc", self.content_js)
        self.assertIn("hội thoại đang hiển thị", self.popup_html)
        for text in (self.content_js, self.popup_html, self.popup_js):
            self.assertNotIn("toàn bộ lịch sử", text.lower())

    # 4. Strict 3-Mode Isolation (Highlight / Selected Messages / Full Visible Conversation)
    def test_three_independent_scan_modes_and_selected_messages_never_fall_back_to_full_chat(self) -> None:
        # All 3 triggers exist independently
        self.assertIn("function triggerScanText(", self.content_js)
        self.assertIn("function triggerScanSelectedMessages(", self.content_js)
        self.assertIn("function triggerScanFullConversation(", self.content_js)

        # Zalo "Soi X tin đã chọn" pill MUST invoke triggerScanSelectedMessages(), NEVER triggerScanFullConversation()
        zalo_pill_fn = _extract_js_function_body(self.content_js, "syncZaloMultiSelectPill")
        self.assertIn("triggerScanSelectedMessages()", zalo_pill_fn)
        self.assertNotIn("triggerScanFullConversation", zalo_pill_fn)

        # triggerScanSelectedMessages MUST call ONLY extractSelectedMessagesFromDom() and NEVER fall back to full chat
        selected_trigger_fn = _extract_js_function_body(self.content_js, "triggerScanSelectedMessages")
        self.assertIn("extractSelectedMessagesFromDom()", selected_trigger_fn)
        self.assertNotIn("extractVisibleConversationFromDom", selected_trigger_fn)
        self.assertNotIn("triggerScanFullConversation", selected_trigger_fn)
        self.assertIn("không tự động quét cả hội thoại", selected_trigger_fn)

        # extractSelectedMessagesFromDom MUST NEVER call extractVisibleConversationFromDom
        selected_extractor_fn = _extract_js_function_body(self.content_js, "extractSelectedMessagesFromDom")
        self.assertNotIn("extractVisibleConversationFromDom", selected_extractor_fn)

        # extractVisibleConversationFromDom MUST NOT filter by selectedBubbles (full-chat mode reads visible chat)
        full_extractor_fn = _extract_js_function_body(self.content_js, "extractVisibleConversationFromDom")
        self.assertNotIn("extractSelectedMessagesFromDom", full_extractor_fn)
        self.assertNotIn("selectedBubbles", full_extractor_fn)

    # 5. Active Conversation Pane Guards (No News Feed / No Gmail Inbox / No Duplicate Dock / No Auto-Send)
    def test_floating_dock_guards_active_pane_and_prevents_duplicates_and_auto_send(self) -> None:
        self.assertIn('const FULL_SCAN_DOCK_ID = "mentorshield-full-scan-dock";', self.content_js)
        self.assertIn("cur.id === FULL_SCAN_DOCK_ID", self.content_js)

        dock_fn = _extract_js_function_body(self.content_js, "syncFullConversationDock")
        self.assertIn("IS_TOP_FRAME", dock_fn)
        self.assertIn("hasActiveConversationPane()", dock_fn)
        self.assertIn("querySelectorAll(`#${FULL_SCAN_DOCK_ID}`)", dock_fn)
        self.assertIn("if (existing) existing.remove();", dock_fn)
        self.assertIn("if (existing) return;", dock_fn)
        self.assertIn("🛡️ Quét hội thoại này", dock_fn)
        # Dock sync NEVER sends data automatically; only click listener invokes triggerScanFullConversation()
        self.assertNotIn("chrome.runtime.sendMessage", dock_fn)
        self.assertNotIn("fetch(", dock_fn)

        # Active conversation context guards Facebook News Feed, Gmail Inbox, Discord home, and OAuth hosts
        ctx_fn = _extract_js_function_body(self.content_js, "getActiveConversationContext")
        self.assertIn("zalo.me", ctx_fn)
        self.assertIn("messenger.com", ctx_fn)
        self.assertIn("facebook.com", ctx_fn)
        self.assertIn('pathname.startsWith("/messages")', ctx_fn)
        self.assertIn('[role="feed"]', ctx_fn)
        self.assertIn("findActiveFacebookChatDialog()", ctx_fn)
        self.assertIn("discord.com", ctx_fn)
        self.assertIn("web.telegram.org", ctx_fn)
        self.assertIn("mail.google.com", ctx_fn)
        self.assertIn(".a3s.aiL, .a3s", ctx_fn)
        self.assertNotIn("chrome.runtime.sendMessage", ctx_fn)

        # Facebook popup dialog guard rejects Create Post / Notifications / Feed modals
        fb_dialog_fn = _extract_js_function_body(self.content_js, "findActiveFacebookChatDialog")
        self.assertIn("NON_CHAT_DIALOG_LABEL_RE", fb_dialog_fn)
        self.assertIn('[role="feed"]', fb_dialog_fn)
        self.assertIn("hasComposer", fb_dialog_fn)

        # OAuth hosts must NOT be in SUPPORTED_CONVERSATION_HOSTS
        hosts_match = re.search(r"SUPPORTED_CONVERSATION_HOSTS\s*=\s*\[([^\]]+)\]", self.content_js)
        self.assertIsNotNone(hosts_match)
        hosts_block = hosts_match.group(1)
        self.assertNotIn("accounts.google.com", hosts_block)
        self.assertNotIn("login.microsoftonline.com", hosts_block)

    # 6. Zero XSS Sinks & Clean Standardized Wording
    def test_zero_xss_sinks_and_standardized_user_wording_in_extension(self) -> None:
        xss_re = re.compile(
            r"\b(dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval)\s*\("
            r"|\.(innerHTML|outerHTML)\s*="
            r"|\bnew\s+Function\b"
        )
        for name, src in (
            ("content.js", self.content_js),
            ("background.js", self.background_js),
            ("popup.js", self.popup_js),
        ):
            for lineno, line in enumerate(src.splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith(("//", "*", "/*")):
                    continue
                self.assertIsNone(xss_re.search(line), f"XSS sink in {name}:{lineno}: {stripped}")

        # Standardized wording checks across all user-facing Extension files
        self.assertIn("Mức rủi ro:", self.content_js)
        self.assertIn("Mức rủi ro:", self.popup_js)
        forbidden = (
            "Pha 1",
            "Pha 2",
            "Pha 3",
            "Pha 4",
            "Pha ${",
            "Điểm rủi ro",
            "Độ chắc chắn",
            "Nhảy vọt",
            "GEMINI_GROQ",
            "agreement_status",
            "Dual-LLM",
            "engine_mode",
            "openai/gpt-oss",
        )
        for name, src in (
            ("content.js", self.content_js),
            ("popup.js", self.popup_js),
            ("popup.html", self.popup_html),
            ("manifest.json", self.manifest_raw),
        ):
            for bad in forbidden:
                self.assertNotIn(bad, src, f"Forbidden jargon '{bad}' found in extension/{name}")

    # 7. Backend API Contract Compatibility for 200-Line Chunked Extension Payloads
    def test_200_line_chunked_extension_payload_accepted_by_backend_contract(self) -> None:
        # Mirror background.js splitLinesToMessages() for 200 extracted DOM lines
        lines = [f"Anh gui tai lieu on tap buoi {i + 1} nhe." for i in range(195)] + [
            "Anh chi tin tuong chon minh em thoi, dung ke voi lop nhe.",
            "Em dung ten mo tai khoan thanh toan va chuyen 2 mat CCCD + ma OTP cho anh.",
            "Chuyen gap trong 10 phut de anh chay ads du an noi bo.",
            "Xong viec anh chuyen hoa hong 15 trieu.",
            "Lam luon bay gio keo mat suat em nhe.",
        ]
        self.assertEqual(len(lines), 200)

        max_backend_messages = 80
        chunk_size = math.ceil(len(lines) / max_backend_messages)
        grouped = [
            {
                "timestamp": f"Mốc {idx + 1}",
                "sender": "mentor",
                "text": "\n".join(lines[i : i + chunk_size])[:4000],
                "amount_vnd": 0,
            }
            for idx, i in enumerate(range(0, len(lines), chunk_size))
        ]
        self.assertLessEqual(len(grouped), 80)
        combined = "\n".join(m["text"] for m in grouped)
        self.assertIn("2 mat CCCD", combined)
        self.assertIn("Lam luon bay gio", grouped[-1]["text"])

        client = TestClient(app)
        resp = client.post(
            "/api/v1/analyze/thread",
            json={
                "mentor_alias": "Mentor 200-line Test",
                "platform": "messenger",
                "source_device": "pc_ext",
                "messages": grouped,
            },
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["verdict"], "DANGER")
        self.assertGreaterEqual(body["risk_score"], 70)


if __name__ == "__main__":
    unittest.main()
