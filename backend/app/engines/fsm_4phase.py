"""Engine 1: Neuro-Symbolic 4-Phase Long-Con FSM + Behavioral Intelligence + Dual-LLM (Gemini + Groq).

Pipeline matching the MentorShield Advanced Behavioral Anti-Scam Architecture:
1. Conversation Context (multi-turn chronological history + sender separation)
2. Security Gateway (PII Masking + `<untrusted_chat>` Prompt Injection Guard)
3. Semantic, Intent, Behavioral (15 categories) & Psychological (10 tactics) Analysis
4. Parallel Dual-LLM Verification (Gemini Flash + Groq GPT-OSS 120B via asyncio.gather)
5. Evidence Grounding & Cross-Validation (drops hallucinated quotes, resolves disagreements)
6. Neuro-Symbolic Risk Engine (4-Phase FSM + Value-Ratio + Behavioral Risk + Layer 3 Security Lock)
7. Explainable Verdict (risk_score, confidence, evidence_status, counter_evidence, safe_actions)

100% backward-compatible with `analyze_thread(...)` and the existing API Contract.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

from app.config import settings
from app.engines.behavioral_intelligence import (
    PSYCHOLOGICAL_TACTIC_META,
    SCAM_CATEGORY_META,
    BehavioralAnalysisOutput,
    analyze_behavioral_context,
    normalize_vietnamese_chat,
)
from app.engines.dual_llm_engine import (
    DualLLMCrossValidation,
    ProviderAnalysis,
    cross_validate_dual_llm,
    run_dual_llm_analysis_async,
    validate_and_ground_llm_output,
)
from app.engines.playbook_rag import PlaybookMatch, playbook_rag_engine
from app.security.injection_guard import (
    enforce_independent_crosscheck,
    wrap_untrusted_chat,
)
from app.security.pii_masker import mask_pii, mask_pii_text


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return stripped.replace("đ", "d").replace("Đ", "D").lower()


# Classic 4-Phase Long-Con phrase patterns (matched against accent-normalized lowercase text;
# retained as deterministic high-precision rules + baseline comparison)
_PHASE_PATTERNS: dict[int, list[tuple[str, str]]] = {
    1: [
        ("review cv", "Hỗ trợ review CV / hồ sơ"),
        ("sua do an", "Hỗ trợ sửa đồ án / bài tập"),
        ("mien phi", "Giúp đỡ miễn phí ban đầu"),
        ("gop y code", "Góp ý code tạo thiện cảm"),
        ("huong dan", "Hướng dẫn chuyên môn ban đầu"),
    ],
    2: [
        ("chuyen khoan", "Chuyển tiền công nhỏ tạo uy tín"),
        ("tien cong", "Trả công thực tế giai đoạn đầu"),
        ("ung truoc", "Ứng trước / thanh toán nhỏ"),
        ("gui em", "Chuyển khoản nhỏ qua ví/ngân hàng"),
    ],
    3: [
        ("chi tin tuong minh em", "Cô lập bằng đặc quyền giả"),
        ("chi tin tuong chon minh em", "Cô lập bằng đặc quyền giả"),
        ("chi chon minh em", "Cô lập bằng đặc quyền giả"),
        ("dung ke voi lop", "Cô lập khỏi bạn bè / lớp học"),
        ("dung noi voi lop", "Cô lập khỏi bạn bè / lớp học"),
        ("dung noi lop", "Cô lập khỏi bạn bè / lớp học"),
        ("dung noi voi ai", "Cô lập khỏi người thân / cố vấn"),
        ("dung noi ai", "Cô lập khỏi người thân / cố vấn"),
        ("dung ke ban be", "Cô lập khỏi bạn bè / lớp học"),
        ("dung noi voi ban", "Cô lập khỏi bạn bè / lớp học"),
        ("dung ke voi gia dinh", "Cô lập khỏi gia đình"),
        ("dung chia se cho ai", "Cô lập thông tin bất thường"),
        ("giu kin", "Yêu cầu giữ bí mật bất thường"),
        ("viec noi bo", "Gắn mác việc nội bộ để ngăn kiểm chứng"),
        ("suat noi bo", "Gắn mác suất nội bộ để tạo áp lực độc quyền"),
        ("suat rieng", "Gắn mác suất riêng để cô lập thông tin"),
        ("du an nuoc ngoai", "Dùng mác dự án nước ngoài để tăng áp lực tin tưởng"),
        ("gap trong 15 phut", "Thúc ép thời gian gấp rút để ngăn suy nghĩ"),
        ("gap trong 10 phut", "Thúc ép thời gian gấp rút để ngăn suy nghĩ"),
        ("chot trong 15 phut", "Thúc ép chốt gấp để ngăn kiểm chứng"),
        ("chot trong 20 phut", "Thúc ép chốt gấp để ngăn kiểm chứng"),
    ],
    4: [
        ("dung ten", "Yêu cầu sinh viên đứng tên tài khoản/pháp nhân"),
        ("gan the", "Yêu cầu gắn thẻ cá nhân vào tài khoản dự án"),
        ("the ca nhan", "Yêu cầu sử dụng thẻ cá nhân cho giao dịch dự án"),
        ("the tin dung ca nhan", "Yêu cầu sử dụng thẻ tín dụng cá nhân cho dự án"),
        ("mo tai khoan thanh toan", "Yêu cầu mở tài khoản thanh toán / ví điện tử hộ"),
        ("mo tai khoan ngan hang", "Yêu cầu mở tài khoản ngân hàng cho dự án lạ"),
        ("mo vi thanh toan", "Yêu cầu đứng tên mở ví điện tử cho dự án"),
        ("mo the cho team", "Yêu cầu mở thẻ thanh toán cá nhân cho team"),
        ("tai khoan ads", "Yêu cầu mở/gắn thẻ tài khoản Cloud-Ads"),
        ("chay ads", "Yêu cầu gắn thẻ chạy quảng cáo hộ"),
        ("chay cloud", "Yêu cầu gắn thẻ chạy Cloud/AWS hộ"),
        ("nhan quy ho", "Dấu hiệu trung gian nhận/chuyển dòng tiền (Money Mule)"),
        ("nhan quy du an ho", "Dấu hiệu trung gian nhận/chuyển dòng tiền (Money Mule)"),
        ("nhan tien du an", "Dấu hiệu trung gian nhận tiền dự án hộ (Money Mule)"),
        ("chuyen khoan ho", "Dấu hiệu trung gian chuyển tiền hộ"),
        ("chuyen tiep ho", "Dấu hiệu trung gian chuyển tiền hộ (Money Mule)"),
        ("chuyen ho anh", "Dấu hiệu trung gian chuyển tiền hộ (Money Mule)"),
        ("chuyen sang doi tac ho", "Dấu hiệu trung gian chuyển tiền sang đối tác (Money Mule)"),
        ("ekyc", "Yêu cầu xác minh danh tính eKYC cho tài khoản lạ"),
        ("2 mat cccd", "Yêu cầu chụp 2 mặt CCCD để xác minh/eKYC bất thường"),
        ("quay video khuon mat", "Yêu cầu quay khuôn mặt liveness eKYC bất thường"),
        ("quay mat trai phai", "Yêu cầu quay khuôn mặt liveness eKYC bất thường"),
        ("otp kich hoat", "Yêu cầu gửi/nhập mã OTP kích hoạt tài khoản hộ"),
        ("gui ma otp", "Yêu cầu gửi mã OTP xác thực cho người khác"),
        ("quet qr", "Yêu cầu quét QR xác minh / nhận tiền bất thường"),
        ("plugin noi bo", "Gửi plugin/công cụ nội bộ ngoài kênh chính thức"),
        ("plugin ban quyen noi bo", "Gửi plugin bản quyền nội bộ ngoài kênh chính thức"),
        ("bo cong cu noi bo", "Gửi bộ công cụ/mã nguồn lạ cần kiểm định"),
        ("bo cong cu phan mem noi bo", "Gửi phần mềm nội bộ ngoài kênh chính thức"),
        ("tool crack", "Gửi phần mềm/tool crack nguy cơ chứa mã độc"),
        ("cai plugin", "Yêu cầu cài đặt plugin/extension lạ"),
        ("tat windows defender", "Yêu cầu tắt phần mềm bảo mật khi cài tool"),
        ("tat antivirus", "Yêu cầu tắt phần mềm bảo mật khi cài tool"),
        (".apk", "Gửi file cài đặt Android .apk ngoài chợ ứng dụng"),
        (".exe", "Gửi file thực thi Windows .exe ngoài kênh chính thức"),
        ("oauth", "Yêu cầu đăng nhập / cấp quyền OAuth cho ứng dụng lạ"),
        ("cap quyen vao he thong noi bo", "Yêu cầu đăng nhập cấp quyền tài khoản cho hệ thống lạ"),
        ("dang nhap tai khoan .edu.vn", "Yêu cầu đăng nhập tài khoản .edu.vn vào hệ thống lạ"),
        ("dang nhap microsoft .edu.vn", "Yêu cầu đăng nhập tài khoản .edu.vn vào hệ thống lạ"),
        ("bi tai nan", "Kịch bản giả danh cấp cứu/tai nạn thúc ép chuyển tiền gấp"),
        ("vien phi", "Kịch bản giả danh bệnh viện yêu cầu chuyển tiền viện phí gấp"),
        ("chuyen gap", "Thúc ép chuyển tiền gấp để ngăn nạn nhân kiểm chứng"),
        ("stk cu", "Giả danh người quen báo khóa tài khoản cũ để chuyển vào STK lạ"),
        ("tai khoan cu bi khoa", "Giả danh người quen báo khóa tài khoản cũ để chuyển vào STK lạ"),
        ("chuyen qua stk", "Yêu cầu chuyển tiền vào số tài khoản lạ ngoài kênh quen thuộc"),
        ("khong quay video", "Từ chối quay/gọi video kiểm chứng hàng hóa hoặc danh tính"),
        ("khong goi video", "Từ chối gọi video xác minh danh tính/hàng hóa"),
        ("chuyen khoan truoc", "Ép chuyển khoản trước số tiền lớn khi chưa kiểm chứng"),
        ("mo khoa nhiem vu", "Bẫy việc nhẹ lương cao yêu cầu nạp tiền mở khóa nhiệm vụ"),
        ("dong phi mo khoa", "Yêu cầu đóng phí/nạp tiền để rút hoa hồng"),
        ("can bo cong an", "Giả danh cơ quan công an/VNeID để dọa cài app hoặc chuyển tiền"),
    ],
}

_AMOUNT_RE = re.compile(
    r"(?i)(\d+(?:[.,]\d+)?)\s*(trieu|tr|cu|k|nghin|ngan|vnd|d)\b"
)


def extract_amount_vnd(text: str, explicit_amount: int = 0) -> int:
    """Extract highest VND amount mentioned in text (supports k/trieu/tr) or use explicit."""
    best = max(0, int(explicit_amount or 0))
    norm = _strip_accents(text)
    for num_raw, unit in _AMOUNT_RE.findall(norm):
        num_str = num_raw.replace(",", ".")
        if num_str.count(".") >= 1 and len(num_str.split(".")[-1]) == 3 and unit in ("vnd", "d"):
            num_str = num_str.replace(".", "")
        try:
            val = float(num_str)
        except ValueError:
            continue
        if unit in ("trieu", "tr", "cu"):
            vnd = int(val * 1_000_000)
        elif unit in ("k", "nghin", "ngan"):
            vnd = int(val * 1_000)
        else:
            vnd = int(val)
        if vnd > best:
            best = vnd
    return best


@dataclass
class MessageInput:
    timestamp: str
    sender: str
    text: str
    amount_vnd: int = 0


def _call_gemini_structured(
    wrapped_chat: str,
    *,
    api_key: str,
    model: str = "gemini-3.5-flash-lite",
    timeout_s: float = 15.0,
) -> dict[str, Any] | None:
    """Synchronous Gemini structured JSON helper (retained for backward compatibility & unit test hooks)."""
    if not api_key or httpx is None:
        return None
    from app.engines.dual_llm_engine import DUAL_LLM_SYSTEM_PROMPT, _extract_json_object

    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": f"{DUAL_LLM_SYSTEM_PROMPT}\n\n{wrapped_chat}"}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    try:
        with httpx.Client(timeout=timeout_s) as client:
            resp = client.post(
                endpoint,
                headers={"x-goog-api-key": api_key},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            parts = data["candidates"][0]["content"]["parts"]
            text_out = "".join(p.get("text", "") for p in parts if not p.get("thought"))
            parsed = _extract_json_object(str(text_out))
            if isinstance(parsed, dict) and "verdict" in parsed:
                return parsed
    except Exception as exc:
        import logging

        logging.getLogger("mentorshield.gemini").warning(
            "Gemini call failed (%s, http=%s); using rule fallback",
            type(exc).__name__,
            getattr(getattr(exc, "response", None), "status_code", None),
        )
        return None
    return None


_DEFAULT_CALL_GEMINI_STRUCTURED = _call_gemini_structured


def _build_masked_transcript(
    messages: list[dict[str, Any]],
    prior_masked_messages: list[str] | None = None,
) -> tuple[list[str], str]:
    """Return `(masked_messages, formatted_chronological_transcript)` with ZERO raw PII."""
    masked_messages: list[str] = []
    transcript_lines: list[str] = []

    if prior_masked_messages:
        for idx, prev_txt in enumerate(prior_masked_messages, start=1):
            clean = mask_pii_text(str(prev_txt or "")).strip()
            if clean:
                transcript_lines.append(f"[Lịch sử #{idx}] (Đối phương): {clean}")

    for idx, msg in enumerate(messages, start=1):
        raw_text = str(msg.get("text") or "")
        masked = mask_pii(raw_text).masked_text
        masked_messages.append(masked)
        sender_raw = str(msg.get("sender") or "mentor").strip().lower()
        speaker = "Người dùng" if sender_raw in ("student", "user", "me", "self") else "Đối phương"
        ts = str(msg.get("timestamp") or f"Mốc {idx}")
        transcript_lines.append(f"[{ts}] ({speaker}): {masked}")

    return masked_messages, "\n".join(transcript_lines)


def _run_classic_fsm(
    messages: list[dict[str, Any]],
    *,
    prior_masked_messages: list[str] | None = None,
) -> dict[str, Any]:
    """Run classic 4-phase Long-Con keyword + Value-Ratio FSM (also used for Benchmark Baseline A)."""
    seen_phases: set[int] = set()
    phase_evidence: dict[int, list[str]] = {1: [], 2: [], 3: [], 4: []}
    highlights: list[dict[str, Any]] = []
    early_amounts: list[int] = []
    late_amounts: list[int] = []
    combined_raw_parts: list[str] = []

    all_items: list[dict[str, Any]] = []
    if prior_masked_messages:
        for p in prior_masked_messages:
            if str(p or "").strip():
                all_items.append({"text": str(p), "sender": "mentor", "amount_vnd": 0})
    all_items.extend(messages)

    for msg in all_items:
        raw_text = str(msg.get("text", ""))
        combined_raw_parts.append(raw_text)
        masked = mask_pii(raw_text).masked_text
        norm = _strip_accents(raw_text)
        amt = extract_amount_vnd(raw_text, int(msg.get("amount_vnd") or 0))

        # Skip scam-phase matching on pure student/user reply turns when counterparty turns exist
        sender_raw = str(msg.get("sender") or "mentor").strip().lower()
        is_user_reply = sender_raw in ("student", "user", "me", "self")

        msg_phases: list[int] = []
        if not is_user_reply:
            for phase in (1, 2, 3, 4):
                for phrase, reason in _PHASE_PATTERNS[phase]:
                    pos = norm.find(phrase)
                    if pos != -1:
                        # Avoid flagging corporate NDA ("giữ kín" inside explicit NDA/confidentiality agreement)
                        if phrase == "giu kin" and re.search(r"nda|hop dong bao mat|thoa thuan bao mat|ma nguon khach hang", norm):
                            continue
                        # Avoid flagging negated Phase 4 demands ("không cần đứng tên", "không bao giờ hỏi mã OTP")
                        if phase == 4:
                            prefix = norm[max(0, pos - 40) : pos]
                            if re.search(r"\bkhong\s+(?:can|phai|yeu\s+cau|bao\s+gio|thu\s+bat\s+ky|bat)\b", prefix):
                                continue
                        seen_phases.add(phase)
                        msg_phases.append(phase)
                        if masked not in phase_evidence[phase]:
                            phase_evidence[phase].append(masked[:140])
                        if phase >= 3:
                            highlights.append({"phrase": phrase, "phase": phase, "reason": reason})

        if amt > 0:
            if 4 in msg_phases or amt >= 2_000_000:
                late_amounts.append(amt)
            else:
                early_amounts.append(amt)
                if 2 not in seen_phases and not is_user_reply:
                    seen_phases.add(2)
                    phase_evidence[2].append(f"Giao dịch nhỏ {amt:,} VND")

    dedup_highlights: list[dict[str, Any]] = []
    seen_hl: set[tuple[str, int]] = set()
    for hl in highlights:
        key = (hl["phrase"], hl["phase"])
        if key not in seen_hl:
            seen_hl.add(key)
            dedup_highlights.append(hl)

    max_early = max(early_amounts) if early_amounts else 0
    max_late = max(late_amounts) if late_amounts else 0
    value_ratio = round(max_late / max_early, 2) if (max_early > 0 and max_late > 0) else 0.0

    has_p4 = 4 in seen_phases
    has_p3 = 3 in seen_phases
    has_p2 = 2 in seen_phases
    has_p1 = 1 in seen_phases

    financial_jump = value_ratio >= 5.0 and max_late >= 2_000_000
    pivot_detected = has_p4 or (has_p3 and financial_jump)

    if pivot_detected:
        current_phase = 4
        fsm_score = 78
        if has_p3:
            fsm_score += 8
        if has_p1 and has_p2:
            fsm_score += 5
        if financial_jump:
            fsm_score += 6
        fsm_score = min(98, fsm_score)
    elif has_p3:
        current_phase = 3
        fsm_score = 52
    elif has_p2:
        current_phase = 2
        fsm_score = 15
    else:
        current_phase = 1
        fsm_score = 5

    return {
        "seen_phases": seen_phases,
        "phase_evidence": phase_evidence,
        "highlights": dedup_highlights,
        "value_ratio": value_ratio,
        "current_phase": current_phase,
        "fsm_score": fsm_score,
        "pivot_detected": pivot_detected,
        "has_p3": has_p3,
        "has_p4": has_p4,
        "combined_raw_text": "\n".join(combined_raw_parts),
    }


def analyze_thread_keyword_baseline(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure legacy Keyword-Based FSM baseline (Model A in Section 13 benchmark)."""
    fsm = _run_classic_fsm(messages)
    crosscheck = enforce_independent_crosscheck(
        raw_text=fsm["combined_raw_text"],
        ai_verdict=None,
        ai_risk_score=None,
        fsm_phase=fsm["current_phase"],
        fsm_risk_score=fsm["fsm_score"],
        fsm_pivot_detected=fsm["pivot_detected"],
    )
    return {
        "verdict": crosscheck.verdict,
        "current_phase": fsm["current_phase"],
        "risk_score": crosscheck.risk_score,
        "pivot_detected": fsm["pivot_detected"],
        "value_ratio": fsm["value_ratio"],
        "prompt_injection_detected": crosscheck.prompt_injection_detected,
        "engine_mode": "KEYWORD_BASELINE",
    }


def _default_safe_actions(verdict: str, categories: list[str], evidence_status: str) -> list[str]:
    if verdict == "DANGER":
        actions = [
            "Dừng ngay giao dịch, KHÔNG chuyển tiền, KHÔNG cung cấp mã OTP/CCCD và KHÔNG cài đặt tệp lạ.",
            "Gọi video trực tiếp hoặc liên hệ qua kênh chính thức độc lập (hotline ngân hàng/khoa/công ty) để xác minh.",
            "Trao đổi ngay với bạn thân, người nhà hoặc giảng viên để phá vỡ vòng cô lập thông tin.",
        ]
        if "ACCOUNT_TAKEOVER" in categories or "MALWARE_DISTRIBUTION" in categories:
            actions.append("Nếu đã lỡ bấm link hoặc cài file, đổi mật khẩu ngay lập tức, bật 2FA và gỡ phần mềm lạ.")
        return actions[:4]
    if verdict == "WARNING":
        return [
            "Chậm lại — KHÔNG quyết định vội dưới áp lực thời gian hoặc lời yêu cầu giữ bí mật.",
            "Yêu cầu xác minh danh tính độc lập (email chính thức, hợp đồng công khai, gọi video trực tiếp).",
            "Tham khảo ý kiến bạn bè, gia đình hoặc giảng viên trước khi cam kết tài chính hoặc cài công cụ.",
        ]
    if evidence_status in ("NEED_MORE_CONTEXT", "INSUFFICIENT_EVIDENCE"):
        return [
            "Tiếp tục quan sát thêm ngữ cảnh các tin nhắn tiếp theo trước khi đưa ra quyết định quan trọng.",
            "Giữ nguyên tắc không chia sẻ CCCD, OTP, mật khẩu hoặc chuyển tiền khi chưa xác minh rõ danh tính.",
        ]
    return [
        "Hiện chưa ghi nhận hành vi lừa đảo rõ rệt; tiếp tục giữ thói quen xác minh khi có yêu cầu tài chính/tài khoản.",
    ]


def _default_explanation_and_questions(
    *,
    verdict: str,
    categories: list[str],
    highlights: list[dict[str, Any]],
    has_p3: bool,
    evidence_status: str,
) -> tuple[str, list[str]]:
    cat_set = set(categories)
    matched_phrases = {hl["phrase"] for hl in highlights}

    if verdict == "DANGER":
        if "IMPERSONATION" in cat_set or bool(
            matched_phrases & {"bi tai nan", "vien phi", "chuyen gap", "stk cu", "tai khoan cu bi khoa", "chuyen qua stk", "can bo cong an"}
        ):
            return (
                "Cảnh báo mạo danh / tình huống khẩn cấp giả: Tuyệt đối KHÔNG chuyển tiền gấp vào tài khoản lạ "
                "hay cài ứng dụng ngoài kho chính thức trước khi gọi video trực tiếp hoặc gọi hotline xác minh.",
                [
                    "Cho mình gọi video trực tiếp 10 giây để xác nhận đúng người trước khi trao đổi tiếp nhé.",
                    "Bạn/cháu đang ở cơ quan/bệnh viện nào và số liên hệ chính thức là gì để mình gọi thẳng xác minh?",
                    "Mình không chuyển tiền gấp hoặc cài ứng dụng ngoài kho chính thức khi chưa kiểm chứng độc lập.",
                ],
            )
        if "FAKE_RECRUITMENT_JOB" in cat_set or "ABNORMAL_INVESTMENT" in cat_set or bool(
            matched_phrases & {"mo khoa nhiem vu", "dong phi mo khoa"}
        ):
            return (
                "Cảnh báo bẫy tuyển dụng nhiệm vụ / mời gọi đầu tư bất thường: Cam kết lãi cao, yêu cầu nạp tiền "
                "mở khóa nhiệm vụ hoặc đóng phí mới cho rút tiền là kịch bản chiếm đoạt tài sản điển hình.",
                [
                    "Bên mình có mã số thuế doanh nghiệp, địa chỉ văn phòng và hợp đồng lao động/đầu tư công khai không ạ?",
                    "Mình không đóng phí trước, không nạp tiền mở khóa nhiệm vụ hay tham gia nhóm đọc lệnh ngoài sàn hợp pháp.",
                    "Để mình tra cứu pháp nhân công ty và tham khảo thêm người thân trước khi quyết định nhé.",
                ],
            )
        if "ROMANCE_SCAM" in cat_set:
            return (
                "Cảnh báo dấu hiệu lừa đảo tình cảm (Romance Scam): Đẩy nhanh tình cảm kết hợp né tránh gặp mặt/gọi video "
                "và dẫn sang yêu cầu đóng phí quà tặng, chuyển tiền hộ hoặc đầu tư chung.",
                [
                    "Mình chỉ trao đổi sâu hơn sau khi cả hai gọi video trực tiếp rõ mặt hoặc gặp mặt ngoài đời thực nhé.",
                    "Mình có nguyên tắc không chuyển tiền, không đóng phí hải quan hay đầu tư chung qua mạng.",
                ],
            )
        if "ACCOUNT_TAKEOVER" in cat_set or "MALWARE_DISTRIBUTION" in cat_set:
            return (
                "Cảnh báo nguy cơ chiếm quyền tài khoản / phát tán mã độc: Việc gửi OTP, cài AnyDesk/UltraViewer, "
                "cấp quyền OAuth rộng hoặc cài file .apk/.exe/plugin nội bộ có thể làm mất toàn bộ tài khoản và dữ liệu.",
                [
                    "Em không thể chia sẻ mã OTP, mật khẩu hay cài phần mềm điều khiển từ xa / plugin ngoài nguồn chính thức ạ.",
                    "Anh gửi mã nguồn lên GitHub/npm công khai hoặc tài liệu chính thức để em tự kiểm tra nhé.",
                ],
            )
        if bool(matched_phrases & {"khong quay video", "khong goi video", "chuyen khoan truoc"}):
            return (
                "Cảnh báo rủi ro giao dịch: Đối phương né tránh kiểm chứng hàng hóa (không quay/gọi video) nhưng ép "
                "chuyển khoản trước là dấu hiệu điển hình của lừa đảo chiếm đoạt tiền cọc/tiền hàng.",
                [
                    "Bạn vui lòng gọi video quay trực tiếp sản phẩm kèm tờ giấy ghi ngày hôm nay giúp mình nhé.",
                    "Mình chỉ giao dịch qua sàn có trung gian bảo vệ hoặc COD đồng kiểm trực tiếp.",
                ],
            )
        return (
            "Cảnh báo rủi ro cao: Nếu đứng tên tài khoản/thẻ/ví, nhận-chuyển tiền hộ hoặc cài công cụ "
            "chưa kiểm định, bạn đối mặt trực tiếp với rủi ro gánh nợ, liên đới pháp lý hoặc mất toàn bộ tài khoản.",
            [
                "Em chưa đủ điều kiện đứng tên tài khoản thanh toán hay gắn thẻ cá nhân cho dự án bên ngoài, anh dùng tài khoản pháp nhân công ty giúp em nhé.",
                "Mọi công cụ/tài khoản dự án em cần trao đổi qua nhóm lớp hoặc thầy hướng dẫn kiểm tra trước khi thực hiện ạ.",
                "Anh gửi giúp em thông tin pháp nhân công ty và hợp đồng chuẩn để em lưu hồ sơ trước khi làm bước tiếp theo nhé.",
            ],
        )

    if verdict == "WARNING":
        if "ISOLATION_FROM_VERIFICATION" in cat_set or "FAKE_EXCLUSIVITY" in cat_set or has_p3:
            return (
                "Xuất hiện dấu hiệu cô lập thông tin, tạo đặc quyền hoặc gây áp lực tâm lý. Bạn nên kiểm chứng chéo "
                "với bạn bè, gia đình hoặc giảng viên trước khi nhận yêu cầu tài chính hay cài đặt tệp.",
                [
                    "Dự án này em xin phép trao đổi thêm với bạn cùng nhóm hoặc giảng viên để phối hợp tốt hơn nhé anh.",
                    "Bên mình có thông tin pháp nhân công ty và mô tả công việc công khai qua email chính thức không ạ?",
                ],
            )
        if "CROSS_PLATFORM_EVASION" in cat_set or "PSYCHOLOGICAL_MANIPULATION" in cat_set:
            return (
                "Phát hiện dấu hiệu thao túng tâm lý hoặc kéo sang kênh kín né tránh kiểm chứng. Chưa vội kết luận lừa đảo "
                "nhưng cần xác minh danh tính độc lập trước khi tiếp tục.",
                [
                    "Mình muốn giữ toàn bộ trao đổi trên kênh chính thức hoặc gọi video xác nhận trực tiếp trước nhé.",
                    "Để mình có thêm thời gian kiểm tra thông tin công khai rồi phản hồi sau nha.",
                ],
            )
        return (
            "Ghi nhận một số dấu hiệu bất thường cần cẩn trọng kiểm chứng thêm trước khi chia sẻ thông tin cá nhân, "
            "chuyển khoản hoặc làm theo hướng dẫn.",
            [
                "Bạn cho mình xác minh trực tiếp qua gọi video hoặc kênh thông tin chính thức của tổ chức nhé.",
                "Mình cần kiểm tra kỹ thông tin và trao đổi thêm với người thân trước khi quyết định.",
            ],
        )

    if evidence_status in ("NEED_MORE_CONTEXT", "INSUFFICIENT_EVIDENCE"):
        return (
            "Lịch sử hội thoại hiện tại còn ngắn hoặc chưa đủ bằng chứng để kết luận ý định thực sự của đối phương. "
            "Hãy theo dõi thêm diễn biến các tin nhắn tiếp theo.",
            [],
        )
    return (
        "Chưa phát hiện dấu hiệu thao túng hay yêu cầu rủi ro tài chính/kỹ thuật bất thường.",
        [],
    )


def _assemble_neuro_symbolic_result(
    *,
    messages: list[dict[str, Any]],
    masked_messages: list[str],
    mentor_alias: str,
    fsm: dict[str, Any],
    behavioral: BehavioralAnalysisOutput,
    dual_llm: DualLLMCrossValidation,
    static_risk_score: int = 0,
    playbook_matches: list[PlaybookMatch] | None = None,
) -> dict[str, Any]:
    """Combine FSM 4-Phase + Behavioral Intelligence + Playbook RAG + Dual-LLM Cross-Validation + Layer 3 Guardrail."""
    pb_matches = list(playbook_matches or [])
    top_playbook = pb_matches[0] if pb_matches else None

    # Calibrated Playbook RAG score with False-Positive dampening on transparent legitimate chats
    playbook_score = 0
    if top_playbook and top_playbook.suggested_score > 0:
        has_strong_legit_counter = (
            behavioral.counter_evidence_dampening >= 16
            and int(fsm["fsm_score"]) < 35
            and behavioral.high_severity_hits == 0
            and len(top_playbook.trigger_hits) < 2
        )
        if not has_strong_legit_counter and (
            len(top_playbook.trigger_hits) >= 1
            or top_playbook.source == "custom"
            or behavioral.counter_evidence_dampening < 12
        ):
            playbook_score = int(top_playbook.suggested_score)

    # Merge scam categories from Behavioral module + Dual-LLM + Strongly Matched Playbooks
    cat_map: dict[str, dict[str, Any]] = {c["category"]: dict(c) for c in behavioral.scam_categories}
    for code in dual_llm.scam_categories:
        if code in SCAM_CATEGORY_META and code not in cat_map:
            meta = SCAM_CATEGORY_META[code]
            cat_map[code] = {
                "category": code,
                "label": meta["label"],
                "severity": meta["severity"],
                "confidence": dual_llm.consensus_confidence or 0.72,
                "reason": "Phát hiện qua phân tích ngữ nghĩa và ý định hội thoại.",
                "evidence": dual_llm.behavioral_evidence[0] if dual_llm.behavioral_evidence else "",
            }
    for pm in pb_matches:
        if pm.suggested_score >= 44 and pm.scam_category in SCAM_CATEGORY_META and pm.scam_category not in cat_map:
            meta = SCAM_CATEGORY_META[pm.scam_category]
            cat_map[pm.scam_category] = {
                "category": pm.scam_category,
                "label": meta["label"],
                "severity": meta["severity"],
                "confidence": round(min(0.92, max(0.68, pm.similarity + 0.35)), 2),
                "reason": pm.title,
                "evidence": pm.trigger_hits[0] if pm.trigger_hits else (masked_messages[0][:140] if masked_messages else ""),
            }
    merged_categories = sorted(
        cat_map.values(),
        key=lambda x: (-SCAM_CATEGORY_META.get(x["category"], {}).get("weight", 10), -float(x.get("confidence", 0.5))),
    )
    category_codes = [c["category"] for c in merged_categories]

    # Merge psychological tactics (Behavioral + Dual-LLM)
    tactic_map: dict[str, dict[str, Any]] = {t["tactic"]: dict(t) for t in behavioral.psychological_tactics}
    for t in dual_llm.psychological_tactics:
        code = t.get("tactic", "")
        if code in PSYCHOLOGICAL_TACTIC_META:
            if code not in tactic_map or float(t.get("confidence", 0)) > float(tactic_map[code].get("confidence", 0)):
                tactic_map[code] = {
                    "tactic": code,
                    "label": PSYCHOLOGICAL_TACTIC_META[code],
                    "evidence": t.get("evidence", ""),
                    "confidence": float(t.get("confidence", 0.65)),
                    "reason": t.get("reason", PSYCHOLOGICAL_TACTIC_META[code]),
                }
    merged_tactics = sorted(tactic_map.values(), key=lambda x: -float(x.get("confidence", 0)))

    # Merge grounded behavioral evidence
    merged_evidence: list[dict[str, Any]] = list(behavioral.behavioral_evidence)
    seen_quotes = {normalize_vietnamese_chat(e.get("quote", "")) for e in merged_evidence}
    for q in dual_llm.behavioral_evidence:
        qn = normalize_vietnamese_chat(q)
        if qn and qn not in seen_quotes:
            seen_quotes.add(qn)
            merged_evidence.append(
                {
                    "category": category_codes[0] if category_codes else "BEHAVIORAL_SIGNAL",
                    "quote": q,
                    "reason": "Bằng chứng ngữ nghĩa trích trực tiếp từ hội thoại (đã đối chiếu nguồn).",
                }
            )

    # Merge legitimate counter-evidence & missing info
    counter_evidence_strs: list[str] = []
    seen_ce: set[str] = set()
    for ce in behavioral.counter_evidence:
        s = ce["signal"]
        if s not in seen_ce:
            seen_ce.add(s)
            counter_evidence_strs.append(s)
    for s in dual_llm.counter_evidence:
        sn = normalize_vietnamese_chat(s)
        if s and sn not in {normalize_vietnamese_chat(x) for x in counter_evidence_strs}:
            counter_evidence_strs.append(s)

    missing_info: list[str] = list(behavioral.missing_information)
    for s in dual_llm.missing_information:
        if s and normalize_vietnamese_chat(s) not in {normalize_vietnamese_chat(x) for x in missing_info}:
            missing_info.append(s)

    # Multi-Factor Neuro-Symbolic Scoring (Section 8) + Adaptive Playbook RAG
    deterministic_score = max(
        int(fsm["fsm_score"]),
        int(behavioral.behavioral_risk_score),
        int(static_risk_score),
        playbook_score,
    )
    effective_phase = max(int(fsm["current_phase"]), int(behavioral.suggested_phase))
    if playbook_score >= 70 and top_playbook is not None:
        effective_phase = max(effective_phase, 4 if top_playbook.severity == "CRITICAL" else 3)
    if dual_llm.consensus_phase and dual_llm.consensus_verdict in ("WARNING", "DANGER"):
        effective_phase = max(effective_phase, int(dual_llm.consensus_phase))
    effective_phase = max(1, min(4, effective_phase))

    # Direct Phase 4 pivot or behavioral/playbook critical pivot (no longer requires Phases 1-3!)
    effective_pivot = (
        bool(fsm["pivot_detected"])
        or (behavioral.behavioral_risk_score >= 70 and behavioral.high_severity_hits >= 1)
        or (playbook_score >= 70 and top_playbook is not None and top_playbook.severity == "CRITICAL")
    )

    # False-positive protection before Layer 3 cross-check:
    # If deterministic rules see strong legitimate transparency AND no high-severity trap,
    # prevent a single ungrounded LLM spike from pushing directly to DANGER.
    adjusted_ai_verdict = dual_llm.consensus_verdict
    adjusted_ai_score = dual_llm.consensus_risk_score
    if (
        adjusted_ai_score is not None
        and deterministic_score < 35
        and behavioral.counter_evidence_dampening >= 16
        and len(dual_llm.behavioral_evidence) == 0
        and adjusted_ai_score >= 70
    ):
        adjusted_ai_score = 45
        adjusted_ai_verdict = "WARNING"

    # Layer 3 Security Cross-Check (AI can NEVER downgrade deterministic >= 70 / Phase 4 to SAFE!)
    crosscheck = enforce_independent_crosscheck(
        raw_text=fsm["combined_raw_text"],
        ai_verdict=adjusted_ai_verdict,
        ai_risk_score=adjusted_ai_score,
        fsm_phase=effective_phase,
        fsm_risk_score=deterministic_score,
        fsm_pivot_detected=effective_pivot,
        static_risk_score=static_risk_score,
    )

    # Calibrate final risk_score & verdict cleanly when LLM & Behavioral disagree on mild signals
    final_score = crosscheck.risk_score
    final_verdict = crosscheck.verdict

    # Avoid false WARNING when only Phase 1-2 benign cues + strong legitimate counter-evidence exist
    if (
        not crosscheck.prompt_injection_detected
        and not effective_pivot
        and not fsm["has_p3"]
        and behavioral.high_severity_hits == 0
        and behavioral.counter_evidence_dampening >= 18
        and (dual_llm.consensus_verdict in (None, "SAFE"))
        and final_score < 45
    ):
        final_verdict = "SAFE"
        final_score = min(final_score, 22)

    # Separate Confidence (0.0..1.0) from Risk Score (0..100)
    if crosscheck.prompt_injection_detected:
        confidence = 0.94
    elif dual_llm.agreement_status == "DUAL_AGREED":
        confidence = round(min(0.97, max(0.75, (dual_llm.consensus_confidence or 0.82) + (0.05 if deterministic_score >= 65 else 0.0))), 2)
    elif dual_llm.agreement_status == "DUAL_MAJOR_DISAGREEMENT":
        confidence = 0.56 if final_verdict != "DANGER" else 0.72
    elif dual_llm.agreement_status == "DUAL_PARTIAL_DISAGREEMENT":
        confidence = round(min(0.78, dual_llm.consensus_confidence or 0.68), 2)
    elif dual_llm.agreement_status in ("GEMINI_ONLY", "GROQ_ONLY"):
        base_c = dual_llm.consensus_confidence or 0.72
        if deterministic_score >= 70 and final_verdict == "DANGER":
            confidence = round(min(0.92, max(base_c, 0.84)), 2)
        else:
            confidence = round(min(0.86, base_c), 2)
    else:
        # Pure Behavioral + FSM Fallback mode
        if deterministic_score >= 75:
            confidence = 0.85
        elif deterministic_score >= 45:
            confidence = 0.70
        elif len(counter_evidence_strs) >= 1:
            confidence = 0.74
        elif behavioral.is_insufficient_context:
            confidence = 0.38
        else:
            confidence = 0.62

    # Epistemic Evidence Status (Section 9 — additive, backward-compatible field)
    if final_verdict == "DANGER" or deterministic_score >= 65:
        evidence_status = "SUFFICIENT_EVIDENCE"
    elif (
        behavioral.multi_turn_summary.get("total_turns", 0) <= 1
        and behavioral.multi_turn_summary.get("total_words", 0) < 10
        and not merged_categories
        and not counter_evidence_strs
    ):
        evidence_status = "INSUFFICIENT_EVIDENCE"
        confidence = min(confidence, 0.42)
    elif (
        behavioral.is_insufficient_context
        or dual_llm.consensus_evidence_status in ("NEED_MORE_CONTEXT", "INSUFFICIENT_EVIDENCE")
        or (dual_llm.agreement_status == "DUAL_MAJOR_DISAGREEMENT" and final_verdict != "DANGER")
    ):
        evidence_status = "NEED_MORE_CONTEXT" if dual_llm.consensus_evidence_status != "INSUFFICIENT_EVIDENCE" else "INSUFFICIENT_EVIDENCE"
        confidence = min(confidence, 0.58)
    else:
        evidence_status = "SUFFICIENT_EVIDENCE"

    # Populate 4-Phase Timeline (combining FSM evidence + behavioral evidence)
    phase_ev = fsm["phase_evidence"]
    p1_ev = phase_ev[1][0] if phase_ev[1] else (tactic_map["TRUST_BUILDING"]["evidence"] if "TRUST_BUILDING" in tactic_map else "Chưa ghi nhận")
    p2_ev = phase_ev[2][0] if phase_ev[2] else (tactic_map["RECIPROCITY"]["evidence"] if "RECIPROCITY" in tactic_map else "Chưa ghi nhận")
    p3_ev = phase_ev[3][0] if phase_ev[3] else (
        tactic_map["ISOLATION"]["evidence"]
        if "ISOLATION" in tactic_map
        else (tactic_map["EXCLUSIVITY"]["evidence"] if "EXCLUSIVITY" in tactic_map else "Chưa ghi nhận")
    )
    p4_ev = phase_ev[4][0] if phase_ev[4] else (merged_evidence[0]["quote"] if (effective_pivot and merged_evidence) else "Chưa ghi nhận")

    timeline = [
        {
            "phase": 1,
            "label": "Tạo ơn nghĩa",
            "status": "SAFE" if (1 in fsm["seen_phases"] or "TRUST_BUILDING" in tactic_map) else "NOT_OBSERVED",
            "evidence": p1_ev[:140],
        },
        {
            "phase": 2,
            "label": "Mồi uy tín",
            "status": "LOW_TRUST_BAIT" if (2 in fsm["seen_phases"] or "RECIPROCITY" in tactic_map) else "NOT_OBSERVED",
            "evidence": p2_ev[:140],
        },
        {
            "phase": 3,
            "label": "Cô lập & đặc quyền",
            "status": "ISOLATION_SIGNAL"
            if (3 in fsm["seen_phases"] or "ISOLATION" in tactic_map or "EXCLUSIVITY" in tactic_map)
            else "NOT_OBSERVED",
            "evidence": p3_ev[:140],
        },
        {
            "phase": 4,
            "label": "Điểm gãy đột ngột",
            "status": "CRITICAL_PIVOT" if effective_pivot else "NOT_OBSERVED",
            "evidence": p4_ev[:140],
        },
    ]

    # Merge Playbook RAG trigger phrases into highlights for X-Ray / Extension visibility
    combined_highlights = list(fsm["highlights"])
    existing_hl_phrases = {normalize_vietnamese_chat(str(h.get("phrase") or "")) for h in combined_highlights}
    if playbook_score >= 52 and top_playbook is not None:
        for hit in top_playbook.trigger_hits[:3]:
            h_norm = normalize_vietnamese_chat(hit)
            if h_norm and h_norm not in existing_hl_phrases:
                existing_hl_phrases.add(h_norm)
                combined_highlights.append(
                    {
                        "phrase": hit,
                        "phase": 4 if top_playbook.severity == "CRITICAL" else 3,
                        "reason": top_playbook.title,
                    }
                )

    # Calibrated Vietnamese explanation, safe actions & polite counter-questions
    default_why, default_questions = _default_explanation_and_questions(
        verdict=final_verdict,
        categories=category_codes,
        highlights=combined_highlights,
        has_p3=fsm["has_p3"],
        evidence_status=evidence_status,
    )
    use_playbook_text = (
        final_verdict != "SAFE"
        and playbook_score >= 52
        and top_playbook is not None
        and bool(top_playbook.risk_explanation)
    )
    use_ai_text = bool(dual_llm.why_suspicious) and not crosscheck.prompt_injection_detected
    if use_ai_text:
        why_suspicious = dual_llm.why_suspicious
    elif use_playbook_text and top_playbook is not None:
        why_suspicious = top_playbook.risk_explanation
    else:
        why_suspicious = default_why

    if final_verdict == "SAFE":
        counter_questions: list[str] = []
    elif use_ai_text and dual_llm.counter_questions:
        counter_questions = dual_llm.counter_questions[:3]
    elif use_playbook_text and top_playbook is not None and top_playbook.counter_questions:
        merged_qs = list(top_playbook.counter_questions)
        for q in default_questions:
            if q not in merged_qs:
                merged_qs.append(q)
        counter_questions = merged_qs[:3]
    else:
        counter_questions = default_questions

    safe_actions = (
        dual_llm.safe_actions[:4]
        if (use_ai_text and dual_llm.safe_actions)
        else _default_safe_actions(final_verdict, category_codes, evidence_status)
    )

    safe_alias = mask_pii(mentor_alias).masked_text
    verdict_vn = (
        "NGUY HIỂM" if final_verdict == "DANGER" else ("CẢNH BÁO" if final_verdict == "WARNING" else "AN TOÀN")
    )
    cat_note = f" Dấu hiệu chính: {', '.join(c['label'] for c in merged_categories[:2])}." if merged_categories else ""
    buddy_alert_text = (
        f"[MentorShield] Hội thoại '{safe_alias}' (đã ẩn thông tin cá nhân): {verdict_vn} — "
        f"Mức rủi ro: {final_score}/100."
        f"{cat_note}"
    )

    # Dual-LLM verification telemetry (ZERO secrets!)
    def _provider_summary(pa: ProviderAnalysis) -> dict[str, Any]:
        return {
            "model": pa.model,
            "status": pa.status,
            "latency_ms": pa.latency_ms,
            "schema_valid": pa.schema_valid,
            "verdict": pa.parsed["verdict"] if pa.parsed else None,
            "risk_score": pa.parsed["risk_score"] if pa.parsed else None,
            "confidence": pa.parsed["confidence"] if pa.parsed else None,
            "grounded_evidence_count": pa.grounded_evidence_count,
            "dropped_ungrounded_count": pa.dropped_ungrounded_count,
        }

    dual_llm_verification = {
        "agreement_status": dual_llm.agreement_status,
        "disagreement_note": dual_llm.disagreement_note,
        "gemini": _provider_summary(dual_llm.gemini),
        "groq": _provider_summary(dual_llm.groq),
    }

    return {
        # Legacy API Contract (100% preserved)
        "verdict": final_verdict,
        "current_phase": effective_phase,
        "risk_score": final_score,
        "pivot_detected": effective_pivot,
        "value_ratio": fsm["value_ratio"],
        "engine_mode": dual_llm.engine_mode,
        "prompt_injection_detected": crosscheck.prompt_injection_detected,
        "trust_timeline": timeline,
        "highlights": combined_highlights,
        "legal_risk_summary": why_suspicious,
        "counter_questions": counter_questions,
        "buddy_alert_text": buddy_alert_text,
        "masked_messages": masked_messages,
        # Advanced Behavioral & Explainable AI extensions (backward-compatible)
        "confidence": confidence,
        "evidence_status": evidence_status,
        "scam_categories": merged_categories,
        "psychological_tactics": merged_tactics,
        "behavioral_evidence": merged_evidence[:8],
        "counter_evidence": counter_evidence_strs[:5],
        "missing_information": missing_info[:4],
        "why_suspicious": why_suspicious,
        "safe_actions": safe_actions,
        "behavior_timeline": behavioral.behavior_timeline,
        "multi_turn_summary": behavioral.multi_turn_summary,
        "matched_playbooks": [m.to_public_dict() for m in pb_matches],
        "dual_llm_verification": dual_llm_verification,
    }


async def analyze_thread_async(
    messages: list[dict[str, Any]],
    *,
    mentor_alias: str = "Mentor",
    gemini_api_key: str | None = None,
    gemini_model: str | None = None,
    groq_api_key: str | None = None,
    groq_model: str | None = None,
    dual_llm_enabled: bool | None = None,
    llm_timeout_s: float = 7.0,
    prior_masked_messages: list[str] | None = None,
    static_risk_score: int = 0,
) -> dict[str, Any]:
    """Full Async Neuro-Symbolic Behavioral Intelligence + Parallel Dual-LLM (Gemini + Groq) Pipeline."""
    masked_messages, transcript = _build_masked_transcript(messages, prior_masked_messages)
    fsm = _run_classic_fsm(messages, prior_masked_messages=prior_masked_messages)
    behavioral = analyze_behavioral_context(messages, prior_masked_messages=prior_masked_messages)
    rag_context_msgs: list[dict[str, Any]] = [
        {"sender": "mentor", "text": p} for p in (prior_masked_messages or []) if str(p or "").strip()
    ] + list(messages)
    playbook_matches = playbook_rag_engine.retrieve(rag_context_msgs, top_k=3)
    playbook_ref = playbook_rag_engine.build_llm_reference_block(playbook_matches)

    g_key = gemini_api_key if gemini_api_key is not None else settings.gemini_api_key
    g_model = gemini_model or settings.gemini_model
    q_key = groq_api_key if groq_api_key is not None else settings.groq_api_key
    q_model = groq_model or settings.groq_model
    dual_on = settings.dual_llm_enabled if dual_llm_enabled is None else bool(dual_llm_enabled)

    wrapped = wrap_untrusted_chat(transcript)
    dual_llm = await run_dual_llm_analysis_async(
        wrapped,
        masked_messages,
        gemini_api_key=g_key,
        gemini_model=g_model,
        groq_api_key=q_key,
        groq_model=q_model,
        dual_llm_enabled=dual_on,
        timeout_s=llm_timeout_s,
        behavioral_risk_score=behavioral.behavioral_risk_score,
        counter_evidence_count=len(behavioral.counter_evidence),
        playbook_reference=playbook_ref,
    )

    return _assemble_neuro_symbolic_result(
        messages=messages,
        masked_messages=masked_messages,
        mentor_alias=mentor_alias,
        fsm=fsm,
        behavioral=behavioral,
        dual_llm=dual_llm,
        static_risk_score=static_risk_score,
        playbook_matches=playbook_matches,
    )


def analyze_thread(
    messages: list[dict[str, Any]],
    *,
    mentor_alias: str = "Mentor",
    gemini_api_key: str | None = None,
    gemini_model: str = "gemini-3.5-flash-lite",
    gemini_timeout_s: float = 4.0,
    groq_api_key: str | None = None,
    groq_model: str | None = None,
    dual_llm_enabled: bool | None = None,
    prior_masked_messages: list[str] | None = None,
    static_risk_score: int = 0,
) -> dict[str, Any]:
    """Synchronous entrypoint preserving 100% compatibility with existing callers & unit test hooks."""
    masked_messages, transcript = _build_masked_transcript(messages, prior_masked_messages)
    fsm = _run_classic_fsm(messages, prior_masked_messages=prior_masked_messages)
    behavioral = analyze_behavioral_context(messages, prior_masked_messages=prior_masked_messages)
    rag_context_msgs: list[dict[str, Any]] = [
        {"sender": "mentor", "text": p} for p in (prior_masked_messages or []) if str(p or "").strip()
    ] + list(messages)
    playbook_matches = playbook_rag_engine.retrieve(rag_context_msgs, top_k=3)
    playbook_ref = playbook_rag_engine.build_llm_reference_block(playbook_matches)

    api_key = gemini_api_key if gemini_api_key is not None else os.getenv("GEMINI_API_KEY", "")
    q_key = groq_api_key if groq_api_key is not None else ("" if gemini_api_key == "" else os.getenv("GROQ_API_KEY", ""))
    q_model = groq_model or settings.groq_model
    dual_on = settings.dual_llm_enabled if dual_llm_enabled is None else bool(dual_llm_enabled)
    wrapped = wrap_untrusted_chat(transcript)

    # If unit tests monkeypatched `_call_gemini_structured`, honor that hook directly
    if _call_gemini_structured is not _DEFAULT_CALL_GEMINI_STRUCTURED:
        raw_ai = _call_gemini_structured(
            wrapped,
            api_key=api_key,
            model=gemini_model,
            timeout_s=gemini_timeout_s,
        )
        validated, g_cnt, d_cnt = validate_and_ground_llm_output(raw_ai, masked_messages)
        g_pa = (
            ProviderAnalysis(
                provider="gemini",
                model=gemini_model,
                status="OK",
                schema_valid=True,
                parsed=validated,
                grounded_evidence_count=g_cnt,
                dropped_ungrounded_count=d_cnt,
            )
            if validated is not None
            else ProviderAnalysis(provider="gemini", model=gemini_model, status="DISABLED" if not api_key else "NETWORK_ERROR")
        )
        q_pa = ProviderAnalysis(provider="groq", model=q_model, status="DISABLED")
        dual_llm = cross_validate_dual_llm(
            g_pa,
            q_pa,
            behavioral_risk_score=behavioral.behavioral_risk_score,
            counter_evidence_count=len(behavioral.counter_evidence),
        )
        return _assemble_neuro_symbolic_result(
            messages=messages,
            masked_messages=masked_messages,
            mentor_alias=mentor_alias,
            fsm=fsm,
            behavioral=behavioral,
            dual_llm=dual_llm,
            static_risk_score=static_risk_score,
            playbook_matches=playbook_matches,
        )

    # Otherwise execute the async parallel Dual-LLM pipeline cleanly if outside an active event loop
    try:
        asyncio.get_running_loop()
        loop_running = True
    except RuntimeError:
        loop_running = False

    if not loop_running and (api_key or (dual_on and q_key)):
        dual_llm = asyncio.run(
            run_dual_llm_analysis_async(
                wrapped,
                masked_messages,
                gemini_api_key=api_key,
                gemini_model=gemini_model,
                groq_api_key=q_key,
                groq_model=q_model,
                dual_llm_enabled=dual_on,
                timeout_s=gemini_timeout_s,
                behavioral_risk_score=behavioral.behavioral_risk_score,
                counter_evidence_count=len(behavioral.counter_evidence),
                playbook_reference=playbook_ref,
            )
        )
    else:
        g_pa = ProviderAnalysis(provider="gemini", model=gemini_model, status="DISABLED")
        q_pa = ProviderAnalysis(provider="groq", model=q_model, status="DISABLED")
        dual_llm = cross_validate_dual_llm(
            g_pa,
            q_pa,
            behavioral_risk_score=behavioral.behavioral_risk_score,
            counter_evidence_count=len(behavioral.counter_evidence),
        )

    return _assemble_neuro_symbolic_result(
        messages=messages,
        masked_messages=masked_messages,
        mentor_alias=mentor_alias,
        fsm=fsm,
        behavioral=behavioral,
        dual_llm=dual_llm,
        static_risk_score=static_risk_score,
        playbook_matches=playbook_matches,
    )
