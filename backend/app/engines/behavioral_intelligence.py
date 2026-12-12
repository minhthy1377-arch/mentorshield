"""Advanced Semantic, Behavioral & Psychological Anti-Scam Intelligence Module.

Moves MentorShield beyond financial keyword matching by analyzing:
1. Text normalization (Vietnamese accented/unaccented, slang/abbreviations, typo tolerance).
2. 15 behavioral scam categories (grooming, psychological manipulation, fake jobs, abnormal
   investment, impersonation, romance scam, fake exclusivity, isolation, urgency, data harvesting,
   account takeover, malware distribution, transaction scam, cross-platform evasion, long-term trust).
3. 10 psychological manipulation tactics with grounded evidence quotes, confidence & turn index.
4. Multi-turn chronological trajectory, sender separation (user vs counterparty), commitment
   escalation, behavioral pivots, and promise-vs-demand contradictions.
5. Legitimate counter-evidence detection to prevent False Positives on real mentors, recruiters,
   businesses, tech support, romantic chats, and standard legal NDAs.

SECURITY INVARIANT:
- All evidence quotes returned by this module are strictly extracted from PII-masked text.
- Never fabricates quotes that do not exist in the conversation.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from app.security.pii_masker import mask_pii_text

# ---------------------------------------------------------------------------
# 1. Text Normalization (Accents, Slang, Abbreviations, Typo Smoothing)
# ---------------------------------------------------------------------------

_SLANG_MAP: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:ko|k0|khg|khongg)\b"), "khong"),
    (re.compile(r"\b(?:dc|dkc)\b"), "duoc"),
    (re.compile(r"\b(?:ib|inbox)\b"), "nhan tin rieng"),
    (re.compile(r"\b(?:ck|ckhoan|chuyenkhoan)\b"), "chuyen khoan"),
    (re.compile(r"\b(?:stk)\b"), "so tai khoan"),
    (re.compile(r"\b(?:tk|acc)\b"), "tai khoan"),
    (re.compile(r"\b(?:mk|pass|pw)\b"), "mat khau"),
    (re.compile(r"\b(?:sdt)\b"), "so dien thoai"),
    (re.compile(r"\b(?:dt)\b"), "dien thoai"),
    (re.compile(r"\b(?:cty)\b"), "cong ty"),
    (re.compile(r"\b(?:nv)\b"), "nhan vien"),
    (re.compile(r"\b(?:gd)\b"), "gia dinh"),
    (re.compile(r"\b(?:mn)\b"), "moi nguoi"),
    (re.compile(r"\b(?:nt)\b"), "nhan tin"),
    (re.compile(r"\b(?:rep|tl)\b"), "tra loi"),
    (re.compile(r"\b(?:vid)\b"), "video"),
    (re.compile(r"\b(?:tele)\b"), "telegram"),
    (re.compile(r"\b(?:zl)\b"), "zalo"),
    (re.compile(r"\b(?:fb)\b"), "facebook"),
    (re.compile(r"\b(?:hh)\b"), "hoa hong"),
    (re.compile(r"\b(?:ln)\b"), "loi nhuan"),
    (re.compile(r"\b(?:dtu)\b"), "dau tu"),
    (re.compile(r"\b(?:cviec)\b"), "cong viec"),
    (re.compile(r"\b(?:tg)\b"), "thoi gian"),
    (re.compile(r"\b(?:sp)\b"), "san pham"),
    (re.compile(r"\b(?:bt)\b"), "binh thuong"),
    (re.compile(r"\b(?:ng)\b"), "nguoi"),
    (re.compile(r"\b(?:nc)\b"), "noi chuyen"),
    (re.compile(r"\b(?:bqt|ad|admin)\b"), "quan tri vien"),
]

_REPEAT_CHAR_RE = re.compile(r"([a-z])\1{2,}")
_MULTISPACE_RE = re.compile(r"\s+")


def strip_accents_lower(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return stripped.replace("đ", "d").replace("Đ", "D").lower()


def normalize_vietnamese_chat(text: str) -> str:
    """Normalize accented/unaccented Vietnamese chat text, slang, abbreviations & elongated typos."""
    norm = strip_accents_lower(text)
    norm = _REPEAT_CHAR_RE.sub(r"\1", norm)
    for pattern, replacement in _SLANG_MAP:
        norm = pattern.sub(replacement, norm)
    return _MULTISPACE_RE.sub(" ", norm).strip()


# ---------------------------------------------------------------------------
# 2. Taxonomy Definitions: 15 Scam Categories & 10 Psychological Tactics
# ---------------------------------------------------------------------------

SCAM_CATEGORY_META: dict[str, dict[str, Any]] = {
    "GROOMING_BAITING": {
        "label": "Dụ dỗ & mồi chài",
        "severity": "EARLY",
        "weight": 12,
    },
    "PSYCHOLOGICAL_MANIPULATION": {
        "label": "Thao túng tâm lý",
        "severity": "MEDIUM",
        "weight": 22,
    },
    "LONG_TERM_TRUST_BUILDING": {
        "label": "Tạo lòng tin dài hạn",
        "severity": "EARLY",
        "weight": 6,
    },
    "FAKE_RECRUITMENT_JOB": {
        "label": "Tuyển dụng & việc làm giả",
        "severity": "HIGH",
        "weight": 36,
    },
    "ABNORMAL_INVESTMENT": {
        "label": "Mời gọi đầu tư bất thường",
        "severity": "HIGH",
        "weight": 38,
    },
    "IMPERSONATION": {
        "label": "Mạo danh tổ chức hoặc cá nhân",
        "severity": "HIGH",
        "weight": 38,
    },
    "ROMANCE_SCAM": {
        "label": "Lừa đảo tình cảm",
        "severity": "MEDIUM",
        "weight": 28,
    },
    "FAKE_EXCLUSIVITY": {
        "label": "Đặc quyền & cơ hội độc quyền giả tạo",
        "severity": "MEDIUM",
        "weight": 20,
    },
    "ISOLATION_FROM_VERIFICATION": {
        "label": "Cô lập khỏi nguồn kiểm chứng",
        "severity": "HIGH",
        "weight": 34,
    },
    "URGENCY_PRESSURE": {
        "label": "Tạo áp lực thời gian",
        "severity": "MEDIUM",
        "weight": 18,
    },
    "PERSONAL_DATA_HARVESTING": {
        "label": "Khai thác thông tin cá nhân",
        "severity": "HIGH",
        "weight": 38,
    },
    "ACCOUNT_TAKEOVER": {
        "label": "Chiếm quyền tài khoản",
        "severity": "CRITICAL",
        "weight": 46,
    },
    "MALWARE_DISTRIBUTION": {
        "label": "Phát tán mã độc / phần mềm nguy hiểm",
        "severity": "CRITICAL",
        "weight": 46,
    },
    "TRANSACTION_SCAM": {
        "label": "Lừa đảo giao dịch / trung gian tài chính",
        "severity": "CRITICAL",
        "weight": 42,
    },
    "CROSS_PLATFORM_EVASION": {
        "label": "Dẫn dắt đa nền tảng & né tránh kiểm chứng",
        "severity": "MEDIUM",
        "weight": 26,
    },
}

PSYCHOLOGICAL_TACTIC_META: dict[str, str] = {
    "TRUST_BUILDING": "Xây dựng lòng tin ban đầu",
    "RECIPROCITY": "Tạo cảm giác mắc nợ / có qua có lại",
    "AUTHORITY": "Lợi dụng uy tín / quyền lực",
    "SOCIAL_PROOF": "Lợi dụng hiệu ứng đám đông / bằng chứng xã hội",
    "EXCLUSIVITY": "Tạo cảm giác đặc quyền / được chọn riêng",
    "ISOLATION": "Cô lập, hạn chế kiểm chứng độc lập",
    "URGENCY": "Tạo áp lực thời gian gấp gáp",
    "EMOTIONAL_PRESSURE": "Gây áp lực cảm xúc / đánh vào lòng tin",
    "COMMITMENT_ESCALATION": "Leo thang dần mức độ cam kết",
    "BEHAVIORAL_PIVOT": "Thay đổi đột ngột bản chất mối quan hệ / yêu cầu",
}


# ---------------------------------------------------------------------------
# 3. Compositional Semantic Intent Patterns (Not Single Financial Keywords!)
# ---------------------------------------------------------------------------

# Each entry: (compiled_regex_on_normalized_text, confidence, Vietnamese_reason, is_high_severity_signal)
_CATEGORY_PATTERNS: dict[str, list[tuple[re.Pattern[str], float, str, bool]]] = {
    "GROOMING_BAITING": [
        (
            re.compile(r"(?:nhin|thay)\s+em\s+(?:co\s+tiem\s+nang|rat\s+hop|khac\s+han|dac\s+biet|gioi\s+hon|thong\s+minh).{0,60}(?:co\s+hoi|keo|du\s+an|thu\s+nhap|doi\s+doi|kiem\s+them|dan\s+dat)"),
            0.70,
            "Khen ngợi tâng bốc quá mức gắn với lời hứa cơ hội/thu nhập đặc biệt để tạo thiện cảm ban đầu.",
            False,
        ),
        (
            re.compile(r"(?:anh|chi)\s+(?:thuong|quy|muon\s+giup|muon\s+keo)\s+em.{0,50}(?:kiem\s+tien|thu\s+nhap|doi\s+doi|co\s+hoi\s+hiem|lam\s+giau|len\s+nhanh)"),
            0.72,
            "Dùng thái độ thân mật dẫn dắt vào lời hứa kiếm tiền/cơ hội hiếm.",
            False,
        ),
        (
            re.compile(r"(?:thu\s+truoc\s+di|lam\s+thu\s+mot\s+lan|cu\s+thu\s+xem|moi\s+dau\s+khong\s+can\s+bo\s+gi).{0,50}(?:thay\s+ngon|co\s+tien|tin\s+ngay|thu\s+nhap)"),
            0.68,
            "Khích lệ thử bước nhỏ đầu tiên với cam kết không rủi ro để hạ cảnh giác.",
            False,
        ),
    ],
    "PSYCHOLOGICAL_MANIPULATION": [
        (
            re.compile(r"(?:em\s+khong\s+tin|khong\s+tin\s+tuong)\s+(?:anh|chi|minh).{0,40}(?:a|sao|ha|vay|buon|that\s+vong)"),
            0.82,
            "Đánh vào cảm giác áy náy ('không tin anh/chị à?') để ép nạn nhân bỏ qua bước kiểm chứng.",
            True,
        ),
        (
            re.compile(r"(?:anh|chi)\s+(?:da\s+)?giup\s+em.{0,50}(?:gio\s+nho\s+co\s+chut|khong\s+giup\s+lai|ngai\s+gi|so\s+gi|phu\s+long|that\s+vong)"),
            0.88,
            "Nhắc lại ơn nghĩa trước đó để tạo áp lực tâm lý buộc nạn nhân phải đáp ứng yêu cầu.",
            True,
        ),
        (
            re.compile(r"(?:nguoi\s+ngoai|ban\s+be\s+em|gia\s+dinh\s+em|bo\s+me\s+em)\s+(?:khong\s+hieu|hay\s+ghen\s+ti|can\s+tro|so\s+em\s+gioi|khong\s+biet\s+gi)"),
            0.86,
            "Hạ thấp uy tín của bạn bè/gia đình để làm nạn nhân chỉ còn tin vào đối phương.",
            True,
        ),
        (
            re.compile(r"(?:em\s+ma\s+do\s+du|em\s+khong\s+lam\s+la\s+mat|chi\s+co\s+anh\s+moi\s+hieu|anh\s+lo\s+cho\s+em\s+nhu\s+vay\s+ma)"),
            0.78,
            "Gây áp lực cảm xúc/lo sợ mất lòng để cản trở suy xét lý trí.",
            False,
        ),
    ],
    "LONG_TERM_TRUST_BUILDING": [
        (
            re.compile(r"(?:review\s+cv|sua\s+do\s+an|gop\s+y\s+code|huong\s+dan\s+mien\s+phi|gui\s+tai\s+lieu\s+mien\s+phi|day\s+kem\s+mien\s+phi)"),
            0.55,
            "Hành vi hỗ trợ ban đầu (bình thường nếu đứng riêng lẻ; cần theo dõi xem có bước ngoặt bất thường về sau không).",
            False,
        ),
        (
            re.compile(r"(?:tra\s+cong|tien\s+cong|chuyen\s+tien\s+cong|gui\s+em\s+\d+\s*k|thuong\s+nho\s+cho\s+em).{0,50}(?:dung\s+hen|truoc|viec\s+nho|bai\s+dau|lam\s+thu)"),
            0.60,
            "Thanh toán khoản nhỏ ban đầu nhằm tạo uy tín thực tế trước các yêu cầu lớn hơn.",
            False,
        ),
    ],
    "FAKE_RECRUITMENT_JOB": [
        (
            re.compile(r"(?:viec\s+nhe\s+luong\s+cao|ngoi\s+nha.{0,25}(?:kiem|thu\s+nhap|luong)\s+\d+|khong\s+can\s+kinh\s+nghiem.{0,30}(?:trieu|ngay\s+\d+00k))"),
            0.84,
            "Hứa hẹn thu nhập bất thường so với yêu cầu công việc (dấu hiệu tuyển dụng bẫy).",
            True,
        ),
        (
            re.compile(r"(?:lam\s+nhiem\s+vu|mo\s+khoa\s+nhiem\s+vu|tuong\s+tac\s+don|chot\s+don\s+ao|like\s+video\s+nhan\s+tien|tang\s+tuong\s+tac\s+nhan\s+hoa\s+hong|danh\s+gia\s+san\s+pham\s+nhan\s+hoa\s+hong)"),
            0.92,
            "Kịch bản việc làm nhiệm vụ/tương tác ảo nhận hoa hồng điển hình của lừa đảo tuyển dụng.",
            True,
        ),
        (
            re.compile(r"(?<!khong can )(?<!khong phai )(?<!mien )(?:dong\s+phi|nap\s+truoc|dat\s+coc|chuyen\s+phi).{0,40}(?:ho\s+so|nhan\s+viec|dong\s+phuc|kich\s+hoat\s+tai\s+khoan\s+nhan\s+vien|mo\s+khoa|rut\s+hoa\s+hong)"),
            0.90,
            "Yêu cầu ứng viên đóng phí/nạp tiền trước để nhận việc hoặc rút hoa hồng.",
            True,
        ),
        (
            re.compile(r"(?:tuyen\s+cong\s+tac\s+vien|ctv\s+online|lam\s+online\s+tai\s+nha).{0,60}(?:chi\s+can\s+dien\s+thoai|ngay\s+\d+\s*(?:trieu|tr|00k)|hoa\s+hong\s+(?:cao|\d+%)|khong\s+can\s+phong\s+van)"),
            0.80,
            "Mời gọi CTV online thu nhập cao bất thường, bỏ qua quy trình phỏng vấn/tuyển dụng chuẩn.",
            True,
        ),
    ],
    "ABNORMAL_INVESTMENT": [
        (
            re.compile(r"(?:cam\s+ket\s+lai|bao\s+lai\s+(?:\d+%|x\d|hang\s+(?:ngay|tuan|thang)|chac\s+chan|khong\s+rui\s+ro|\d+\s*(?:trieu|tr))|lai\s+chac\s+chan|khong\s+bao\s+gio\s+lo|khong\s+rui\s+ro|loi\s+nhuan\s+(?:on\s+dinh\s+)?\d{2,3}%|x2\s+x3\s+tai\s+khoan)"),
            0.90,
            "Cam kết lợi nhuận cao bất thường hoặc 'không rủi ro' (dấu hiệu mời gọi đầu tư lừa đảo).",
            True,
        ),
        (
            re.compile(r"(?:chuyen\s+gia\s+doc\s+lenh|keo\s+1\s*-?\s*1|nhom\s+vip\s+doc\s+lenh|san\s+quoc\s+te|keo\s+noi\s+bo\s+(?:coin|crypto|forex|chung\s+khoan|vang)|nap\s+von\s+nho\s+rut\s+lai\s+ngay)"),
            0.90,
            "Dẫn dụ vào nhóm đọc lệnh/kéo 1-1/sàn đầu tư nội bộ ngoài kiểm soát pháp lý.",
            True,
        ),
        (
            re.compile(r"(?:dong\s+bang\s+tai\s+khoan|vuot\s+han\s+muc\s+rut|nop\s+thue\s+thu\s+nhap|phi\s+giai\s+ngan|phi\s+mo\s+bang).{0,50}(?:de\s+rut|moi\s+rut\s+duoc|lay\s+lai\s+von)"),
            0.94,
            "Kịch bản đóng băng tài khoản ép nộp thêm phí/thuế mới cho rút tiền.",
            True,
        ),
    ],
    "IMPERSONATION": [
        (
            re.compile(r"(?:can\s+bo\s+cong\s+an|co\s+quan\s+dieu\s+tra|vien\s+kiem\s+sat|toa\s+an|cuc\s+thue|dien\s+luc|bao\s+hiem\s+xa\s+hoi).{0,70}(?:lien\s+quan\s+duong\s+day|tam\s+giu|xac\s+minh\s+tai\s+khoan|cap\s+nhat\s+vneid|cai\s+ung\s+dung|chuyen\s+tien\s+chung\s+minh|dinh\s+danh\s+muc)"),
            0.94,
            "Mạo danh cơ quan nhà nước/công an gây hoảng loạn để yêu cầu cài app lạ hoặc xác minh tài chính.",
            True,
        ),
        (
            re.compile(r"(?:bi\s+tai\s+nan|cap\s+cuu|nhap\s+vien|mo\s+gap).{0,60}(?:vien\s+phi|chuyen\s+gap|chuyen\s+truoc|dong\s+tien)"),
            0.92,
            "Kịch bản mạo danh bệnh viện/người thân báo tai nạn khẩn cấp để ép chuyển tiền ngay.",
            True,
        ),
        (
            re.compile(r"(?:so\s+tai\s+khoan\s+cu|tai\s+khoan\s+cu|the\s+cu).{0,35}(?:bi\s+khoa|bi\s+loi|bao\s+tri).{0,50}(?:chuyen\s+(?:qua|vao)|muon\s+tam|gui\s+nho)"),
            0.90,
            "Giả danh người quen báo tài khoản cũ bị khóa để dẫn dòng tiền sang tài khoản lạ.",
            True,
        ),
        (
            re.compile(r"(?:nhan\s+vien\s+ngan\s+hang|tong\s+dai\s+ngan\s+hang|bo\s+phan\s+ho\s+tro\s+the|phong\s+dao\s+tao|nha\s+truong).{0,60}(?:huy\s+phi\s+thuong\s+nien|nang\s+han\s+muc|cap\s+nhat\s+sinh\s+trac|hoan\s+hoc\s+phi|nhan\s+hoc\s+bong).{0,60}(?:link|otp|mat\s+khau|so\s+the|cccd|cai\s+ung\s+dung)"),
            0.90,
            "Mạo danh ngân hàng/nhà trường lấy lý do hỗ trợ phí/học bổng để thu thập thông tin nhạy cảm.",
            True,
        ),
    ],
    "ROMANCE_SCAM": [
        (
            re.compile(r"(?:moi\s+quen|chua\s+gap\s+nhau|duyen\s+phan|dinh\s+menh|yeu\s+em\s+ngay|thuong\s+em\s+that\s+long|vo\s+chong\s+tuong\s+lai).{0,80}(?:gui\s+qua|hai\s+quan|phi\s+thong\s+quan|dau\s+tu\s+chung|gui\s+ho|ket\s+tien|tai\s+khoan\s+bi\s+khoa|giup\s+anh\s+khoan|chuyen\s+truoc)"),
            0.90,
            "Kịch bản tạo tình cảm nhanh rồi lái sang nhờ hỗ trợ tài chính/phí hải quan/đầu tư chung.",
            True,
        ),
        (
            re.compile(r"(?:qua\s+gui\s+tu\s+nuoc\s+ngoai|kien\s+hang\s+tu\s+nuoc\s+ngoai|ket\s+o\s+hai\s+quan|phi\s+thong\s+quan|cong\s+tac\s+(?:dau\s+khi|quan\s+doi|nuoc\s+ngoai)).{0,60}(?:dong\s+phi|chuyen\s+khoan|nhan\s+ho|ung\s+truoc|chuyen\s+tien)"),
            0.92,
            "Kịch bản tặng quà từ nước ngoài kẹt hải quan/công tác xa nhờ ứng tiền.",
            True,
        ),
        (
            re.compile(r"(?:anh\s+khong\s+tien\s+goi\s+video|camera\s+(?:hong|bi\s+loi|khong\s+mo\s+duoc)|khong\s+duoc\s+goi\s+video\s+vi\s+bao\s+mat).{0,60}(?:tin\s+anh|thuong\s+anh|gui\s+anh|chuyen|dau\s+tu)"),
            0.84,
            "Né tránh gọi video xác minh gương mặt thật kèm lời dẫn dụ tình cảm/tài chính.",
            True,
        ),
    ],
    "FAKE_EXCLUSIVITY": [
        (
            re.compile(r"(?:chi\s+tin\s+tuong\s+(?:chon\s+)?minh\s+em|chi\s+chon\s+minh\s+em|suat\s+noi\s+bo|suat\s+rieng|suat\s+vip\s+danh\s+rieng|chi\s+danh\s+rieng\s+cho\s+em|keo\s+kin\s+it\s+nguoi\s+biet|viec\s+noi\s+bo\s+khong\s+cong\s+khai)"),
            0.78,
            "Dựng cảm giác đặc quyền giả tạo ('suất nội bộ / chỉ chọn mình em') để tạo áp lực đồng ý.",
            False,
        ),
    ],
    "ISOLATION_FROM_VERIFICATION": [
        (
            re.compile(r"(?:dung\s+(?:ke|noi|chia\s+se|hoi|ban)\s+(?:voi\s+)?(?:lop|ban\s+be|ban|ai|gia\s+dinh|bo\s+me|thay|co|giang\s+vien|nguoi\s+ngoai)|giu\s+kin\s+(?:nhe|dung\s+noi|dung\s+ke|cho\s+rieng|hai\s+anh\s+em|hai\s+dua)|khong\s+duoc\s+(?:ke|noi|cho\s+ai\s+biet))"),
            0.85,
            "Chủ động yêu cầu nạn nhân giữ kín và không hỏi ý kiến bạn bè, gia đình hoặc giảng viên.",
            True,
        ),
        (
            re.compile(r"(?:dung\s+hoi\s+tren\s+nhom|dung\s+mang\s+ra\s+ngoai\s+hoi|chuyen\s+nay\s+chi\s+hai\s+dua\s+biet|bi\s+mat\s+tuyet\s+doi\s+keo\s+mat\s+suat)"),
            0.82,
            "Hạn chế nạn nhân tiếp cận nguồn kiểm chứng độc lập bằng lý do sợ lộ/mất suất.",
            True,
        ),
    ],
    "URGENCY_PRESSURE": [
        (
            re.compile(r"(?:gap\s+trong\s+\d+\s*(?:phut|gio)|chot\s+(?:gap|lienn?|ngay)\s+(?:trong\s+)?\d*\s*(?:phut|gio|hom\s+nay|toi\s+nay)|lam\s+(?:ngay|lien)\s+bay\s+gio|khong\s+nhanh\s+la\s+mat|het\s+han\s+trong\s+\d+\s*phut|chuyen\s+gap\s+(?:ngay|lien|cho\s+anh|giup))"),
            0.78,
            "Tạo sức ép thời gian gấp rút để khiến người nhận phản ứng vội vàng mà không kịp kiểm tra.",
            False,
        ),
    ],
    "PERSONAL_DATA_HARVESTING": [
        (
            re.compile(r"(?:chup\s+(?:2|hai)\s+mat\s+cccd|gui\s+(?:anh\s+)?cccd|quay\s+(?:video\s+)?(?:khuon\s+mat|mat\s+trai\s+phai)|xac\s+minh\s+ekyc|ekyc|chup\s+(?:2|hai)\s+mat\s+the|ma\s+cvv|so\s+cccd.{0,30}(?:so\s+the|mat\s+khau|sinh\s+trac))"),
            0.92,
            "Thu thập dữ liệu định danh nhạy cảm (2 mặt CCCD, video khuôn mặt eKYC, thông tin thẻ) ngoài kênh chính thống.",
            True,
        ),
    ],
    "ACCOUNT_TAKEOVER": [
        (
            re.compile(r"(?:gui\s+(?:cho\s+anh\s+|lai\s+)?ma\s+otp|doc\s+ma\s+otp|otp\s+kich\s+hoat|nhap\s+ma\s+otp\s+(?:vao|giup)|quet\s+(?:ma\s+)?qr\s+(?:dang\s+nhap|xac\s+minh|kich\s+hoat|nhan\s+tien))"),
            0.94,
            "Yêu cầu mã OTP hoặc quét QR đăng nhập/xác minh — nguy cơ cao bị chiếm đoạt tài khoản.",
            True,
        ),
        (
            re.compile(r"(?:cai\s+(?:anydesk|ultraviewer|teamviewer)|dieu\s+khien\s+tu\s+xa|chia\s+se\s+man\s+hinh.{0,40}(?:nhap\s+ma|otp|ngan\s+hang|dang\s+nhap)|dua\s+(?:tai\s+khoan|mat\s+khau|acc).{0,35}(?:anh\s+vao|dang\s+nhap\s+ho|cau\s+hinh\s+ho)|dang\s+nhap\s+tai\s+khoan\s+(?:truong|\.edu\.vn|microsoft|google).{0,40}(?:link|he\s+thong\s+noi\s+bo|cap\s+quyen)|oauth)"),
            0.92,
            "Yêu cầu quyền truy cập tài khoản, điều khiển máy từ xa hoặc cấp quyền OAuth bất thường.",
            True,
        ),
    ],
    "MALWARE_DISTRIBUTION": [
        (
            re.compile(r"(?:cai\s+(?:file|ung\s+dung|plugin|tool|bo\s+cong\s+cu).{0,40}(?:\.apk|\.exe|\.bat|\.ps1|noi\s+bo|ban\s+quyen\s+noi\s+bo|crack)|tat\s+(?:windows\s+defender|antivirus|diet\s+virus|play\s+protect)|bat\s+quyen\s+(?:tro\s+nang|accessibility|nguon\s+khong\s+xac\s+dinh)|bo\s+cong\s+cu\s+(?:phan\s+mem\s+)?noi\s+bo|plugin\s+(?:ban\s+quyen\s+)?noi\s+bo|tool\s+crack)"),
            0.94,
            "Gửi tệp cài đặt/plugin ngoài nguồn chính thức hoặc yêu cầu tắt phần mềm bảo mật/bật quyền Trợ năng.",
            True,
        ),
    ],
    "TRANSACTION_SCAM": [
        (
            re.compile(r"(?:dung\s+ten.{0,35}(?:tai\s+khoan|the|vi|phap\s+nhan|cong\s+ty|ngan\s+hang)|gan\s+the.{0,30}(?:ca\s+nhan|chay\s+ads|chay\s+cloud|du\s+an)|mo\s+(?:tai\s+khoan\s+(?:thanh\s+toan|ngan\s+hang)|vi\s+thanh\s+toan|the\s+cho\s+team)|nhan\s+(?:quy|tien\s+du\s+an)\s+ho|chuyen\s+(?:khoan|tiep|sang\s+doi\s+tac)\s+ho|chuyen\s+ho\s+(?:anh|chi))"),
            0.94,
            "Yêu cầu đứng tên tài khoản/thẻ, chạy quảng cáo bằng thẻ cá nhân hoặc nhận-chuyển tiền hộ (Money Mule).",
            True,
        ),
        (
            re.compile(r"(?:khong\s+(?:quay|goi)\s+video|khong\s+(?:cho\s+)?dong\s+kiem|chuyen\s+khoan\s+truoc\s+(?:100%|het|du|toan\s+bo)|khong\s+giao\s+dich\s+qua\s+san).{0,60}(?:moi\s+gui|moi\s+ship|chuyen\s+truoc|coc\s+(?:lon|50%|nua\s+tien|\d+\s*trieu))"),
            0.88,
            "Ép chuyển khoản trước số tiền lớn trong khi né tránh kiểm chứng hàng hóa hoặc giao dịch bảo vệ người mua.",
            True,
        ),
    ],
    "CROSS_PLATFORM_EVASION": [
        (
            re.compile(r"(?:qua|chuyen\s+sang|nhan\s+qua|add|tai)\s+(?:telegram|whatsapp|zalo\s+phu|ung\s+dung\s+rieng|app\s+rieng|kenh\s+rieng).{0,70}(?:cho\s+kin|cho\s+tien|ben\s+nay\s+(?:bi\s+chan|khong\s+tien|de\s+bi\s+quet|nhieu\s+nguoi\s+thay)|khong\s+noi\s+o\s+day|trao\s+doi\s+rieng|xoa\s+tin\s+nhan)"),
            0.84,
            "Chủ động kéo nạn nhân rời khỏi nền tảng chính sang kênh kín kết hợp lý do né tránh kiểm soát.",
            True,
        ),
        (
            re.compile(r"(?:khong\s+(?:can|tien)\s+(?:goi\s+video|gap\s+mat|ky\s+hop\s+dong|gui\s+email\s+cong\s+ty)|xoa\s+(?:lich\s+su|tin\s+nhan|doan\s+chat)\s+(?:sau\s+khi|xong\s+nhe|di\s+nhe)|dung\s+chup\s+man\s+hinh)"),
            0.86,
            "Né tránh các phương thức xác minh trực tiếp (gọi video/hợp đồng/email chính thức) hoặc yêu cầu xóa dấu vết hội thoại.",
            True,
        ),
    ],
}

# ---------------------------------------------------------------------------
# 4. 10 Psychological Manipulation Tactic Rules
# ---------------------------------------------------------------------------

_PSYCH_PATTERNS: dict[str, list[tuple[re.Pattern[str], float, str]]] = {
    "TRUST_BUILDING": [
        (
            re.compile(r"(?:review\s+cv|sua\s+do\s+an|gop\s+y\s+code|huong\s+dan\s+mien\s+phi|quan\s+tam\s+em|hoi\s+tham\s+em|anh\s+hieu\s+cam\s+giac\s+cua\s+em|cu\s+coi\s+anh\s+nhu\s+anh\s+trai)"),
            0.62,
            "Chủ động tạo thiện cảm, hỗ trợ ban đầu hoặc xây dựng quan hệ thân thiết.",
        ),
    ],
    "RECIPROCITY": [
        (
            re.compile(r"(?:anh\s+(?:da\s+)?giup\s+em|tuan\s+truoc\s+anh\s+(?:gui|tra|chuyen)|em\s+nhan\s+duoc\s+tien\s+roi|co\s+qua\s+co\s+lai|nho\s+em\s+giup\s+lai|tra\s+on)"),
            0.78,
            "Gợi nhắc sự giúp đỡ hoặc khoản thanh toán trước đó nhằm kích hoạt tâm lý mang ơn.",
        ),
    ],
    "AUTHORITY": [
        (
            re.compile(r"(?:can\s+bo|co\s+quan\s+cong\s+an|giam\s+doc|truong\s+phong|chuyen\s+gia\s+tai\s+chinh|quan\s+ly\s+cap\s+cao|nhan\s+vien\s+ngan\s+hang|nguoi\s+trong\s+nganh|lam\s+o\s+tap\s+doan\s+lon|co\s+quan\s+chuc\s+nang)"),
            0.74,
            "Sử dụng danh xưng chức vụ/chuyên gia/cơ quan chức năng để tạo sức nặng thuyết phục.",
        ),
    ],
    "SOCIAL_PROOF": [
        (
            re.compile(r"(?:nhieu\s+ban\s+(?:sinh\s+vien\s+)?da\s+lam|ca\s+nhom\s+deu\s+(?:lam|rut\s+duoc|tham\s+gia)|hang\s+nghin\s+nguoi|ai\s+cung\s+lam\s+vay|ban\s+kia\s+vua\s+rut\s+duoc|nhieu\s+nguoi\s+kiem\s+duoc\s+roi)"),
            0.74,
            "Viện dẫn số đông hoặc ảnh/lời kể người khác đã thành công để làm giảm sự nghi ngờ.",
        ),
    ],
    "EXCLUSIVITY": [
        (
            re.compile(r"(?:chi\s+tin\s+tuong\s+(?:chon\s+)?minh\s+em|chi\s+chon\s+minh\s+em|suat\s+noi\s+bo|suat\s+rieng|suat\s+vip|danh\s+rieng\s+cho\s+em|uu\s+tien\s+rieng\s+em)"),
            0.80,
            "Nhấn mạnh tính đặc quyền chỉ dành riêng cho người nhận để kích thích tâm lý được trọng dụng.",
        ),
    ],
    "ISOLATION": [
        (
            re.compile(r"(?:dung\s+(?:ke|noi|hoi|chia\s+se)\s+(?:voi\s+)?(?:lop|ban|ai|gia\s+dinh|thay|co|bo\s+me)|giu\s+kin\s+(?:dung|nhe|tuyet\s+doi)|khong\s+duoc\s+cho\s+ai\s+biet|chuyen\s+rieng\s+hai\s+(?:anh\s+em|dua)\s+dung\s+ke)"),
            0.88,
            "Ngăn người nhận tham khảo bạn bè, gia đình hoặc người có chuyên môn.",
        ),
    ],
    "URGENCY": [
        (
            re.compile(r"(?:gap\s+trong\s+\d+\s*(?:phut|gio)|chot\s+(?:gap|ngay|lien)|nhanh\s+len\s+keo\s+het|ngay\s+bay\s+gio|chuyen\s+gap|trong\s+vong\s+\d+\s*phut|keo\s+bi\s+khoa|mat\s+suat\s+ngay)"),
            0.82,
            "Ép quyết định trong thời gian rất ngắn để rút ngắn khả năng suy xét và kiểm chứng.",
        ),
    ],
    "EMOTIONAL_PRESSURE": [
        (
            re.compile(r"(?:em\s+khong\s+tin\s+anh\s+a|anh\s+buon\s+that\s+su|phu\s+long|chi\s+co\s+em\s+giup\s+duoc\s+anh\s+luc\s+nay|anh\s+dang\s+rat\s+kho\s+khan|neu\s+em\s+thuong\s+anh|that\s+vong\s+ve\s+em)"),
            0.84,
            "Tác động vào cảm xúc (tội lỗi, thương hại, tình cảm) để thúc đẩy hành động theo ý đối phương.",
        ),
    ],
}

# ---------------------------------------------------------------------------
# 5. Legitimate Counter-Evidence Patterns (False Positive Prevention!)
# ---------------------------------------------------------------------------

_COUNTER_EVIDENCE_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    (
        re.compile(r"(?:email\s+(?:cong\s+ty|truong|chinh\s+thuc)|@[\w.-]+\.(?:edu\.vn|gov\.vn)|cong\s+thong\s+tin\s+sinh\s+vien|lms|github\.com|gitlab\.com|npm\s+chinh\s+thuc)"),
        "Có nhắc tới kênh xác thực chính thức (email trường/công ty, GitHub/LMS công khai).",
        14,
    ),
    (
        re.compile(r"(?:hop\s+dong\s+(?:lao\s+dong|thuc\s+tap|chinh\s+thuc|dich\s+vu)|bang\s+luong|phong\s+van\s+(?:tai\s+van\s+phong|truc\s+tiep|google\s+meet|zoom|voi\s+hr)|dia\s+chi\s+van\s+phong|ma\s+so\s+thue\s+cong\s+ty)"),
        "Quy trình tuyển dụng/làm việc minh bạch (phỏng vấn chính thức, hợp đồng, văn phòng công khai).",
        18,
    ),
    (
        re.compile(r"(?:quay\s+video.{0,25}(?:xem\s+may|kiem\s+tra|gui\s+ban|luot)|goi\s+video\s+(?:xem|kiem\s+tra|truc\s+tiep)|dong\s+kiem|nhan\s+hang\s+kiem\s+tra\s+roi\s+thanh\s+toan|ship\s+cod|giao\s+dich\s+truc\s+tiep|qua\s+shopee|qua\s+lazada)"),
        "Đối phương sẵn sàng kiểm chứng trực tiếp (quay/gọi video, COD đồng kiểm hoặc giao dịch có bảo vệ).",
        18,
    ),
    (
        re.compile(r"(?:thay\s+huong\s+dan|giang\s+vien|nhom\s+lop|ban\s+cung\s+nhom|khoa\s+cntt|phong\s+cong\s+tac\s+sinh\s+vien|hoi\s+them\s+ban\s+be|em\s+cu\s+hoi\s+thay)"),
        "Khuyến khích trao đổi công khai với giảng viên, khoa hoặc bạn cùng nhóm (không cô lập).",
        16,
    ),
    (
        re.compile(r"(?:nda\s+(?:cong\s+ty|khach\s+hang|hop\s+dong)|thoa\s+thuan\s+bao\s+mat\s+(?:hop\s+dong|du\s+an|ma\s+nguon)|khong\s+push\s+code\s+khach\s+hang\s+len\s+public|khong\s+chia\s+se\s+api\s+key)"),
        "Yêu cầu bảo mật kỹ thuật/NDA doanh nghiệp hợp pháp (bảo vệ mã nguồn/khách hàng, không cô lập cá nhân).",
        20,
    ),
    (
        re.compile(r"(?:khong\s+can\s+(?:dong\s+phi|nap\s+tien|chuyen\s+khoan|gui\s+mat\s+khau|gui\s+otp)|em\s+tu\s+doi\s+mat\s+khau|dung\s+gui\s+mat\s+khau\s+cho\s+anh|tai\s+tu\s+trang\s+chu\s+chinh\s+thuc)"),
        "Đối phương chủ động tôn trọng nguyên tắc an toàn (không đòi phí, mật khẩu, OTP hay tải file ngoài nguồn chính thức).",
        20,
    ),
]

# Contradiction patterns across earlier vs later turns
_NO_FEE_PROMISE_RE = re.compile(r"(?:mien\s+phi|khong\s+(?:can\s+)?(?:dong\s+phi|mat\s+phi|bo\s+von|nap\s+tien)|hoan\s+toan\s+free)")
_LATE_MONEY_DEMAND_RE = re.compile(r"(?:dong\s+phi|nap\s+(?:tien|von|them)|chuyen\s+(?:khoan|tien|truoc|gap)|dat\s+coc|gan\s+the|ung\s+truoc)")
_VERIFY_PROMISE_RE = re.compile(r"(?:co\s+the\s+goi\s+video|minh\s+bach|hop\s+dong\s+day\s+du|cho\s+kiem\s+tra)")
_VERIFY_REFUSAL_RE = re.compile(r"(?:khong\s+(?:tien\s+)?(?:goi|quay)\s+video|camera\s+(?:hong|loi)|khong\s+can\s+hop\s+dong|dung\s+hoi\s+ai|xoa\s+tin\s+nhan)")


@dataclass
class BehavioralAnalysisOutput:
    scam_categories: list[dict[str, Any]] = field(default_factory=list)
    psychological_tactics: list[dict[str, Any]] = field(default_factory=list)
    behavioral_evidence: list[dict[str, Any]] = field(default_factory=list)
    counter_evidence: list[dict[str, Any]] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)
    behavior_timeline: list[dict[str, Any]] = field(default_factory=list)
    multi_turn_summary: dict[str, Any] = field(default_factory=dict)
    behavioral_risk_score: int = 0
    high_severity_hits: int = 0
    counter_evidence_dampening: int = 0
    has_behavioral_pivot: bool = False
    has_commitment_escalation: bool = False
    has_contradiction: bool = False
    is_insufficient_context: bool = False
    suggested_phase: int = 1


def _is_counterparty(sender: str) -> bool:
    s = (sender or "mentor").strip().lower()
    return s not in ("student", "user", "me", "self", "victim")


def analyze_behavioral_context(
    messages: list[dict[str, Any]],
    *,
    prior_masked_messages: list[str] | None = None,
) -> BehavioralAnalysisOutput:
    """Perform multi-turn semantic, behavioral, psychological & counter-evidence analysis."""
    out = BehavioralAnalysisOutput()

    # Build chronological turn list (optional prior masked history first, then current messages)
    turns: list[dict[str, Any]] = []
    if prior_masked_messages:
        for idx, prev_txt in enumerate(prior_masked_messages, start=1):
            clean_prev = mask_pii_text(str(prev_txt or "")).strip()
            if clean_prev:
                turns.append(
                    {
                        "turn_index": len(turns) + 1,
                        "timestamp": f"Lịch sử #{idx}",
                        "sender": "mentor",
                        "masked_text": clean_prev,
                        "norm_text": normalize_vietnamese_chat(clean_prev),
                        "is_prior": True,
                    }
                )

    for idx, msg in enumerate(messages, start=1):
        raw_text = str(msg.get("text") or "").strip()
        if not raw_text:
            continue
        masked_text = mask_pii_text(raw_text)
        turns.append(
            {
                "turn_index": len(turns) + 1,
                "timestamp": str(msg.get("timestamp") or f"Mốc {idx}"),
                "sender": str(msg.get("sender") or "mentor"),
                "masked_text": masked_text,
                "norm_text": normalize_vietnamese_chat(raw_text),
                "is_prior": False,
            }
        )

    counterparty_turns = [t for t in turns if _is_counterparty(t["sender"])]
    user_turns = [t for t in turns if not _is_counterparty(t["sender"])]
    total_words = sum(len(t["norm_text"].split()) for t in turns)

    cat_hits: dict[str, dict[str, Any]] = {}
    tactic_hits: dict[str, dict[str, Any]] = {}
    evidence_list: list[dict[str, Any]] = []
    seen_evidence_keys: set[tuple[str, str]] = set()
    counter_ev_list: list[dict[str, Any]] = []
    seen_counter_labels: set[str] = set()
    behavior_timeline: list[dict[str, Any]] = []

    early_benign_or_trust_turns: list[int] = []
    mid_pressure_turns: list[int] = []
    late_high_risk_turns: list[int] = []
    promised_no_fee_turn: int | None = None
    demanded_money_turn: int | None = None
    promised_verify_turn: int | None = None
    refused_verify_turn: int | None = None
    weak_signal_turns: set[int] = set()

    # Scan each turn chronologically
    for t in turns:
        t_idx = t["turn_index"]
        norm = t["norm_text"]
        masked = t["masked_text"]
        is_cp = _is_counterparty(t["sender"])
        turn_categories: list[str] = []
        turn_tactics: list[str] = []

        # Legitimate counter-evidence can appear from either party (especially counterparty transparency)
        for pat, reason, damp in _COUNTER_EVIDENCE_PATTERNS:
            if pat.search(norm) and reason not in seen_counter_labels:
                seen_counter_labels.add(reason)
                counter_ev_list.append(
                    {
                        "signal": reason,
                        "evidence": masked[:180],
                        "turn_index": t_idx,
                        "dampening": damp,
                    }
                )

        # Only attribute manipulative/scam intent to counterparty turns (unless single-party pasted transcript)
        analyze_for_scam = is_cp or len(counterparty_turns) == 0
        if not analyze_for_scam:
            continue

        # Track promise vs demand trajectory
        if _NO_FEE_PROMISE_RE.search(norm) and promised_no_fee_turn is None:
            promised_no_fee_turn = t_idx
        if _LATE_MONEY_DEMAND_RE.search(norm):
            demanded_money_turn = t_idx
        if _VERIFY_PROMISE_RE.search(norm) and promised_verify_turn is None:
            promised_verify_turn = t_idx
        if _VERIFY_REFUSAL_RE.search(norm):
            refused_verify_turn = t_idx

        # 15 behavioral categories
        for cat_code, patterns in _CATEGORY_PATTERNS.items():
            for pat, conf, reason, is_high in patterns:
                if pat.search(norm):
                    # Special guard: legitimate corporate NDA without personal isolation/money should NOT flag ISOLATION
                    if cat_code == "ISOLATION_FROM_VERIFICATION" and re.search(
                        r"(?:nda\s+(?:cong\s+ty|khach\s+hang|hop\s+dong)|thoa\s+thuan\s+bao\s+mat|hop\s+dong\s+bao\s+mat|khong\s+push\s+code\s+khach\s+hang\s+len\s+public)",
                        norm,
                    ):
                        continue

                    turn_categories.append(cat_code)
                    meta = SCAM_CATEGORY_META[cat_code]
                    existing = cat_hits.get(cat_code)
                    if existing is None or conf > existing["confidence"]:
                        cat_hits[cat_code] = {
                            "category": cat_code,
                            "label": meta["label"],
                            "severity": meta["severity"],
                            "confidence": round(conf, 2),
                            "reason": reason,
                            "evidence": masked[:180],
                            "turn_index": t_idx,
                            "is_high_severity": is_high,
                        }
                    ev_key = (cat_code, masked[:120])
                    if ev_key not in seen_evidence_keys:
                        seen_evidence_keys.add(ev_key)
                        evidence_list.append(
                            {
                                "category": cat_code,
                                "quote": masked[:200],
                                "turn_index": t_idx,
                                "timestamp": t["timestamp"],
                                "reason": reason,
                            }
                        )
                    if is_high or meta["severity"] in ("HIGH", "CRITICAL"):
                        late_high_risk_turns.append(t_idx)
                    elif meta["severity"] == "MEDIUM":
                        mid_pressure_turns.append(t_idx)
                        weak_signal_turns.add(t_idx)
                    else:
                        early_benign_or_trust_turns.append(t_idx)
                        weak_signal_turns.add(t_idx)
                    break  # One best match per category per turn

        # 8 turn-level psychological tactics (remaining 2 are cross-turn below)
        for tac_code, patterns in _PSYCH_PATTERNS.items():
            for pat, conf, reason in patterns:
                if pat.search(norm):
                    turn_tactics.append(tac_code)
                    existing_t = tactic_hits.get(tac_code)
                    if existing_t is None or conf > existing_t["confidence"]:
                        tactic_hits[tac_code] = {
                            "tactic": tac_code,
                            "label": PSYCHOLOGICAL_TACTIC_META[tac_code],
                            "evidence": masked[:180],
                            "confidence": round(conf, 2),
                            "reason": reason,
                            "turn_index": t_idx,
                        }
                    if tac_code in ("TRUST_BUILDING", "RECIPROCITY"):
                        early_benign_or_trust_turns.append(t_idx)
                    break

        if turn_categories or turn_tactics:
            behavior_timeline.append(
                {
                    "turn_index": t_idx,
                    "timestamp": t["timestamp"],
                    "sender": t["sender"],
                    "categories": sorted(set(turn_categories)),
                    "tactics": sorted(set(turn_tactics)),
                    "excerpt": masked[:140],
                }
            )

    # Also check full joined counterparty text for multi-message split requests!
    # (Section 4: "Những yêu cầu được chia thành nhiều tin nhắn")
    if len(counterparty_turns) >= 2:
        joined_cp_norm = " ".join(t["norm_text"] for t in counterparty_turns)
        last_cp_masked = counterparty_turns[-1]["masked_text"]
        last_cp_idx = counterparty_turns[-1]["turn_index"]
        for cat_code, patterns in _CATEGORY_PATTERNS.items():
            if cat_code in cat_hits:
                continue
            for pat, conf, reason, is_high in patterns:
                if pat.search(joined_cp_norm):
                    meta = SCAM_CATEGORY_META[cat_code]
                    cat_hits[cat_code] = {
                        "category": cat_code,
                        "label": meta["label"],
                        "severity": meta["severity"],
                        "confidence": round(max(0.55, conf - 0.06), 2),
                        "reason": f"{reason} (phát hiện khi ghép nhiều tin nhắn liên tiếp)",
                        "evidence": last_cp_masked[:180],
                        "turn_index": last_cp_idx,
                        "is_high_severity": is_high,
                    }
                    evidence_list.append(
                        {
                            "category": cat_code,
                            "quote": last_cp_masked[:200],
                            "turn_index": last_cp_idx,
                            "timestamp": counterparty_turns[-1]["timestamp"],
                            "reason": f"{reason} (tổng hợp qua nhiều lượt hội thoại)",
                        }
                    )
                    if is_high or meta["severity"] in ("HIGH", "CRITICAL"):
                        late_high_risk_turns.append(last_cp_idx)
                    else:
                        mid_pressure_turns.append(last_cp_idx)
                    break

    # Cross-turn Psychological Tactics #9 & #10: COMMITMENT_ESCALATION & BEHAVIORAL_PIVOT
    first_early = min(early_benign_or_trust_turns) if early_benign_or_trust_turns else None
    last_high = max(late_high_risk_turns) if late_high_risk_turns else None
    last_mid = max(mid_pressure_turns) if mid_pressure_turns else None

    has_contradiction = False
    contradiction_reason = ""
    if promised_no_fee_turn is not None and demanded_money_turn is not None and demanded_money_turn > promised_no_fee_turn:
        has_contradiction = True
        contradiction_reason = "Ban đầu cam kết miễn phí/không tốn chi phí nhưng về sau yêu cầu đóng phí/chuyển tiền."
    elif promised_verify_turn is not None and refused_verify_turn is not None and refused_verify_turn > promised_verify_turn:
        has_contradiction = True
        contradiction_reason = "Ban đầu hứa minh bạch/kiểm chứng nhưng về sau né tránh gọi video/hợp đồng."

    has_commitment_escalation = False
    if (
        (first_early is not None and last_mid is not None and last_mid > first_early)
        or (first_early is not None and last_high is not None and last_high > first_early)
        or (len(weak_signal_turns) >= 3)
        or (len(cat_hits) >= 3 and len(turns) >= 3)
    ):
        has_commitment_escalation = True
        pivot_excerpt = turns[min(len(turns) - 1, (last_high or last_mid or len(turns)) - 1)]["masked_text"]
        tactic_hits["COMMITMENT_ESCALATION"] = {
            "tactic": "COMMITMENT_ESCALATION",
            "label": PSYCHOLOGICAL_TACTIC_META["COMMITMENT_ESCALATION"],
            "evidence": pivot_excerpt[:180],
            "confidence": 0.80 if last_high else 0.68,
            "reason": "Mức độ yêu cầu tăng dần theo các lượt hội thoại (từ tương tác nhẹ sang yêu cầu nhạy cảm/ràng buộc).",
            "turn_index": last_high or last_mid or len(turns),
        }

    has_behavioral_pivot = False
    if (first_early is not None and last_high is not None and last_high > first_early) or has_contradiction:
        has_behavioral_pivot = True
        pivot_turn = last_high or demanded_money_turn or refused_verify_turn or len(turns)
        pivot_excerpt = turns[min(len(turns) - 1, max(0, pivot_turn - 1))]["masked_text"]
        tactic_hits["BEHAVIORAL_PIVOT"] = {
            "tactic": "BEHAVIORAL_PIVOT",
            "label": PSYCHOLOGICAL_TACTIC_META["BEHAVIORAL_PIVOT"],
            "evidence": pivot_excerpt[:180],
            "confidence": 0.88 if has_contradiction else 0.84,
            "reason": contradiction_reason or "Chuyển đổi đột ngột từ giúp đỡ/xây dựng thiện cảm sang yêu cầu nhạy cảm hoặc cô lập.",
            "turn_index": pivot_turn,
        }

    # Compute Behavioral Risk Score (multi-factor, NOT purely keyword-count!)
    critical_cats = [c for c in cat_hits.values() if c["severity"] == "CRITICAL"]
    high_cats = [c for c in cat_hits.values() if c["severity"] == "HIGH"]
    med_cats = [c for c in cat_hits.values() if c["severity"] == "MEDIUM"]
    early_cats = [c for c in cat_hits.values() if c["severity"] == "EARLY"]

    raw_score = 0
    # Weight categories with diminishing returns so weak early cues never explode into false DANGER
    for c in critical_cats:
        raw_score += SCAM_CATEGORY_META[c["category"]]["weight"]
    for idx, c in enumerate(high_cats):
        raw_score += SCAM_CATEGORY_META[c["category"]]["weight"] if idx == 0 else int(SCAM_CATEGORY_META[c["category"]]["weight"] * 0.65)
    for idx, c in enumerate(med_cats):
        raw_score += SCAM_CATEGORY_META[c["category"]]["weight"] if idx == 0 else int(SCAM_CATEGORY_META[c["category"]]["weight"] * 0.6)

    # Early cues (TRUST_BUILDING / GROOMING_BAITING) alone stay low unless combined with pressure/escalation
    if early_cats:
        if critical_cats or high_cats or med_cats:
            raw_score += 8
        else:
            # Cap purely early signals so polite mentoring or compliments NEVER trigger DANGER
            raw_score += min(18, sum(SCAM_CATEGORY_META[c["category"]]["weight"] for c in early_cats))

    # Psychological manipulation co-occurrence bonus (captures indirect no-financial-keyword scams!)
    serious_tactics = [
        k for k in tactic_hits
        if k in ("ISOLATION", "URGENCY", "EMOTIONAL_PRESSURE", "EXCLUSIVITY", "AUTHORITY", "RECIPROCITY")
    ]
    if len(serious_tactics) >= 2:
        raw_score += min(24, 10 + (len(serious_tactics) - 1) * 7)
    elif len(serious_tactics) == 1 and not (critical_cats or high_cats):
        raw_score += 8

    if has_behavioral_pivot:
        raw_score += 14
    if has_commitment_escalation:
        raw_score += 10
    if has_contradiction:
        raw_score += 14

    # False Positive Prevention: legitimate counter-evidence dampens ambiguous/moderate scores
    total_dampening = min(35, sum(item["dampening"] for item in counter_ev_list))
    if critical_cats:
        # Critical hard threats (OTP/Malware/Money Mule) cannot be erased by superficial polite words
        applied_dampening = min(8, total_dampening // 4)
    elif high_cats:
        applied_dampening = min(16, total_dampening // 2)
    else:
        applied_dampening = total_dampening

    behavioral_score = max(0, min(96, raw_score - applied_dampening))

    # Guard against over-escalating a single weak signal (Section 8 & 10)
    if not critical_cats and not high_cats and len(med_cats) <= 1 and not has_behavioral_pivot and not has_contradiction:
        behavioral_score = min(behavioral_score, 42)
    if not critical_cats and not high_cats and not med_cats:
        behavioral_score = min(behavioral_score, 22)

    # Determine suggested phase (consistent with dampened behavioral_score; direct Phase 4 supported!)
    if critical_cats or behavioral_score >= 70 or (len(high_cats) >= 2 and behavioral_score >= 55):
        suggested_phase = 4
    elif behavioral_score >= 35:
        suggested_phase = 3
    elif "LONG_TERM_TRUST_BUILDING" in cat_hits or "GROOMING_BAITING" in cat_hits:
        suggested_phase = 2 if len(turns) >= 2 else 1
    else:
        suggested_phase = 1

    # Epistemic check: is context insufficient / ambiguous?
    is_insufficient = (
        len(turns) <= 1
        and total_words < 12
        and not critical_cats
        and not high_cats
        and behavioral_score < 35
    ) or (
        len(turns) <= 2
        and total_words < 18
        and len(cat_hits) == 0
        and len(counter_ev_list) == 0
    )

    # Missing information suggestions for explainability
    missing_info: list[str] = []
    if len(turns) < 3 and not critical_cats:
        missing_info.append("Lịch sử hội thoại còn ngắn (< 3 lượt), chưa đủ quan sát diễn biến dài hạn.")
    if not counter_ev_list and behavioral_score >= 20:
        missing_info.append("Chưa có thông tin xác minh danh tính độc lập (email công ty/trường, gọi video, hợp đồng chính thức).")
    if ("FAKE_RECRUITMENT_JOB" in cat_hits or "ABNORMAL_INVESTMENT" in cat_hits) and not counter_ev_list:
        missing_info.append("Thiếu thông tin pháp nhân doanh nghiệp, mã số thuế và hợp đồng công khai.")
    if "ROMANCE_SCAM" in cat_hits:
        missing_info.append("Chưa có bằng chứng gặp mặt thực tế hoặc gọi video xác nhận danh tính.")
    if is_insufficient and not missing_info:
        missing_info.append("Nội dung quá ngắn để đánh giá ý định thực sự của đối phương; hãy cung cấp thêm các tin nhắn trước/sau.")

    out.scam_categories = sorted(cat_hits.values(), key=lambda x: (-SCAM_CATEGORY_META[x["category"]]["weight"], -x["confidence"]))
    out.psychological_tactics = sorted(tactic_hits.values(), key=lambda x: -x["confidence"])
    out.behavioral_evidence = evidence_list[:8]
    out.counter_evidence = counter_ev_list[:5]
    out.missing_information = missing_info[:4]
    out.behavior_timeline = behavior_timeline[:12]
    out.multi_turn_summary = {
        "total_turns": len(turns),
        "prior_history_turns": len(prior_masked_messages or []),
        "counterparty_turns": len(counterparty_turns),
        "user_turns": len(user_turns),
        "total_words": total_words,
        "has_behavioral_pivot": has_behavioral_pivot,
        "has_commitment_escalation": has_commitment_escalation,
        "has_contradiction": has_contradiction,
    }
    out.behavioral_risk_score = behavioral_score
    out.high_severity_hits = len(critical_cats) + len(high_cats)
    out.counter_evidence_dampening = applied_dampening
    out.has_behavioral_pivot = has_behavioral_pivot
    out.has_commitment_escalation = has_commitment_escalation
    out.has_contradiction = has_contradiction
    out.is_insufficient_context = is_insufficient
    out.suggested_phase = suggested_phase
    return out
