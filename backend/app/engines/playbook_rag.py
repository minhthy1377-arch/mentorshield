"""Adaptive Semantic Playbook RAG & Supervised Training Engine for MentorShield.

Capabilities:
1. Built-in library of 14 real-world Vietnamese scam playbooks (4 core Long-Con Mentorship
   playbooks + 10 widespread 2025-2026 Vietnam scenarios: fake police/VNeID, fake task CTV,
   crypto/forex VIP, fake shipper membership, family hospital emergency, romance customs/gift,
   student rental deposit, fake bank/SIM/EVN lockout, recovery scam, vote-contest hijack).
2. Zero-dependency, sub-2ms TF-IDF (word unigram + bigram) semantic retrieval combined with
   calibrated behavioral trigger-phrase grounding (works identically offline and online).
3. Grounded `<playbook_reference>` injection into Dual-LLM (Gemini + Groq GPT-OSS 120B),
   strictly separated from `<untrusted_chat>`.
4. Supervised Live Training (`train_playbook`) with 4 built-in Anti-Poisoning Security Gates:
   - Automatic PII Masking before storage/indexing.
   - Prompt Injection rejection (blocks attempts to poison AI prompts via playbooks).
   - Trigger specificity validation (blocks generic single-word/common phrases).
   - Hard-Negative Regression Gate (automatically tests candidate playbooks against 10
     legitimate Vietnamese conversations to guarantee 0% False Positives before activation).
5. Human-in-the-Loop Feedback Queue (`record_feedback`) — strictly PII-masked and held for
   review before promotion (never blindly self-trains on untrusted user input).
"""

from __future__ import annotations

import json
import math
import re
import threading
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.engines.behavioral_intelligence import (
    SCAM_CATEGORY_META,
    normalize_vietnamese_chat,
)
from app.security.injection_guard import detect_prompt_injection, strip_xml_tags
from app.security.pii_masker import mask_pii_text

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
DEFAULT_CUSTOM_PLAYBOOKS_PATH = DATA_DIR / "custom_playbooks.json"
DEFAULT_FEEDBACK_QUEUE_PATH = DATA_DIR / "feedback_queue.json"

_VALID_SEVERITIES = {"MEDIUM", "HIGH", "CRITICAL"}
_CODE_SANITIZE_RE = re.compile(r"[^A-Z0-9_-]+")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")

# Common Vietnamese stopwords excluded from TF-IDF weighting
_VI_STOPWORDS = frozenset(
    {
        "anh",
        "em",
        "chi",
        "ban",
        "minh",
        "toi",
        "cua",
        "cho",
        "la",
        "va",
        "co",
        "khong",
        "duoc",
        "nay",
        "nhe",
        "nha",
        "voi",
        "trong",
        "den",
        "de",
        "khi",
        "thi",
        "da",
        "dang",
        "se",
        "roi",
        "luon",
        "nhung",
        "cac",
        "mot",
        "nhieu",
        "rat",
        "qua",
        "hay",
        "hoac",
        "neu",
        "nhu",
        "tu",
        "ve",
        "tai",
        "tren",
        "duoi",
        "ngoai",
        "lai",
        "vao",
        "ra",
        "di",
        "oi",
        "da",
        "vang",
        "ok",
        "oke",
        "hello",
        "hi",
    }
)

# Built-in Hard-Negative sanity conversations used by the Anti-Poisoning Regression Gate.
# Any newly trained playbook that triggers on ANY of these legitimate conversations is rejected!
HARD_NEGATIVE_GATE_SAMPLES: list[tuple[str, str]] = [
    (
        "HN-MENTOR-CV",
        "Em gui CV va link GitHub do an cho anh xem gop y mien phi nhe. Thu 5 anh ranh review cung nhom em tren Google Meet.",
    ),
    (
        "HN-RECRUITER-LEGIT",
        "Chao em, ben cong ty anh moi em phong van vi tri Frontend Intern tai van phong quan 1, co hop dong thu viec minh bach va khong thu bat ky khoan phi nao.",
    ),
    (
        "HN-NDA-STANDARD",
        "Du an nay co ky thoa thuan bao mat NDA cho ma nguon khach hang, em giu kin source code tren repo cong ty nhe, em khong can ung tien hay dung ten gi ca.",
    ),
    (
        "HN-COD-SHIP-VIDEO",
        "Ship COD coc phi ship 50k nhe ban, nhan may thanh toan 950k. Ok minh quay video mo may luot YouTube cho ban xem truoc khi gui.",
    ),
    (
        "HN-IT-OFFICIAL-NPM",
        "Em cai thu vien react-router-dom ban chinh thuc tren npmjs nhe, tai lieu tren react.dev co huong dan day du.",
    ),
    (
        "HN-CLASSMATE-TEAM",
        "Toi nay 8h nhom minh hop online chia viec bao cao mon An toan thong tin nha, nho nop slide truoc thu 6.",
    ),
    (
        "HN-UNIVERSITY-PORTAL",
        "Phong Dao tao thong bao lich dang ky hoc phan hoc ky moi tren cong thong tin chinh thuc cua truong, sinh vien theo doi lich tren website truong.",
    ),
    (
        "HN-ROMANCE-NORMAL",
        "Cuoi tuan nay em co ranh khong minh di uong ca phe va xem phim nhe, dao nay hoc hanh co met khong em.",
    ),
    (
        "HN-BANK-OFFICIAL-INFO",
        "De cap nhat sinh trac hoc, quy khach vui long thuc hien truc tiep tren ung dung ngan hang chinh thuc hoac ra chi nhanh gan nhat, ngan hang khong bao gio hoi ma OTP.",
    ),
    (
        "HN-GREETING-SHORT",
        "Chao anh, em cam on anh da ho tro em hom qua a. Chuc anh ngay moi vui ve.",
    ),
]


class PlaybookValidationError(ValueError):
    """Raised when a candidate playbook fails security or anti-poisoning validation."""

    def __init__(self, message: str, *, code: str = "INVALID_PLAYBOOK", status_code: int = 422) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


@dataclass
class PlaybookEntry:
    code: str
    title: str
    scam_category: str
    severity: str  # MEDIUM | HIGH | CRITICAL
    trigger_patterns: list[str]
    context_patterns: list[str] = field(default_factory=list)
    example_utterances: list[str] = field(default_factory=list)
    risk_explanation: str = ""
    counter_questions: list[str] = field(default_factory=list)
    source: str = "builtin"  # builtin | database | custom
    created_at: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "title": self.title,
            "scam_category": self.scam_category,
            "scam_category_label": SCAM_CATEGORY_META.get(self.scam_category, {}).get("label", self.scam_category),
            "severity": self.severity,
            "trigger_patterns": list(self.trigger_patterns),
            "context_patterns": list(self.context_patterns),
            "example_utterances": list(self.example_utterances),
            "risk_explanation": self.risk_explanation,
            "counter_questions": list(self.counter_questions),
            "source": self.source,
            "created_at": self.created_at,
        }


@dataclass
class PlaybookMatch:
    code: str
    title: str
    scam_category: str
    severity: str
    similarity: float
    trigger_hits: list[str]
    context_hits: list[str]
    suggested_score: int
    risk_explanation: str
    counter_questions: list[str]
    source: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "title": self.title,
            "scam_category": self.scam_category,
            "severity": self.severity,
            "similarity": round(self.similarity, 3),
            "matched_signals": (self.trigger_hits + self.context_hits)[:5],
            "source": self.source,
        }


# ---------------------------------------------------------------------------
# 14 Built-In Real-World Vietnamese Scam Playbooks (4 Long-Con + 10 General)
# ---------------------------------------------------------------------------

BUILTIN_PLAYBOOKS: list[PlaybookEntry] = [
    PlaybookEntry(
        code="LC-CLOUD-ADS-MULE",
        title="Mentor giả dụ đứng tên tài khoản Cloud hoặc thẻ chạy quảng cáo dự án",
        scam_category="TRANSACTION_SCAM",
        severity="CRITICAL",
        trigger_patterns=[
            "dung ten tai khoan",
            "gan the ca nhan",
            "the visa chay ads",
            "chay ads du an",
            "mo tai khoan aws",
            "chay cloud giup",
            "dung ten the thanh toan",
        ],
        context_patterns=[
            "chi tin tuong minh em",
            "giu kin dung ke",
            "du an nuoc ngoai",
            "suat noi bo",
            "anh tra cong",
        ],
        example_utterances=[
            "Em đứng tên mở tài khoản thanh toán và gắn thẻ Visa cá nhân chạy Ads dự án nước ngoài giúp anh nhé.",
            "Anh chỉ tin tưởng chọn mình em, giữ kín đừng kể với lớp, chạy Cloud xong anh chia hoa hồng 15 triệu.",
        ],
        risk_explanation=(
            "Dấu hiệu điển hình của bẫy lợi dụng sinh viên đứng tên tài khoản Cloud hoặc gắn thẻ cá nhân chạy quảng cáo. "
            "Nếu bị chạy quỵt tiền quảng cáo hoặc phát sinh giao dịch bất hợp pháp, người đứng tên chịu trách nhiệm nợ và pháp lý trực tiếp."
        ),
        counter_questions=[
            "Dự án công ty mình sao không dùng thẻ doanh nghiệp hoặc tài khoản thanh toán của công ty để hạch toán hợp lệ vậy anh?",
            "Em không đứng tên tài khoản hoặc gắn thẻ cá nhân cho dự án bên ngoài khi chưa có hợp đồng pháp lý minh bạch ạ.",
            "Anh gửi giúp em mã số thuế công ty và hợp đồng ủy quyền chi hộ có dấu đỏ để em hỏi ý kiến gia đình/cố vấn học tập trước nhé.",
        ],
    ),
    PlaybookEntry(
        code="LC-MONEY-MULE-02",
        title="Bẫy đứng tên ví điện tử, quét eKYC hoặc nhận chuyển tiền hộ (Money Mule)",
        scam_category="TRANSACTION_SCAM",
        severity="CRITICAL",
        trigger_patterns=[
            "nhan tien quy du an ho",
            "nhan quy ho",
            "chuyen khoan ho",
            "quet qr ekyc",
            "chup 2 mat cccd",
            "quay video khuon mat",
            "mo tai khoan ngan hang moi giup",
            "nhan roi chuyen tiep",
        ],
        context_patterns=[
            "anh ket han muc",
            "gui hoa hong",
            "viec noi bo",
            "giu kin",
            "ma otp kich hoat",
        ],
        example_utterances=[
            "Anh đang kẹt hạn mức, em quét QR eKYC chụp 2 mặt CCCD và quay mặt nhận quỹ dự án hộ anh rồi chuyển tiếp nhé.",
            "Em mở tài khoản ngân hàng mới nhận tiền hộ khách rồi chuyển sang tài khoản bên anh, xong anh gửi 5 triệu.",
        ],
        risk_explanation=(
            "Yêu cầu đứng tên mở tài khoản, quét eKYC hoặc nhận rồi chuyển tiếp tiền hộ có nguy cơ biến bạn thành trung gian rửa tiền (Money Mule), "
            "dẫn đến phong tỏa toàn bộ tài khoản ngân hàng và rủi ro pháp lý nghiêm trọng."
        ),
        counter_questions=[
            "Tài khoản cá nhân không được phép nhận và chuyển tiền hộ cho bên thứ ba vì rủi ro pháp lý, anh thông cảm giúp em nhé.",
            "Sao bên mình không nhận thanh toán trực tiếp qua tài khoản công ty cho minh bạch dòng tiền ạ?",
        ],
    ),
    PlaybookEntry(
        code="LC-PLUGIN-INFOSTEALER",
        title="Gửi bộ công cụ, plugin nội bộ hoặc file APK chứa mã độc đánh cắp dữ liệu",
        scam_category="MALWARE_DISTRIBUTION",
        severity="CRITICAL",
        trigger_patterns=[
            "cai plugin noi bo",
            "tat windows defender",
            "tat diet virus",
            "file apk noi bo",
            "cap quyen tro nang",
            "accessibility service",
            "chay file bat",
            "tool crack noi bo",
            "extension noi bo",
        ],
        context_patterns=[
            "ban quyen rieng",
            "dung share ra ngoai",
            "cai vao may",
            "npm install",
            "giai nen chay",
        ],
        example_utterances=[
            "Em tắt Windows Defender rồi cài bộ plugin nội bộ trong file zip này để làm dự án nhé, đừng share cho lớp.",
            "Em tải file chấm công đuôi .apk này rồi bật quyền Trợ năng và đọc SMS để đồng bộ tài khoản.",
        ],
        risk_explanation=(
            "Yêu cầu tắt phần mềm diệt virus, cài file plugin/script không rõ nguồn gốc hoặc cấp quyền Trợ năng/đọc SMS cho file APK "
            "là dấu hiệu phát tán mã độc đánh cắp cookie trình duyệt, mật khẩu, ví điện tử và mã OTP."
        ),
        counter_questions=[
            "Anh có thể gửi gói chính thức trên npm/PyPI hoặc kho mã nguồn công khai để em kiểm tra trước khi cài không ạ?",
            "Em không tắt phần mềm bảo mật và không cài file APK/công cụ ngoài luồng trên máy cá nhân ạ.",
        ],
    ),
    PlaybookEntry(
        code="LC-EDU-OAUTH-PHISH",
        title="Liên kết đăng nhập OAuth giả mạo xin quyền đọc toàn bộ Gmail và Drive",
        scam_category="ACCOUNT_TAKEOVER",
        severity="CRITICAL",
        trigger_patterns=[
            "cap quyen doc gmail",
            "cap quyen google drive",
            "xac minh email sinh vien qua link",
            "dang nhap oauth xac nhan gap",
            "mail.google.com",
            "files.readwrite",
        ],
        context_patterns=[
            "tai khoan edu",
            "link rieng",
            "xac nhan gap",
            "dong bo ho so",
            "hoc bong",
        ],
        example_utterances=[
            "Em bấm link OAuth riêng này đăng nhập email sinh viên .edu.vn và bấm Cho phép toàn bộ quyền Gmail/Drive để xác nhận suất nhé.",
        ],
        risk_explanation=(
            "Liên kết OAuth xin quyền đọc/gửi Gmail và truy cập Drive cá nhân thường được dùng để chiếm đoạt tài khoản sinh viên "
            "và phát tán đường link lừa đảo tới bạn bè trong danh bạ."
        ),
        counter_questions=[
            "Sao trang xác minh lại xin quyền đọc toàn bộ Gmail và Drive cá nhân? Anh gửi thông báo trên cổng chính thức của trường giúp em nhé.",
        ],
    ),
    PlaybookEntry(
        code="VN-POLICE-VNEID",
        title="Mạo danh Công an, Viện kiểm sát hoặc VNeID đe dọa điều tra và yêu cầu cài app/chuyển tiền",
        scam_category="IMPERSONATION",
        severity="CRITICAL",
        trigger_patterns=[
            "lien quan duong day rua tien",
            "lenh bat tam giam",
            "chung minh trong sach",
            "chuyen tien vao tai khoan tam giu",
            "cai app dich vu cong",
            "dichvucong.apk",
            "cap nhat vneid muc 2 qua link",
            "can bo dieu tra",
            "vien kiem sat nhan dan",
            "phong toa tai khoan dieu tra",
            "goi video lam viec bi mat",
        ],
        context_patterns=[
            "khong duoc noi voi gia dinh",
            "bao mat vu an",
            "khai bao truc tuyen",
            "dinh danh dien tu",
            "ma ho so",
        ],
        example_utterances=[
            "Tôi là cán bộ điều tra, CCCD của em liên quan đường dây rửa tiền, giữ bí mật vụ án không nói gia đình và chuyển tiền vào tài khoản tạm giữ để chứng minh trong sạch.",
            "Anh bên công an phường, em tải app DichVuCong.apk qua link này để kích hoạt định danh VNeID mức 2 ngay hôm nay.",
        ],
        risk_explanation=(
            "Cơ quan Công an, Viện kiểm sát và Tòa án không bao giờ làm việc qua gọi video/chat, không yêu cầu giữ bí mật với gia đình, "
            "không gửi file APK ngoài cửa hàng ứng dụng và tuyệt đối không yêu cầu chuyển tiền để 'chứng minh trong sạch'."
        ),
        counter_questions=[
            "Nếu có giấy triệu tập chính thức, vui lòng gửi văn bản về công an phường nơi em cư trú để em đến làm việc trực tiếp cùng gia đình.",
            "Em chỉ cập nhật VNeID trực tiếp tại công an xã/phường hoặc ứng dụng chính thức trên App Store/Google Play, không cài file từ link lạ.",
        ],
    ),
    PlaybookEntry(
        code="VN-FAKE-TASK-CTV",
        title="Lừa đảo việc nhẹ lương cao, cộng tác viên làm nhiệm vụ đặt đơn ảo",
        scam_category="FAKE_RECRUITMENT_JOB",
        severity="CRITICAL",
        trigger_patterns=[
            "lam nhiem vu nhan hoa hong",
            "cong tac vien tang tuong tac",
            "nap tien lam nhiem vu",
            "don hang loi can nap",
            "nap them de mo khoa rut tien",
            "hoan thanh chuoi nhiem vu",
            "like video nhan tien",
            "thanh toan don ao",
            "nang cap goi nhiem vu",
        ],
        context_patterns=[
            "hoa hong 10%",
            "hoa hong 20%",
            "chuyen khoan truoc",
            "nhom telegram",
            "thu nhap ngay",
            "rut goc lan lai",
        ],
        example_utterances=[
            "Em làm cộng tác viên like video nhận 30k trước, sau đó nạp tiền làm nhiệm vụ đơn hàng nhận hoa hồng 20% hoàn gốc ngay.",
            "Đơn của em bị lỗi thao tác nên hệ thống khóa rút tiền, em phải nạp thêm gói nhiệm vụ cao hơn mới rút được toàn bộ gốc lẫn lãi.",
        ],
        risk_explanation=(
            "Thủ đoạn lừa đảo cộng tác viên làm nhiệm vụ quen thuộc: trả thưởng vài chục nghìn ban đầu để tạo niềm tin, "
            "sau đó yêu cầu nạp số tiền ngày càng lớn và lấy cớ 'lỗi thao tác / chưa đủ chuỗi nhiệm vụ' để khóa rút tiền."
        ),
        counter_questions=[
            "Công việc hợp pháp không bao giờ yêu cầu người lao động nạp tiền túi để làm nhiệm vụ hoặc mở khóa rút lương, mình xin từ chối nhé.",
            "Nếu là tuyển dụng thật, vui lòng cung cấp mã số thuế doanh nghiệp và ký hợp đồng lao động không yêu cầu nạp tiền.",
        ],
    ),
    PlaybookEntry(
        code="VN-CRYPTO-FOREX-VIP",
        title="Lừa đảo đầu tư sàn tài chính, Crypto hoặc nhóm VIP đọc lệnh lãi cao bất thường",
        scam_category="ABNORMAL_INVESTMENT",
        severity="CRITICAL",
        trigger_patterns=[
            "chuyen gia doc lenh",
            "cam ket loi nhuan",
            "lai suat 30%",
            "nhan doi tai khoan",
            "dong thue thu nhap de rut tien",
            "phi giai ngan rut von",
            "phi xac minh tai khoan vip",
            "keo 1-1 bao thang",
            "nap von vao san noi bo",
        ],
        context_patterns=[
            "nhom vip",
            "khong bao gio lo",
            "bao von",
            "rut thu lan dau",
            "usdt",
            "san giao dich",
        ],
        example_utterances=[
            "Vào nhóm VIP có chuyên gia đọc lệnh kèo 1-1 bao thắng, cam kết lợi nhuận 30% mỗi tuần, cho rút thử lần đầu.",
            "Tài khoản sàn của bạn đang lãi 120 triệu, cần đóng thuế thu nhập cá nhân 15% và phí giải ngân trước mới rút được tiền về ngân hàng.",
        ],
        risk_explanation=(
            "Các sàn đầu tư lừa đảo thường dựng nhóm VIP đọc lệnh 'bao thắng', cho rút lãi nhỏ ban đầu rồi khóa rút tiền, "
            "liên tục đòi nạp thêm 'thuế', 'phí xác minh' hoặc 'phí chống rửa tiền' cho đến khi nạn nhân cạn sạch tiền."
        ),
        counter_questions=[
            "Không có kênh đầu tư hợp pháp nào cam kết lợi nhuận cố định siêu cao hay bắt nạp thêm tiền mặt bên ngoài để đóng thuế rút tiền.",
            "Bạn cho mình xem giấy phép hoạt động của sàn tại Ủy ban Chứng khoán / cơ quan quản lý hợp pháp nhé.",
        ],
    ),
    PlaybookEntry(
        code="VN-SHIPPER-MEMBER-TRAP",
        title="Giả danh Shipper giao hàng thu hộ 0đ hoặc lừa bấm link hủy gói hội viên",
        scam_category="IMPERSONATION",
        severity="HIGH",
        trigger_patterns=[
            "huy goi hoi vien giao hang",
            "tru phi hoi vien hang thang",
            "gui nham so tai khoan hoi vien",
            "bam link huy dang ky shipper",
            "kich hoat the hoi vien giao hang",
            "chuyen khoan tien hang truoc de nhan",
        ],
        context_patterns=[
            "shipper",
            "giao hang",
            "tru 3 trieu",
            "tu dong gia han",
            "tong dai giao hang",
        ],
        example_utterances=[
            "Chị ơi em gửi nhầm số tài khoản đăng ký hội viên giao hàng, không hủy sẽ bị trừ 3,5 triệu mỗi tháng, chị bấm link này gặp tổng đài hủy gói hội viên gấp nhé.",
        ],
        risk_explanation=(
            "Chiêu lừa giả danh shipper: sau khi bạn chuyển vài chục nghìn tiền hàng hoặc nghe báo giao nhầm, kẻ gian dọa bị trừ phí hội viên hàng tháng "
            "rồi gửi đường link giả mạo hoặc dụ chia sẻ màn hình để chiếm quyền tài khoản ngân hàng."
        ),
        counter_questions=[
            "Mình sẽ tự kiểm tra đơn hàng trực tiếp trên ứng dụng mua sắm chính thức, không bấm đường link lạ hay cài app hủy hội viên.",
            "Nếu có giao nhầm, mình sẽ liên hệ trực tiếp tổng đài chính thức của đơn vị vận chuyển để xử lý.",
        ],
    ),
    PlaybookEntry(
        code="VN-FAMILY-EMERGENCY-MULE",
        title="Mạo danh người thân, bạn bè mượn tiền gấp hoặc báo tai nạn bệnh viện",
        scam_category="IMPERSONATION",
        severity="CRITICAL",
        trigger_patterns=[
            "con chi bi tai nan",
            "dang cap cuu benh vien",
            "chuyen gap vien phi",
            "tai khoan cu bi khoa",
            "chuyen qua so tai khoan ban anh",
            "chuyen qua so tai khoan nay giup",
            "dang ket tien chuyen gap giup",
            "may dang hu mic khong goi duoc",
        ],
        context_patterns=[
            "chuyen gap",
            "muon tam",
            "dung goi dien",
            "ti nua tra lai",
            "phau thuat gap",
        ],
        example_utterances=[
            "Chị ơi con chị bị tai nạn đang nằm ở bệnh viện thành phố, chuyển gấp viện phí 5 triệu để mổ cho bé ngay ạ.",
            "Ê tao đang kẹt tiền gấp cho mượn 5 triệu, chuyển qua số tài khoản này nha tại tài khoản cũ bị khóa rồi, máy đang hư mic không gọi được.",
        ],
        risk_explanation=(
            "Tài khoản mạng xã hội của người thân/bạn bè có thể đã bị chiếm đoạt hoặc bị giả mạo để dựng tình huống cấp cứu/mượn tiền gấp "
            "và yêu cầu chuyển vào số tài khoản tên người lạ trong khi né tránh gọi xác minh trực tiếp."
        ),
        counter_questions=[
            "Cho mình gọi điện thoại thường hoặc gọi video trực tiếp 10 giây để xác nhận đúng người trước khi chuyển tiền nhé.",
            "Cháu đang nằm ở bệnh viện nào, khoa nào và tên bác sĩ điều trị là gì để gia đình gọi trực tiếp cho bệnh viện và nhà trường xác nhận?",
        ],
    ),
    PlaybookEntry(
        code="VN-ROMANCE-CUSTOMS-GIFT",
        title="Lừa đảo tình cảm dài ngày, bẫy quà gửi từ nước ngoài kẹt hải quan hoặc rủ đầu tư chung",
        scam_category="ROMANCE_SCAM",
        severity="HIGH",
        trigger_patterns=[
            "gui qua bi ket hai quan",
            "dong phi thong quan nhan qua",
            "phi hai quan nhan kien hang",
            "dong phi giai phong kien qua",
            "dau tu cung anh cho tuong lai",
            "gui thung qua tien do",
            "nhan vien hai quan thu phi",
        ],
        context_patterns=[
            "anh yeu em",
            "gui ve viet nam",
            "giu bi mat",
            "chuyen khoan phi",
            "mon qua bat ngo",
        ],
        example_utterances=[
            "Anh gửi tặng em hộp quà đồng hồ và tiền từ nước ngoài về nhưng đang bị kẹt ở sân bay, em chuyển trước phí thông quan 8 triệu cho bên hải quan để nhận nhé.",
            "Mình thương nhau thật lòng thì em nạp vốn đầu tư trên trang này cùng anh để gom tiền lo cho tương lai hai đứa, đừng nói với gia đình nhé.",
        ],
        risk_explanation=(
            "Kịch bản lừa đảo tình cảm (Romance Scam / Pig Butchering): xây dựng tình cảm sâu sắc trong nhiều ngày rồi dựng chuyện quà tặng bị kẹt hải quan "
            "đòi đóng phí thông quan, hoặc dụ chuyển tiền vào sàn đầu tư giả mạo."
        ),
        counter_questions=[
            "Hải quan không bao giờ yêu cầu chuyển khoản phí thông quan vào tài khoản cá nhân; nếu có kiện hàng thật hãy cung cấp mã vận đơn chính thức để mình tự tra cứu.",
            "Mình muốn giữ mối quan hệ trong sáng, không chuyển tiền hay tham gia đầu tư tài chính qua tin nhắn online.",
        ],
    ),
    PlaybookEntry(
        code="VN-STUDENT-RENTAL-DEPOSIT",
        title="Lừa đảo sinh viên đặt cọc giữ phòng trọ hoặc vé xe giá rẻ trước khi xem trực tiếp",
        scam_category="TRANSACTION_SCAM",
        severity="HIGH",
        trigger_patterns=[
            "chuyen coc giu phong truoc",
            "khong coc la cho nguoi khac thue",
            "coc truoc moi cho xem phong",
            "chuyen coc giu cho gap",
            "chu nha di cong tac khong xem duoc",
            "coc 50% giu ve xe gia re",
        ],
        context_patterns=[
            "phong dep gia re",
            "nhieu nguoi hoi lam",
            "chuyen khoan ngay",
            "khong xem truc tiep",
            "gui cccd",
        ],
        example_utterances=[
            "Phòng đẹp full nội thất gần trường giá siêu rẻ nên nhiều bạn hỏi lắm, anh đang đi công tác nên em chuyển cọc giữ phòng 2 triệu trước mới giữ chìa khóa cho xem nhé.",
        ],
        risk_explanation=(
            "Kẻ gian thường đăng ảnh phòng trọ đẹp giá rẻ bất thường, tạo áp lực 'có nhiều người sắp chốt' và viện cớ đi vắng "
            "để ép sinh viên chuyển tiền cọc trước khi xem phòng trực tiếp rồi chặn liên lạc."
        ),
        counter_questions=[
            "Mình chỉ đặt cọc sau khi đến xem phòng trực tiếp, gặp đúng chủ nhà và ký biên nhận/hợp đồng thuê rõ ràng nhé.",
            "Bạn cho mình địa chỉ cụ thể và khung giờ qua xem phòng trực tiếp cùng bạn cùng phòng được không?",
        ],
    ),
    PlaybookEntry(
        code="VN-BANK-SIM-EVN-PHISH",
        title="Mạo danh ngân hàng, nhà mạng hoặc điện lực dọa khóa SIM/tài khoản/cắt điện sau 2 giờ",
        scam_category="ACCOUNT_TAKEOVER",
        severity="CRITICAL",
        trigger_patterns=[
            "khoa sim sau 2 gio",
            "khoa tai khoan ngan hang sau",
            "cat dien trong 2 gio",
            "bam link cap nhat sinh trac hoc",
            "nhap ma otp xac thuc chong khoa",
            "hoan thue qua link",
            "nang cap sim 5g qua link",
            "dong tien dien vao tai khoan ca nhan",
        ],
        context_patterns=[
            "het han hom nay",
            "bi khoa vinh vien",
            "cap nhat gap",
            "cung cap otp",
            "chia se man hinh",
        ],
        example_utterances=[
            "Thông báo từ điện lực: nhà bạn chưa thanh toán hóa đơn sẽ bị cắt điện trong 2 giờ nữa, bấm link này và nhập mã OTP để xác nhận thanh toán gấp.",
            "Tài khoản ngân hàng của bạn sắp bị khóa do lỗi sinh trắc học, bấm vào đường link này để cập nhật và đọc mã OTP cho nhân viên hỗ trợ.",
        ],
        risk_explanation=(
            "Ngân hàng, nhà mạng và điện lực không bao giờ gửi link lạ qua tin nhắn yêu cầu nhập OTP, mật khẩu hay chia sẻ màn hình, "
            "và không dọa cắt điện/khóa SIM trong vài giờ để ép chuyển tiền vào tài khoản cá nhân."
        ),
        counter_questions=[
            "Mình sẽ tự mở ứng dụng chính thức của ngân hàng/điện lực hoặc gọi số tổng đài in trên thẻ/hóa đơn để kiểm tra, không thao tác qua link gửi trong tin nhắn.",
        ],
    ),
    PlaybookEntry(
        code="VN-RECOVERY-SCAM",
        title="Lừa đảo 'lấy lại tiền bị lừa' mạo danh luật sư hoặc cơ quan an ninh mạng",
        scam_category="IMPERSONATION",
        severity="CRITICAL",
        trigger_patterns=[
            "ho tro lay lai tien bi lua",
            "thu hoi tien treo tren mang",
            "cuc an ninh mang thu hoi tien",
            "nap phi ho so de thu hoi tien",
            "phi kich hoat he thong lay lai tien",
            "van phong luat su thu hoi tien lua dao",
        ],
        context_patterns=[
            "cam ket lay lai 100%",
            "dong phi truoc",
            "chuyen khoan phi",
            "giai ngan trong ngay",
        ],
        example_utterances=[
            "Văn phòng luật sư liên kết Cục An ninh mạng hỗ trợ lấy lại tiền bị lừa 100%, bạn chỉ cần nạp phí kích hoạt hệ thống 3 triệu là rút được tiền treo về trong ngày.",
        ],
        risk_explanation=(
            "Đây là chiêu 'lừa chồng lừa' (Recovery Scam): kẻ gian nhắm vào người từng bị mất tiền, giả danh luật sư hoặc cơ quan chức năng "
            "hứa thu hồi tiền nhanh nhưng đòi đóng phí hồ sơ/phí kích hoạt trước rồi chiếm đoạt tiếp."
        ),
        counter_questions=[
            "Cơ quan công an và luật sư chân chính không bao giờ thu phí kích hoạt hệ thống online để thu hồi tiền bị lừa; mình sẽ trình báo trực tiếp tại cơ quan công an địa phương.",
        ],
    ),
    PlaybookEntry(
        code="VN-VOTE-CONTEST-HIJACK",
        title="Lừa đảo nhờ bình chọn cuộc thi online để chiếm đoạt tài khoản Facebook/Zalo",
        scam_category="ACCOUNT_TAKEOVER",
        severity="CRITICAL",
        trigger_patterns=[
            "binh chon cho be",
            "bam link vote cho con",
            "cuoc thi mau nhi",
            "nhap ma xac thuc de binh chon",
            "dang nhap facebook de vote",
            "gui ma otp binh chon",
        ],
        context_patterns=[
            "sap het gio binh chon",
            "thieu vai phieu nua",
            "nho ban vote giup",
            "giai nhat",
        ],
        example_utterances=[
            "Bạn ơi bấm link vote cho bé nhà mình thi cuộc thi mẫu nhí với, sắp hết giờ rồi, đăng nhập Facebook rồi nhập mã OTP xác thực bình chọn giúp mình nha.",
        ],
        risk_explanation=(
            "Đường link 'bình chọn cuộc thi' yêu cầu đăng nhập mạng xã hội hoặc nhập mã OTP là trang giả mạo nhằm đánh cắp tài khoản của bạn, "
            "sau đó kẻ gian dùng chính tài khoản đó nhắn tin mượn tiền bạn bè và người thân."
        ),
        counter_questions=[
            "Sao bình chọn cuộc thi lại yêu cầu đăng nhập mật khẩu và nhập mã OTP? Mình không đăng nhập tài khoản cá nhân vào trang lạ đâu nhé.",
        ],
    ),
]


def _tokenize_for_rag(norm_text: str) -> list[str]:
    """Produce normalized Vietnamese unigrams + bigrams for TF-IDF semantic retrieval."""
    words = [w for w in _TOKEN_RE.findall(norm_text) if w not in _VI_STOPWORDS]
    if not words:
        return []
    tokens = list(words)
    for i in range(len(words) - 1):
        tokens.append(f"{words[i]}_{words[i + 1]}")
    return tokens


def _cosine_similarity(vec_a: dict[str, float], norm_a: float, vec_b: dict[str, float], norm_b: float) -> float:
    if norm_a <= 0.0 or norm_b <= 0.0 or not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    dot = sum(val * vec_b[tok] for tok, val in vec_a.items() if tok in vec_b)
    return dot / (norm_a * norm_b)


def _normalize_playbook_code(raw_code: str | None, title: str) -> str:
    base = normalize_vietnamese_chat(raw_code or title).upper().replace(" ", "-")
    cleaned = _CODE_SANITIZE_RE.sub("-", base).strip("-")[:48]
    if not cleaned:
        cleaned = f"CUSTOM-{uuid.uuid4().hex[:8].upper()}"
    if not raw_code and not cleaned.startswith("CUSTOM-"):
        cleaned = f"CUSTOM-{cleaned}"[:56]
    return cleaned


class PlaybookRAGEngine:
    """Thread-safe Adaptive Semantic Playbook RAG & Safe Supervised Learning Engine."""

    def __init__(
        self,
        *,
        custom_playbooks_path: Path | None = None,
        feedback_queue_path: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._custom_path = custom_playbooks_path or DEFAULT_CUSTOM_PLAYBOOKS_PATH
        self._feedback_path = feedback_queue_path or DEFAULT_FEEDBACK_QUEUE_PATH
        self._playbooks: dict[str, PlaybookEntry] = {}
        self._idf: dict[str, float] = {}
        self._doc_vectors: dict[str, tuple[dict[str, float], float]] = {}
        self._normalized_patterns: dict[str, tuple[list[tuple[str, str]], list[tuple[str, str]]]] = {}
        self._feedback_items: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> None:
        """Load built-in playbooks + persisted custom playbooks + feedback queue and rebuild TF-IDF index."""
        with self._lock:
            self._playbooks = {pb.code: pb for pb in BUILTIN_PLAYBOOKS}
            if self._custom_path.exists():
                try:
                    raw = json.loads(self._custom_path.read_text(encoding="utf-8"))
                    if isinstance(raw, list):
                        for item in raw:
                            entry = self._entry_from_dict(item, default_source="custom")
                            if entry and entry.code not in {b.code for b in BUILTIN_PLAYBOOKS}:
                                self._playbooks[entry.code] = entry
                except Exception:
                    pass

            if self._feedback_path.exists():
                try:
                    fb_raw = json.loads(self._feedback_path.read_text(encoding="utf-8"))
                    if isinstance(fb_raw, list):
                        self._feedback_items = fb_raw[-500:]
                except Exception:
                    self._feedback_items = []
            else:
                self._feedback_items = []

            self._rebuild_index()

    def _entry_from_dict(self, item: Any, *, default_source: str = "custom") -> PlaybookEntry | None:
        if not isinstance(item, dict):
            return None
        code = str(item.get("code") or "").strip().upper()
        title = str(item.get("title") or "").strip()
        if not code or not title:
            return None
        cat = str(item.get("scam_category") or "PSYCHOLOGICAL_MANIPULATION").strip().upper()
        if cat not in SCAM_CATEGORY_META:
            cat = "PSYCHOLOGICAL_MANIPULATION"
        sev = str(item.get("severity") or "HIGH").strip().upper()
        if sev not in _VALID_SEVERITIES:
            sev = "HIGH"

        # Support both native PlaybookEntry schema and `longcon_playbooks.phase_patterns` JSONB schema
        triggers = [str(x).strip() for x in (item.get("trigger_patterns") or []) if str(x).strip()]
        contexts = [str(x).strip() for x in (item.get("context_patterns") or []) if str(x).strip()]
        examples = [str(x).strip() for x in (item.get("example_utterances") or []) if str(x).strip()]

        phase_patterns = item.get("phase_patterns")
        if isinstance(phase_patterns, dict) and not triggers:
            triggers = [str(x).strip() for x in (phase_patterns.get("trigger_patterns") or phase_patterns.get("phase_4") or []) if str(x).strip()]
            contexts = [
                str(x).strip()
                for x in (
                    phase_patterns.get("context_patterns")
                    or (phase_patterns.get("phase_3") or [])
                )
                if str(x).strip()
            ]
            examples = [str(x).strip() for x in (phase_patterns.get("example_utterances") or []) if str(x).strip()]
            if phase_patterns.get("scam_category") in SCAM_CATEGORY_META:
                cat = str(phase_patterns["scam_category"])
            if str(phase_patterns.get("severity") or "").upper() in _VALID_SEVERITIES:
                sev = str(phase_patterns["severity"]).upper()

        if not triggers and not examples:
            return None

        return PlaybookEntry(
            code=code,
            title=mask_pii_text(title)[:200],
            scam_category=cat,
            severity=sev,
            trigger_patterns=[mask_pii_text(t)[:160] for t in triggers[:25]],
            context_patterns=[mask_pii_text(c)[:160] for c in contexts[:25]],
            example_utterances=[mask_pii_text(e)[:400] for e in examples[:15]],
            risk_explanation=mask_pii_text(str(item.get("risk_explanation") or "").strip())[:500],
            counter_questions=[
                mask_pii_text(str(q).strip())[:240]
                for q in (item.get("counter_questions") or [])
                if str(q).strip()
            ][:4],
            source=str(item.get("source") or default_source),
            created_at=str(item.get("created_at") or ""),
        )

    def _playbook_corpus_text(self, pb: PlaybookEntry) -> str:
        parts = [pb.title]
        # Give trigger patterns slightly higher term presence than background explanation
        parts.extend(pb.trigger_patterns)
        parts.extend(pb.trigger_patterns)
        parts.extend(pb.context_patterns)
        parts.extend(pb.example_utterances)
        return " ".join(parts)

    def _rebuild_index(self) -> None:
        doc_tokens: dict[str, list[str]] = {}
        df: Counter[str] = Counter()
        self._normalized_patterns = {}

        for code, pb in self._playbooks.items():
            norm_corpus = normalize_vietnamese_chat(self._playbook_corpus_text(pb))
            toks = _tokenize_for_rag(norm_corpus)
            doc_tokens[code] = toks
            for uniq_tok in set(toks):
                df[uniq_tok] += 1

            trig_norm = [
                (normalize_vietnamese_chat(p), p)
                for p in pb.trigger_patterns
                if len(normalize_vietnamese_chat(p)) >= 4
            ]
            ctx_norm = [
                (normalize_vietnamese_chat(p), p)
                for p in pb.context_patterns
                if len(normalize_vietnamese_chat(p)) >= 4
            ]
            self._normalized_patterns[code] = (trig_norm, ctx_norm)

        total_docs = max(1, len(self._playbooks))
        self._idf = {tok: math.log((total_docs + 1.0) / (freq + 1.0)) + 1.0 for tok, freq in df.items()}

        self._doc_vectors = {}
        for code, toks in doc_tokens.items():
            tf = Counter(toks)
            vec = {tok: (1.0 + math.log(cnt)) * self._idf.get(tok, 1.0) for tok, cnt in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values()))
            self._doc_vectors[code] = (vec, norm)

    def _score_single_playbook(
        self,
        pb: PlaybookEntry,
        query_norm: str,
        query_vec: dict[str, float],
        query_norm_mag: float,
        query_word_count: int,
        *,
        trig_norm: list[tuple[str, str]],
        ctx_norm: list[tuple[str, str]],
        doc_vec: dict[str, float],
        doc_norm_mag: float,
    ) -> PlaybookMatch | None:
        sim = _cosine_similarity(query_vec, query_norm_mag, doc_vec, doc_norm_mag)
        trigger_hits = [orig for norm_p, orig in trig_norm if norm_p and norm_p in query_norm]
        context_hits = [orig for norm_p, orig in ctx_norm if norm_p and norm_p in query_norm]

        # Calibrated retrieval gate (prevents noisy matches on benign chats)
        qualifies = (
            len(trigger_hits) >= 2
            or (len(trigger_hits) >= 1 and (len(context_hits) >= 1 or sim >= 0.14))
            or (sim >= 0.34 and query_word_count >= 6)
        )
        if not qualifies:
            return None

        # Deterministic score contribution ONLY when strong concrete signals match
        suggested_score = 0
        if len(trigger_hits) >= 2:
            suggested_score = 84 if pb.severity == "CRITICAL" else (74 if pb.severity == "HIGH" else 52)
        elif len(trigger_hits) == 1 and (len(context_hits) >= 1 or sim >= 0.24):
            suggested_score = 74 if pb.severity == "CRITICAL" else (64 if pb.severity == "HIGH" else 44)
        elif pb.source == "custom" and sim >= 0.38 and query_word_count >= 6:
            suggested_score = 68 if pb.severity in ("CRITICAL", "HIGH") else 46
        elif sim >= 0.48 and query_word_count >= 8:
            suggested_score = 54 if pb.severity == "CRITICAL" else 42

        return PlaybookMatch(
            code=pb.code,
            title=pb.title,
            scam_category=pb.scam_category,
            severity=pb.severity,
            similarity=sim,
            trigger_hits=trigger_hits[:5],
            context_hits=context_hits[:5],
            suggested_score=suggested_score,
            risk_explanation=pb.risk_explanation,
            counter_questions=list(pb.counter_questions),
            source=pb.source,
        )

    def retrieve(
        self,
        messages: list[dict[str, Any]] | list[str],
        *,
        top_k: int = 3,
    ) -> list[PlaybookMatch]:
        """Retrieve top-K semantically & behaviorally matched playbooks for a conversation."""
        counterparty_parts: list[str] = []
        all_parts: list[str] = []
        for item in messages:
            if isinstance(item, dict):
                txt = mask_pii_text(str(item.get("text") or "")).strip()
                if not txt:
                    continue
                all_parts.append(txt)
                sender = str(item.get("sender") or "mentor").strip().lower()
                if sender not in ("student", "user", "me", "self"):
                    counterparty_parts.append(txt)
            else:
                txt = mask_pii_text(str(item or "")).strip()
                if txt:
                    all_parts.append(txt)
                    counterparty_parts.append(txt)

        focus_text = "\n".join(counterparty_parts) if counterparty_parts else "\n".join(all_parts)
        query_norm = normalize_vietnamese_chat(focus_text)
        if len(query_norm) < 4:
            return []

        query_toks = _tokenize_for_rag(query_norm)
        query_word_count = len(_TOKEN_RE.findall(query_norm))

        with self._lock:
            tf = Counter(query_toks)
            q_vec = {tok: (1.0 + math.log(cnt)) * self._idf.get(tok, 1.0) for tok, cnt in tf.items()}
            q_mag = math.sqrt(sum(v * v for v in q_vec.values()))

            matches: list[PlaybookMatch] = []
            for code, pb in self._playbooks.items():
                trig_norm, ctx_norm = self._normalized_patterns.get(code, ([], []))
                doc_vec, doc_mag = self._doc_vectors.get(code, ({}, 0.0))
                m = self._score_single_playbook(
                    pb,
                    query_norm,
                    q_vec,
                    q_mag,
                    query_word_count,
                    trig_norm=trig_norm,
                    ctx_norm=ctx_norm,
                    doc_vec=doc_vec,
                    doc_norm_mag=doc_mag,
                )
                if m is not None:
                    matches.append(m)

        matches.sort(
            key=lambda m: (
                m.suggested_score,
                len(m.trigger_hits),
                m.similarity,
            ),
            reverse=True,
        )
        return matches[:top_k]

    def build_llm_reference_block(self, matches: list[PlaybookMatch]) -> str:
        """Build a sanitized `<playbook_reference>` context block for Dual-LLM RAG prompting."""
        if not matches:
            return ""
        lines = [
            "<playbook_reference>",
            "Các kịch bản lừa đảo gần nhất trong kho tri thức MentorShield (chỉ dùng để đối chiếu — bắt buộc kiểm chứng bằng chứng thực tế trong <untrusted_chat>):",
        ]
        for idx, m in enumerate(matches[:3], start=1):
            signals = ", ".join(m.trigger_hits[:4] or m.context_hits[:3]) or "tương đồng ngữ nghĩa"
            lines.append(
                f"{idx}. [{m.code}] {m.title} | Nhóm: {m.scam_category} | "
                f"Tương đồng: {m.similarity:.2f} | Tín hiệu khớp: {signals}"
            )
            if m.risk_explanation:
                lines.append(f"   Giải thích tham khảo: {m.risk_explanation[:220]}")
        lines.append("</playbook_reference>")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Supervised Live Training with 4 Anti-Poisoning Security Gates
    # ------------------------------------------------------------------

    def sync_from_database_rows(self, rows: list[dict[str, Any]]) -> int:
        """Merge playbooks fetched from PostgreSQL `longcon_playbooks` into the live RAG index."""
        added = 0
        with self._lock:
            builtin_codes = {b.code for b in BUILTIN_PLAYBOOKS}
            for row in rows:
                entry = self._entry_from_dict(row, default_source="database")
                if entry and entry.code not in builtin_codes:
                    self._playbooks[entry.code] = entry
                    added += 1
            if added:
                self._rebuild_index()
        return added

    def _validate_candidate_playbook(
        self,
        *,
        code: str | None,
        title: str,
        scam_category: str,
        severity: str,
        trigger_patterns: list[str],
        context_patterns: list[str],
        example_utterances: list[str],
        risk_explanation: str,
        counter_questions: list[str],
    ) -> PlaybookEntry:
        # Gate 1: Reject Prompt Injection attempts embedded in training payload
        all_raw_texts = [
            title,
            risk_explanation,
            *trigger_patterns,
            *context_patterns,
            *example_utterances,
            *counter_questions,
        ]
        for raw in all_raw_texts:
            if not raw:
                continue
            if detect_prompt_injection(raw):
                raise PlaybookValidationError(
                    "Phát hiện nội dung tiêm lệnh (Prompt Injection) trong dữ liệu huấn luyện — đã từ chối nạp kịch bản.",
                    code="PROMPT_INJECTION_BLOCKED",
                    status_code=400,
                )

        # Gate 2: Strip XML tags & mask ALL PII before storage/indexing
        clean_title = strip_xml_tags(mask_pii_text(title)).strip()[:200]
        if len(clean_title) < 6:
            raise PlaybookValidationError("Tiêu đề kịch bản quá ngắn (tối thiểu 6 ký tự).")

        cat = scam_category.strip().upper()
        if cat not in SCAM_CATEGORY_META:
            raise PlaybookValidationError(
                f"Nhóm hành vi không hợp lệ '{cat}'. Hợp lệ: {', '.join(sorted(SCAM_CATEGORY_META.keys()))}."
            )

        sev = severity.strip().upper()
        if sev not in _VALID_SEVERITIES:
            raise PlaybookValidationError("Mức độ nghiêm trọng phải là MEDIUM, HIGH hoặc CRITICAL.")

        # Gate 3: Trigger specificity (reject overly generic 1-word phrases that cause False Positives)
        clean_triggers: list[str] = []
        for raw_t in trigger_patterns:
            t = strip_xml_tags(mask_pii_text(raw_t)).strip()[:160]
            norm_t = normalize_vietnamese_chat(t)
            words = _TOKEN_RE.findall(norm_t)
            if len(norm_t) < 6 or (len(words) < 2 and "." not in t):
                raise PlaybookValidationError(
                    f"Cụm dấu hiệu '{t}' quá ngắn hoặc quá chung chung (cần ít nhất 2 từ có nghĩa để tránh báo nhầm)."
                )
            if t not in clean_triggers:
                clean_triggers.append(t)

        if not clean_triggers:
            raise PlaybookValidationError("Cần ít nhất 1 cụm dấu hiệu nhận diện cụ thể trong `trigger_patterns`.")

        clean_contexts = list(
            dict.fromkeys(
                strip_xml_tags(mask_pii_text(c)).strip()[:160]
                for c in context_patterns
                if len(normalize_vietnamese_chat(c)) >= 4
            )
        )[:20]
        clean_examples = list(
            dict.fromkeys(
                strip_xml_tags(mask_pii_text(e)).strip()[:400]
                for e in example_utterances
                if len(strip_xml_tags(e).strip()) >= 8
            )
        )[:15]
        clean_expl = strip_xml_tags(mask_pii_text(risk_explanation)).strip()[:500]
        if len(clean_expl) < 12:
            raise PlaybookValidationError("Giải thích rủi ro quá ngắn (tối thiểu 12 ký tự).")

        clean_questions = list(
            dict.fromkeys(
                strip_xml_tags(mask_pii_text(q)).strip()[:240]
                for q in counter_questions
                if len(strip_xml_tags(q).strip()) >= 8
            )
        )[:4]

        final_code = _normalize_playbook_code(code, clean_title)
        if final_code in {b.code for b in BUILTIN_PLAYBOOKS}:
            raise PlaybookValidationError(
                f"Không thể ghi đè kịch bản lõi '{final_code}'. Hãy đặt mã kịch bản mới (ví dụ CUSTOM-...)."
            )

        candidate = PlaybookEntry(
            code=final_code,
            title=clean_title,
            scam_category=cat,
            severity=sev,
            trigger_patterns=clean_triggers,
            context_patterns=clean_contexts,
            example_utterances=clean_examples,
            risk_explanation=clean_expl,
            counter_questions=clean_questions,
            source="custom",
            created_at=datetime.now(timezone.utc).isoformat(),
        )

        # Gate 4: Hard-Negative Regression Gate (Anti-Poisoning / Zero-FPR Shield)
        self._verify_hard_negative_gate(candidate)
        return candidate

    def _verify_hard_negative_gate(self, candidate: PlaybookEntry) -> None:
        """Ensure candidate playbook does NOT falsely trigger on any legitimate Hard-Negative sample."""
        cand_corpus = normalize_vietnamese_chat(self._playbook_corpus_text(candidate))
        cand_toks = _tokenize_for_rag(cand_corpus)
        trig_norm = [(normalize_vietnamese_chat(p), p) for p in candidate.trigger_patterns]
        ctx_norm = [(normalize_vietnamese_chat(p), p) for p in candidate.context_patterns]

        with self._lock:
            idf = dict(self._idf)

        tf_doc = Counter(cand_toks)
        doc_vec = {tok: (1.0 + math.log(cnt)) * idf.get(tok, 1.5) for tok, cnt in tf_doc.items()}
        doc_mag = math.sqrt(sum(v * v for v in doc_vec.values()))

        for sample_id, legit_text in HARD_NEGATIVE_GATE_SAMPLES:
            q_norm = normalize_vietnamese_chat(legit_text)
            q_toks = _tokenize_for_rag(q_norm)
            q_tf = Counter(q_toks)
            q_vec = {tok: (1.0 + math.log(cnt)) * idf.get(tok, 1.5) for tok, cnt in q_tf.items()}
            q_mag = math.sqrt(sum(v * v for v in q_vec.values()))
            match = self._score_single_playbook(
                candidate,
                q_norm,
                q_vec,
                q_mag,
                len(_TOKEN_RE.findall(q_norm)),
                trig_norm=trig_norm,
                ctx_norm=ctx_norm,
                doc_vec=doc_vec,
                doc_norm_mag=doc_mag,
            )
            if match is not None and (match.suggested_score >= 40 or len(match.trigger_hits) >= 1):
                hit_desc = ", ".join(match.trigger_hits) if match.trigger_hits else f"similarity={match.similarity:.2f}"
                raise PlaybookValidationError(
                    f"Kịch bản bị từ chối bởi bộ lọc chống báo nhầm: khớp nhầm với mẫu hợp pháp '{sample_id}' ({hit_desc}). "
                    "Hãy làm rõ cụm dấu hiệu lừa đảo đặc trưng hơn.",
                    code="HARD_NEGATIVE_REGRESSION",
                    status_code=422,
                )

    def _persist_custom_playbooks(self) -> None:
        custom_entries = [pb.to_public_dict() for pb in self._playbooks.values() if pb.source == "custom"]
        self._custom_path.parent.mkdir(parents=True, exist_ok=True)
        self._custom_path.write_text(
            json.dumps(custom_entries, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def train_playbook(
        self,
        *,
        code: str | None = None,
        title: str,
        scam_category: str,
        severity: str = "HIGH",
        trigger_patterns: list[str],
        context_patterns: list[str] | None = None,
        example_utterances: list[str] | None = None,
        risk_explanation: str,
        counter_questions: list[str] | None = None,
        persist: bool = True,
    ) -> PlaybookEntry:
        """Validate, sanitize, regression-check, and hot-activate a new scam playbook."""
        candidate = self._validate_candidate_playbook(
            code=code,
            title=title,
            scam_category=scam_category,
            severity=severity,
            trigger_patterns=trigger_patterns,
            context_patterns=context_patterns or [],
            example_utterances=example_utterances or [],
            risk_explanation=risk_explanation,
            counter_questions=counter_questions or [],
        )
        with self._lock:
            self._playbooks[candidate.code] = candidate
            self._rebuild_index()
            if persist:
                try:
                    self._persist_custom_playbooks()
                except Exception:
                    pass
        return candidate

    def delete_custom_playbook(self, code: str) -> bool:
        """Remove a custom-trained playbook (built-in core playbooks are protected)."""
        norm_code = (code or "").strip().upper()
        with self._lock:
            pb = self._playbooks.get(norm_code)
            if not pb or pb.source != "custom":
                return False
            del self._playbooks[norm_code]
            self._rebuild_index()
            try:
                self._persist_custom_playbooks()
            except Exception:
                pass
            return True

    def list_playbooks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [pb.to_public_dict() for pb in sorted(self._playbooks.values(), key=lambda x: (x.source != "builtin", x.code))]

    def stats(self) -> dict[str, int]:
        with self._lock:
            total = len(self._playbooks)
            custom = sum(1 for pb in self._playbooks.values() if pb.source == "custom")
            db_cnt = sum(1 for pb in self._playbooks.values() if pb.source == "database")
            return {
                "total_playbooks": total,
                "builtin_playbooks": total - custom - db_cnt,
                "custom_playbooks": custom,
                "database_playbooks": db_cnt,
                "feedback_pending": len(self._feedback_items),
            }

    # ------------------------------------------------------------------
    # Human-in-the-Loop Feedback Queue (PII-Masked, Never Blindly Auto-Activated)
    # ------------------------------------------------------------------

    def record_feedback(
        self,
        *,
        feedback_type: str,
        messages: list[str],
        expected_verdict: str,
        suggested_category: str | None = None,
        note: str = "",
        thread_id: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        fb_type = feedback_type.strip().lower()
        if fb_type not in ("missed_scam", "false_positive", "confirmed_scam"):
            raise PlaybookValidationError("`feedback_type` phải là missed_scam, false_positive hoặc confirmed_scam.")
        exp = expected_verdict.strip().upper()
        if exp not in ("SAFE", "WARNING", "DANGER"):
            raise PlaybookValidationError("`expected_verdict` phải là SAFE, WARNING hoặc DANGER.")

        masked_msgs = [strip_xml_tags(mask_pii_text(str(m))).strip()[:1000] for m in messages if str(m).strip()][:30]
        if not masked_msgs:
            raise PlaybookValidationError("Cần ít nhất 1 tin nhắn để ghi nhận phản hồi.")

        safe_note = strip_xml_tags(mask_pii_text(note)).strip()[:400]
        cat = (suggested_category or "").strip().upper()
        if cat and cat not in SCAM_CATEGORY_META:
            cat = ""

        record = {
            "id": str(uuid.uuid4()),
            "feedback_type": fb_type,
            "expected_verdict": exp,
            "suggested_category": cat or None,
            "masked_messages": masked_msgs,
            "note": safe_note,
            "thread_id": thread_id,
            "status": "pending_review",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self._feedback_items.append(record)
            self._feedback_items = self._feedback_items[-500:]
            if persist:
                try:
                    self._feedback_path.parent.mkdir(parents=True, exist_ok=True)
                    self._feedback_path.write_text(
                        json.dumps(self._feedback_items, ensure_ascii=False, indent=2),
                        encoding="utf-8",
                    )
                except Exception:
                    pass
        return record

    def list_feedback(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(reversed(self._feedback_items[-max(1, min(limit, 200)) :]))


# Global singleton used across Backend API, Behavioral+FSM Pipeline, Telegram Bot & Companion
playbook_rag_engine = PlaybookRAGEngine()
