"""PII Masker for Vietnamese student protection before DB storage or Telegram/Buddy alerts.

Redacts:
- OTP / verification codes (accented & unaccented Vietnamese + English)
- CCCD / CMND (9 or 12 digits, plain or grouped with spaces/dots/dashes)
- Vietnamese mobile phone numbers (+84 / 0, including dots/dashes/spaces)
- Bank account numbers (STK) & payment card numbers (9-19 digits labeled, 13-19 unlabeled)
- Student IDs (MSSV / Ma SV)
- Email addresses (including .edu.vn)
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class MaskResult:
    masked_text: str
    redactions: dict[str, int]

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions.values())


# Order matters: labeled/specific patterns first, bare 12-digit CCCD before 10-digit phone.
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "otp",
        re.compile(
            r"(?i)\b((?:m[aã]\s*x[aá]c\s*(?:th[uự]c|nh[aậ]n)|m[aã]\s*otp|otp|verification\s*code)"
            r"\s*(?:[:=\-]|l[aà])*\s*)(\d{4,8})\b"
        ),
        r"\1[OTP_MASKED]",
    ),
    (
        "cccd",
        re.compile(
            r"(?i)\b((?:cccd|cmnd|căn\s*cước(?:\s*công\s*dân)?|can\s*cuoc(?:\s*cong\s*dan)?)"
            r"\s*(?:(?:c[uủ]a\s+)?(?:em|anh|ch[iị]|m[iì]nh|t[oô]i)\s+)?"
            r"(?:[:=\-]|l[aà])*\s*)(?:(?:\d[\s.\-]?){11}\d|(?:\d[\s.\-]?){8}\d)(?!\d)"
        ),
        r"\1[CCCD_MASKED]",
    ),
    (
        "bank_account",
        re.compile(
            r"(?i)\b((?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản\s*ngân\s*hàng|"
            r"tai\s*khoan\s*ngan\s*hang|số\s*thẻ|so\s*the)"
            r"\s*(?:(?:c[uủ]a\s+)?(?:em|anh|ch[iị]|m[iì]nh|t[oô]i)\s+)?"
            r"(?:[:=\-]|l[aà])*\s*)(?:\d[\s.\-]?){8,18}\d(?!\d)"
        ),
        r"\1[CARD_OR_ACCOUNT_MASKED]",
    ),
    (
        "mssv",
        re.compile(
            r"(?i)\b((?:mssv|mã\s*(?:số\s*)?sinh\s*viên|ma\s*(?:so\s*)?sinh\s*vien|"
            r"mã\s*sv|ma\s*sv)"
            r"\s*(?:(?:c[uủ]a\s+)?(?:em|anh|ch[iị]|m[iì]nh|t[oô]i)\s+)?"
            r"(?:[:=\-]|l[aà])*\s*)([A-Z0-9]{6,12})\b"
        ),
        r"\1[MSSV_MASKED]",
    ),
    (
        "card_number",
        re.compile(r"(?<!\d)(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{1,7}|\d{13,19})(?!\d)"),
        "[CARD_OR_ACCOUNT_MASKED]",
    ),
    (
        "cccd_bare",
        re.compile(
            r"(?<!\d)(?:\d{12}|0\d{2}[\s.\-]\d{3}[\s.\-]\d{3}[\s.\-]\d{3})(?!\d)"
        ),
        "[CCCD_MASKED]",
    ),
    (
        "phone_vn",
        re.compile(
            r"(?<!\d)(?:\(?[+]?84\)?[\s.\-]?|0)(?:3|5|7|8|9)(?:[\s.\-]?\d){8}(?!\d)"
        ),
        "[PHONE_MASKED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_MASKED]",
    ),
]


def mask_pii(text: str) -> MaskResult:
    """Mask sensitive PII (CCCD, VN phone, card/bank number, OTP, MSSV, email)."""
    if not text:
        return MaskResult(masked_text="", redactions={})

    masked = text
    redactions: dict[str, int] = {}

    for label, pattern, replacement in _PATTERNS:
        masked, count = pattern.subn(replacement, masked)
        if count > 0:
            redactions[label] = redactions.get(label, 0) + count

    return MaskResult(masked_text=masked, redactions=redactions)


def mask_pii_text(text: str) -> str:
    """Convenience helper returning only the masked string."""
    return mask_pii(text).masked_text
