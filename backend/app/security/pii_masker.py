"""PII Masker for Vietnamese student protection before DB storage or buddy alerts."""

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


# Order matters: more specific labeled patterns first, generic numbers later.
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "otp",
        re.compile(
            r"(?i)\b((?:ma\s*xac\s*thuc|ma\s*otp|otp|verification\s*code)\s*[:=\-]?\s*)(\d{4,8})\b"
        ),
        r"\1[OTP_MASKED]",
    ),
    (
        "cccd",
        re.compile(
            r"(?i)\b((?:cccd|cmnd|can\s*cuoc)\s*[:=\-]?\s*)(\d{9}|\d{12})\b"
        ),
        r"\1[CCCD_MASKED]",
    ),
    (
        "mssv",
        re.compile(r"(?i)\b((?:mssv|ma\s*sv)\s*[:=\-]?\s*)([A-Z0-9]{6,12})\b"),
        r"\1[MSSV_MASKED]",
    ),
    (
        "card_number",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[CARD_OR_ACCOUNT_MASKED]",
    ),
    (
        "phone_vn",
        re.compile(r"(?<!\d)(?:\+?84|0)(?:3|5|7|8|9)\d{8}(?!\d)"),
        "[PHONE_MASKED]",
    ),
    (
        "cccd_bare",
        re.compile(r"(?<!\d)\d{12}(?!\d)"),
        "[CCCD_MASKED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_MASKED]",
    ),
]


def mask_pii(text: str) -> MaskResult:
    """Mask sensitive PII (CCCD, phone, card/bank number, OTP, MSSV, email)."""
    if not text:
        return MaskResult(masked_text="", redactions={})

    masked = text
    redactions: dict[str, int] = {}

    for label, pattern, replacement in _PATTERNS:
        masked, count = pattern.subn(replacement, masked)
        if count > 0:
            redactions[label] = redactions.get(label, 0) + count

    return MaskResult(masked_text=masked, redactions=redactions)
