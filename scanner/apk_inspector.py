"""
Pure-Python AndroidManifest.xml inspector for .apk uploads.
Supports BOTH:
  1. Android Binary XML (AXML / ResXMLTree) found in real compiled .apk files
  2. Plain-text XML (for readable test fixtures)
Zero external C/Java dependencies; operates strictly in RAM via zip_guard.
"""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .models import Finding

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
FLAG_UTF8 = 0x00000100

DANGEROUS_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.READ_SMS": (
        "HIGH",
        "Đọc tin nhắn SMS (có thể đánh cắp mã OTP ngân hàng / ví điện tử)",
    ),
    "android.permission.RECEIVE_SMS": (
        "HIGH",
        "Chặn và đọc ngầm tin nhắn SMS đến theo thời gian thực",
    ),
    "android.permission.SEND_SMS": (
        "HIGH",
        "Tự động gửi tin nhắn SMS phát tán hoặc đăng ký dịch vụ mất phí",
    ),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "CRITICAL",
        "Quyền Trợ năng (Accessibility) - có thể đọc màn hình và tự thao tác chuyển tiền trên app ngân hàng",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "HIGH",
        "Vẽ lớp phủ đè lên ứng dụng khác (thường dùng tạo màn hình đăng nhập ngân hàng giả)",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "HIGH",
        "Tự tải và yêu cầu cài đặt thêm file APK độc hại khác",
    ),
    "android.permission.READ_CALL_LOG": (
        "MEDIUM",
        "Đọc lịch sử cuộc gọi của nạn nhân",
    ),
    "android.permission.RECORD_AUDIO": (
        "MEDIUM",
        "Ghi âm micro ngầm",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "LOW",
        "Quét danh sách toàn bộ ứng dụng cài trên máy (tìm app ngân hàng/ví)",
    ),
}

PERM_RE = re.compile(r"android\.permission\.[A-Z0-9_]+")


@dataclass(slots=True)
class ApkInspectionResult:
    has_manifest: bool
    format_detected: str  # axml, plain_xml, unknown
    permissions: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _read_u16_len_utf8(buf: bytes, offset: int) -> tuple[int, int]:
    """Decode length prefix in UTF-8 AXML string pool (1 or 2 bytes)."""
    if offset >= len(buf):
        return 0, offset
    first = buf[offset]
    if first & 0x80:
        if offset + 1 >= len(buf):
            return 0, offset + 1
        second = buf[offset + 1]
        return ((first & 0x7F) << 8) | second, offset + 2
    return first, offset + 1


def _read_u16_len_utf16(buf: bytes, offset: int) -> tuple[int, int]:
    """Decode length prefix in UTF-16LE AXML string pool (2 or 4 bytes)."""
    if offset + 2 > len(buf):
        return 0, offset
    first = struct.unpack_from("<H", buf, offset)[0]
    if first & 0x8000:
        if offset + 4 > len(buf):
            return 0, offset + 2
        second = struct.unpack_from("<H", buf, offset + 2)[0]
        return ((first & 0x7FFF) << 16) | second, offset + 4
    return first, offset + 2


def parse_axml_strings(data: bytes) -> list[str]:
    """
    Parse the ResStringPool chunk from Android Binary XML (AXML).
    Returns all strings stored in the manifest string pool.
    """
    if len(data) < 8:
        return []

    chunk_type, header_size, _ = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_XML_TYPE:
        return []

    pos = header_size
    while pos + 8 <= len(data):
        c_type, c_header_size, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > len(data):
            break

        if c_type == RES_STRING_POOL_TYPE and pos + 28 <= len(data):
            string_count, _style_count, flags, strings_start, _styles_start = (
                struct.unpack_from("<IIIII", data, pos + 8)
            )
            is_utf8 = bool(flags & FLAG_UTF8)
            offsets_base = pos + c_header_size
            strings_base = pos + strings_start

            strings: list[str] = []
            for idx in range(string_count):
                off_pos = offsets_base + idx * 4
                if off_pos + 4 > pos + c_size:
                    break
                rel_off = struct.unpack_from("<I", data, off_pos)[0]
                str_pos = strings_base + rel_off
                if str_pos >= pos + c_size:
                    continue

                if is_utf8:
                    _, str_pos = _read_u16_len_utf8(data, str_pos)  # utf16 len
                    byte_len, str_pos = _read_u16_len_utf8(data, str_pos)
                    raw = data[str_pos : min(str_pos + byte_len, pos + c_size)]
                    strings.append(raw.decode("utf-8", errors="replace"))
                else:
                    char_len, str_pos = _read_u16_len_utf16(data, str_pos)
                    byte_len = char_len * 2
                    raw = data[str_pos : min(str_pos + byte_len, pos + c_size)]
                    strings.append(raw.decode("utf-16le", errors="replace"))
            return strings

        pos += c_size

    return []


def extract_permissions_from_manifest(manifest_bytes: bytes) -> tuple[str, list[str]]:
    """Extract unique Android permissions from either Binary AXML or Plain XML."""
    stripped = manifest_bytes.lstrip()
    if stripped.startswith(b"<"):
        perms: list[str] = []
        try:
            root = ET.fromstring(manifest_bytes.decode("utf-8", errors="replace"))
            for elem in root.iter():
                for val in elem.attrib.values():
                    if "android.permission." in val:
                        perms.extend(PERM_RE.findall(val))
        except ET.ParseError:
            text = manifest_bytes.decode("utf-8", errors="replace")
            perms.extend(PERM_RE.findall(text))
        return "plain_xml", sorted(set(perms))

    axml_strings = parse_axml_strings(manifest_bytes)
    if axml_strings:
        perms = [s for s in axml_strings if PERM_RE.fullmatch(s.strip())]
        # Also catch any embedded permission substrings
        for s in axml_strings:
            perms.extend(PERM_RE.findall(s))
        return "axml", sorted(set(perms))

    # Last-resort ASCII/UTF-16 regex fallback
    text_utf8 = manifest_bytes.decode("utf-8", errors="ignore")
    text_utf16 = manifest_bytes.decode("utf-16le", errors="ignore")
    found = set(PERM_RE.findall(text_utf8) + PERM_RE.findall(text_utf16))
    return ("unknown", sorted(found))


def inspect_apk_manifest(manifest_bytes: bytes, manifest_path: str = "AndroidManifest.xml") -> ApkInspectionResult:
    """Analyze extracted AndroidManifest.xml bytes and flag spyware permission combos."""
    fmt, perms = extract_permissions_from_manifest(manifest_bytes)
    result = ApkInspectionResult(
        has_manifest=True,
        format_detected=fmt,
        permissions=perms,
    )

    for perm in perms:
        if perm in DANGEROUS_PERMISSIONS:
            sev, desc = DANGEROUS_PERMISSIONS[perm]
            result.findings.append(
                Finding(
                    rule_id=f"APK-PERM-{perm.split('.')[-1]}",
                    severity=sev,  # type: ignore[arg-type]
                    title=f"APK xin quyền nhạy cảm: {perm}",
                    description=desc,
                    file_path=manifest_path,
                    evidence=perm,
                    mitigation="Không cài file .apk gửi ngoài Google Play nếu yêu cầu quyền SMS hoặc Trợ năng.",
                )
            )

    perm_set = set(perms)
    has_sms = bool(perm_set & {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"})
    has_a11y = "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_set
    has_overlay = "android.permission.SYSTEM_ALERT_WINDOW" in perm_set

    if has_sms and (has_a11y or has_overlay):
        result.findings.append(
            Finding(
                rule_id="APK-SPYWARE-COMBO",
                severity="CRITICAL",
                title="Tổ hợp quyền gián điệp đánh cắp OTP & chiếm quyền ngân hàng",
                description=(
                    "APK kết hợp quyền đọc SMS OTP cùng quyền Trợ năng (Accessibility) "
                    "hoặc lớp phủ màn hình — dấu hiệu đặc trưng của mã độc tài chính trên Android."
                ),
                file_path=manifest_path,
                evidence=", ".join(sorted(perm_set & set(DANGEROUS_PERMISSIONS))),
                mitigation="Xóa ngay file APK và không cấp quyền Trợ năng / Cài đặt ứng dụng không rõ nguồn gốc.",
            )
        )

    return result
