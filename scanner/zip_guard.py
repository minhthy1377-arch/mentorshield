"""
Safe in-memory ZIP archive inspector with Zip Bomb, Zip Slip, Symlink,
and disguised executable (double-extension) protections.
Strictly static, Zero-Retention (RAM-only, never writes extracted files to disk).
"""

from __future__ import annotations

import io
import os
import posixpath
import re
import stat
import zipfile
from dataclasses import dataclass, field

from .models import Finding, SecurityEvent

MAX_ARCHIVE_BYTES = 10 * 1024 * 1024        # 10 MB upload limit
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024   # 25 MB cumulative virtual limit
MAX_ENTRIES = 100                           # Max files inside archive
READ_CHUNK_SIZE = 64 * 1024                 # 64 KB streaming chunks

DANGEROUS_SINGLE_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe",
    ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".msi", ".dll", ".pif",
}

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|jpeg|png|zip|rar)\."
    r"(exe|scr|bat|cmd|vbs|ps1|js|hta|lnk|msi|pif)$",
    re.IGNORECASE,
)


@dataclass(slots=True)
class ExtractedEntry:
    path: str
    content: bytes


@dataclass(slots=True)
class ZipGuardOutput:
    entries: list[ExtractedEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    security_events: list[SecurityEvent] = field(default_factory=list)
    aborted: bool = False


def has_dangerous_filename(filename: str) -> tuple[bool, str | None]:
    """Check for double extensions (e.g. huongdan.pdf.exe) or risky Windows droppers."""
    base = posixpath.basename(filename.replace("\\", "/")).strip()
    if not base:
        return False, None
    if DOUBLE_EXT_RE.search(base):
        return True, "DOUBLE_EXTENSION"
    _, ext = os.path.splitext(base.lower())
    if ext in DANGEROUS_SINGLE_EXTS:
        return True, f"DANGEROUS_EXT:{ext}"
    return False, None


def _is_unsafe_archive_path(member_name: str) -> str | None:
    """Detect Zip Slip / path traversal / absolute paths / null bytes."""
    if "\x00" in member_name:
        return "null byte in archive entry path"
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return f"absolute path entry '{member_name}'"
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        return f"path traversal '..' in '{member_name}'"
    return None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def safe_inspect_zip(raw_bytes: bytes, filename: str = "upload.zip") -> ZipGuardOutput:
    """
    Validate and read entries of a ZIP archive strictly in RAM.
    Enforces size, entry count, streamed decompression cap, Zip Slip, and symlink bans.
    """
    out = ZipGuardOutput()

    if len(raw_bytes) > MAX_ARCHIVE_BYTES:
        out.aborted = True
        out.security_events.append(
            SecurityEvent(
                event_type="ZIP_BOMB",
                details={
                    "filename": filename,
                    "reason": "archive_exceeds_10mb",
                    "size_bytes": len(raw_bytes),
                },
            )
        )
        out.findings.append(
            Finding(
                rule_id="ZIP-SIZE-LIMIT",
                severity="CRITICAL",
                title="File nén vượt quá giới hạn an toàn 10MB",
                description="File tải lên vượt ngưỡng 10MB cho phép nên bị từ chối xử lý.",
                file_path=filename,
            )
        )
        return out

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r")
    except zipfile.BadZipFile:
        out.aborted = True
        out.security_events.append(
            SecurityEvent(
                event_type="INVALID_ARTIFACT",
                details={"filename": filename, "reason": "corrupted_or_fake_zip"},
            )
        )
        out.findings.append(
            Finding(
                rule_id="ZIP-INVALID",
                severity="HIGH",
                title="File ZIP không hợp lệ hoặc bị hỏng cấu trúc",
                description="Tập tin có đuôi .zip/.apk nhưng không đúng định dạng nén chuẩn.",
                file_path=filename,
            )
        )
        return out

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            out.aborted = True
            out.security_events.append(
                SecurityEvent(
                    event_type="ZIP_BOMB",
                    details={
                        "filename": filename,
                        "reason": "too_many_entries",
                        "entry_count": len(infos),
                        "limit": MAX_ENTRIES,
                    },
                )
            )
            out.findings.append(
                Finding(
                    rule_id="ZIP-BOMB-ENTRIES",
                    severity="CRITICAL",
                    title="Phát hiện nghi vấn Zip Bomb (quá nhiều file con)",
                    description=f"Archive chứa {len(infos)} entries, vượt giới hạn {MAX_ENTRIES} entries.",
                    file_path=filename,
                )
            )
            return out

        declared_total = sum(max(0, i.file_size) for i in infos)
        if declared_total > MAX_UNCOMPRESSED_BYTES:
            out.aborted = True
            out.security_events.append(
                SecurityEvent(
                    event_type="ZIP_BOMB",
                    details={
                        "filename": filename,
                        "reason": "declared_uncompressed_exceeds_25mb",
                        "declared_bytes": declared_total,
                    },
                )
            )
            out.findings.append(
                Finding(
                    rule_id="ZIP-BOMB-DECLARED",
                    severity="CRITICAL",
                    title="Phát hiện Zip Bomb (dung lượng giải nén vượt 25MB)",
                    description="Tổng dung lượng khai báo sau giải nén vượt quá 25MB.",
                    file_path=filename,
                )
            )
            return out

        cumulative_bytes = 0
        for info in infos:
            unsafe_reason = _is_unsafe_archive_path(info.filename)
            if unsafe_reason:
                out.aborted = True
                out.security_events.append(
                    SecurityEvent(
                        event_type="ZIP_SLIP",
                        details={
                            "filename": filename,
                            "entry": info.filename,
                            "reason": unsafe_reason,
                        },
                    )
                )
                out.findings.append(
                    Finding(
                        rule_id="ZIP-SLIP",
                        severity="CRITICAL",
                        title="Phát hiện tấn công Zip Slip (Path Traversal)",
                        description=f"Entry '{info.filename}' chứa đường dẫn thoát thư mục ({unsafe_reason}).",
                        file_path=info.filename,
                    )
                )
                return out

            if _is_symlink(info):
                out.aborted = True
                out.security_events.append(
                    SecurityEvent(
                        event_type="ZIP_SLIP",
                        details={
                            "filename": filename,
                            "entry": info.filename,
                            "reason": "symlink_entry_blocked",
                        },
                    )
                )
                out.findings.append(
                    Finding(
                        rule_id="ZIP-SYMLINK",
                        severity="CRITICAL",
                        title="Chặn symlink nguy hiểm bên trong file nén",
                        description=f"Entry '{info.filename}' là symbolic link nên bị chặn.",
                        file_path=info.filename,
                    )
                )
                return out

            if info.is_dir():
                continue

            bad_name, kind = has_dangerous_filename(info.filename)
            if bad_name:
                out.findings.append(
                    Finding(
                        rule_id="DISGUISED-EXECUTABLE",
                        severity="CRITICAL",
                        title="Phát hiện file thực thi hoặc file ngụy trang đuôi kép",
                        description=(
                            f"File '{info.filename}' có dấu hiệu ngụy trang ({kind}), "
                            "thường dùng để lừa sinh viên mở nhầm mã độc."
                        ),
                        file_path=info.filename,
                        evidence=info.filename,
                        mitigation="Tuyệt đối không mở hoặc chạy file thực thi gửi qua chat.",
                    )
                )

            # Stream-read so spoofed ZipInfo.file_size headers cannot bypass 25MB cap
            chunks: list[bytes] = []
            try:
                with zf.open(info, mode="r") as member_stream:
                    while True:
                        chunk = member_stream.read(READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        cumulative_bytes += len(chunk)
                        if cumulative_bytes > MAX_UNCOMPRESSED_BYTES:
                            out.aborted = True
                            out.security_events.append(
                                SecurityEvent(
                                    event_type="ZIP_BOMB",
                                    details={
                                        "filename": filename,
                                        "entry": info.filename,
                                        "reason": "streamed_bytes_exceeded_25mb",
                                        "streamed_bytes": cumulative_bytes,
                                    },
                                )
                            )
                            out.findings.append(
                                Finding(
                                    rule_id="ZIP-BOMB-STREAM",
                                    severity="CRITICAL",
                                    title="Phát hiện Zip Bomb khi đọc luồng giải nén",
                                    description="Dung lượng giải nén thực tế vượt ngưỡng 25MB (nghi ngờ giả mạo header).",
                                    file_path=info.filename,
                                )
                            )
                            return out
                        chunks.append(chunk)
            except RuntimeError as exc:
                # Encrypted zip entry or unsupported compression
                out.findings.append(
                    Finding(
                        rule_id="ZIP-ENCRYPTED-OR-UNREADABLE",
                        severity="MEDIUM",
                        title="Entry trong ZIP bị mã hóa mật khẩu hoặc không đọc được",
                        description=f"Không thể kiểm tra tĩnh '{info.filename}': {exc}",
                        file_path=info.filename,
                        mitigation="Cảnh giác với file ZIP đặt mật khẩu gửi qua chat nhằm né phần mềm diệt virus.",
                    )
                )
                continue

            out.entries.append(ExtractedEntry(path=info.filename, content=b"".join(chunks)))

    return out
