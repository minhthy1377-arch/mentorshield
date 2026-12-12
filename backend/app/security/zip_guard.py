"""In-memory ZIP/APK guard against Zip Bombs, Zip Slip, and Symlinks."""

from __future__ import annotations

import io
import posixpath
import stat
import zipfile
from dataclasses import dataclass

MAX_UPLOAD_BYTES = 10 * 1024 * 1024          # 10 MB compressed upload limit
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024    # 25 MB total extracted budget
MAX_ARCHIVE_ENTRIES = 100                    # Max files inside archive
MAX_COMPRESSION_RATIO = 100.0                # Flag extreme compression ratio when > 1 MB


class ZipSecurityError(Exception):
    """Raised when an archive violates Zip Bomb or Zip Slip boundaries."""

    def __init__(self, event_type: str, detail: str) -> None:
        super().__init__(detail)
        self.event_type = event_type  # "ZIP_BOMB" | "ZIP_SLIP" | "INVALID_ARCHIVE"
        self.detail = detail


@dataclass(frozen=True)
class SafeZipEntry:
    filename: str
    content: bytes


def _is_unsafe_path(name: str) -> bool:
    if not name or "\x00" in name:
        return True
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        return True
    clean = posixpath.normpath(normalized)
    return clean.startswith("..") or clean.startswith("/")


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def safe_read_zip_bytes(
    raw_bytes: bytes,
    *,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
) -> list[SafeZipEntry]:
    """Read archive entries safely into RAM without touching disk.

    Enforces size, entry count, compression ratio, path traversal, and symlink checks.
    """
    if len(raw_bytes) > max_upload_bytes:
        raise ZipSecurityError(
            "ZIP_BOMB",
            f"Archive exceeds max upload limit ({len(raw_bytes)} > {max_upload_bytes} bytes).",
        )

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ZipSecurityError("INVALID_ARCHIVE", f"Invalid ZIP archive: {exc}") from exc

    entries: list[SafeZipEntry] = []
    declared_total = 0
    actual_total = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ZipSecurityError(
                "ZIP_BOMB",
                f"Archive contains too many entries ({len(infos)} > {max_entries}).",
            )

        for info in infos:
            if _is_unsafe_path(info.filename):
                raise ZipSecurityError(
                    "ZIP_SLIP",
                    f"Blocked path traversal entry: {info.filename!r}",
                )
            if _is_symlink(info):
                raise ZipSecurityError(
                    "ZIP_SLIP",
                    f"Blocked symlink entry inside archive: {info.filename!r}",
                )
            if info.is_dir():
                continue

            declared_total += info.file_size
            if declared_total > max_uncompressed_bytes:
                raise ZipSecurityError(
                    "ZIP_BOMB",
                    f"Declared uncompressed size exceeds {max_uncompressed_bytes} bytes.",
                )

            if info.compress_size > 0 and info.file_size > 1024 * 1024:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_COMPRESSION_RATIO:
                    raise ZipSecurityError(
                        "ZIP_BOMB",
                        f"Suspicious compression ratio ({ratio:.1f}x) on {info.filename!r}.",
                    )

            # Stream read with hard byte budget to defeat spoofed ZipInfo headers.
            remaining = max_uncompressed_bytes - actual_total
            with zf.open(info, mode="r") as member:
                chunk = member.read(remaining + 1)

            if len(chunk) > remaining:
                raise ZipSecurityError(
                    "ZIP_BOMB",
                    f"Actual uncompressed payload exceeded {max_uncompressed_bytes} bytes.",
                )

            actual_total += len(chunk)
            entries.append(SafeZipEntry(filename=info.filename, content=chunk))

    return entries
