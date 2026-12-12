"""FastAPI Security Dependencies: JWT Bearer (with Guest Mode) & Zero-Retention Image Magic-Bytes Guard."""

from __future__ import annotations

from typing import Any

from app.security.audit import audit_logger
from app.security.auth import decode_access_token

try:
    from fastapi import Depends, HTTPException, Request, UploadFile, status
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    _bearer_optional = HTTPBearer(auto_error=False)
except ImportError:  # pragma: no cover
    Depends = None  # type: ignore[assignment]
    HTTPException = None  # type: ignore[assignment]
    Request = Any  # type: ignore[assignment,misc]
    UploadFile = Any  # type: ignore[assignment,misc]
    status = None  # type: ignore[assignment]
    HTTPAuthorizationCredentials = Any  # type: ignore[assignment,misc]
    _bearer_optional = None

ALLOWED_IMAGE_MIMES: frozenset[str] = frozenset({"image/png", "image/jpeg"})
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB per screenshot
MAX_SCREENSHOT_COUNT = 3

# Magic byte signatures to block Content-Type spoofing (e.g. .exe/.php/.html renamed to .png)
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"


def detect_image_magic(raw: bytes) -> str | None:
    """Detect actual image MIME from leading magic bytes, or None if not valid PNG/JPEG."""
    if not raw:
        return None
    if raw.startswith(_PNG_MAGIC):
        return "image/png"
    if raw.startswith(_JPEG_MAGIC):
        return "image/jpeg"
    return None


def is_valid_image_magic(raw: bytes, content_type: str | None) -> bool:
    """Return True iff magic bytes match the declared allowed MIME type (PNG or JPEG)."""
    if content_type not in ALLOWED_IMAGE_MIMES:
        return False
    return detect_image_magic(raw) == content_type


def validate_image_bytes(
    raw: bytes,
    content_type: str | None,
    filename: str = "screenshot",
) -> tuple[bytes, str]:
    """Validate raw image bytes against MIME, size (<= 5MB), and Magic Bytes rules."""
    if content_type not in ALLOWED_IMAGE_MIMES:
        raise ValueError(
            f"Unsupported image MIME type {content_type!r}. Only image/png and image/jpeg are allowed."
        )
    if not raw:
        raise ValueError(f"Empty image file: {filename!r}")
    if len(raw) > MAX_IMAGE_BYTES:
        raise OverflowError(
            f"Image {filename!r} exceeds maximum allowed size of {MAX_IMAGE_BYTES} bytes (5MB)."
        )
    if not is_valid_image_magic(raw, content_type):
        raise ValueError(
            f"Spoofed or corrupted image detected (Magic Bytes mismatch): {filename!r}"
        )
    return raw, content_type


async def validate_screenshot_uploads(
    files: list[UploadFile],
    request: Request | None = None,
) -> list[tuple[bytes, str]]:
    """Strictly validate 1-3 mobile chat screenshots strictly in RAM (Zero-Retention).

    Enforces:
    - Count: 1..3 files
    - MIME: image/png or image/jpeg only (blocks SVG/HTML/GIF/executables)
    - Size: 1 byte .. 5MB per file (bounded read prevents RAM DoS)
    - Magic Bytes: actual file signature must match declared MIME type
    """
    client_ip = request.client.host if (request and request.client) else "unknown"

    if not files or len(files) > MAX_SCREENSHOT_COUNT:
        audit_logger.record(
            "INVALID_UPLOAD_BLOCKED",
            client_ip=client_ip,
            details={"reason": "invalid_screenshot_count", "count": len(files) if files else 0},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Only 1 to {MAX_SCREENSHOT_COUNT} screenshots are allowed per request.",
        )

    payloads: list[tuple[bytes, str]] = []
    for f in files:
        fname = f.filename or "upload"
        if f.content_type not in ALLOWED_IMAGE_MIMES:
            audit_logger.record(
                "INVALID_UPLOAD_BLOCKED",
                client_ip=client_ip,
                details={
                    "reason": "unsupported_mime",
                    "filename": fname,
                    "content_type": f.content_type or "none",
                },
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported screenshot format {f.content_type!r}. Only PNG and JPEG are allowed.",
            )

        # Bounded read to prevent OOM on oversized spoofed uploads
        raw = await f.read(MAX_IMAGE_BYTES + 1)
        if len(raw) == 0:
            audit_logger.record(
                "INVALID_UPLOAD_BLOCKED",
                client_ip=client_ip,
                details={"reason": "empty_image", "filename": fname},
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Uploaded screenshot is empty: {fname}",
            )
        if len(raw) > MAX_IMAGE_BYTES:
            audit_logger.record(
                "INVALID_UPLOAD_BLOCKED",
                client_ip=client_ip,
                details={"reason": "image_too_large", "filename": fname, "size_bytes": len(raw)},
            )
            raise HTTPException(
                status_code=getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413),
                detail=f"Screenshot {fname!r} exceeds the 5MB per-image limit.",
            )
        if not is_valid_image_magic(raw, f.content_type):
            audit_logger.record(
                "INVALID_UPLOAD_BLOCKED",
                client_ip=client_ip,
                details={
                    "reason": "magic_bytes_mismatch",
                    "filename": fname,
                    "content_type": f.content_type,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid or spoofed image file (Magic Bytes mismatch): {fname}",
            )
        payloads.append((raw, f.content_type))

    return payloads


def get_optional_user_claims(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer_optional) if Depends else None,
) -> dict[str, Any] | None:
    """Support Guest Mode: return JWT claims if Bearer token is valid, None if omitted, 401 if invalid."""
    if not creds:
        return None
    claims = decode_access_token(creds.credentials)
    if not claims:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return claims


def require_user_claims(
    claims: dict[str, Any] | None = Depends(get_optional_user_claims) if Depends else None,
) -> dict[str, Any]:
    """Require an authenticated Bearer token."""
    if not claims:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required (Bearer token).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return claims
