"""Security package exporting all MentorShield defensive guards, auth, audit, and middleware."""

from app.security.audit import AuditEventType, SecurityAuditLogger, audit_logger, log_security_event
from app.security.auth import (
    create_access_token,
    decode_access_token,
    hash_ip,
    hash_password,
    verify_password,
)
from app.security.injection_guard import (
    CrossCheckResult,
    detect_injection_phrases,
    enforce_independent_crosscheck,
    has_llm_contradiction,
    wrap_untrusted_chat,
)
from app.security.pii_masker import MaskResult, mask_pii, mask_pii_text
from app.security.ssrf_guard import SSRFBlockedError, validate_public_url
from app.security.zip_guard import (
    MAX_ARCHIVE_ENTRIES,
    MAX_COMPRESSION_RATIO,
    MAX_UNCOMPRESSED_BYTES,
    MAX_UPLOAD_BYTES,
    SafeZipEntry,
    ZipSecurityError,
    safe_read_zip_bytes,
)

__all__ = [
    "AuditEventType",
    "CrossCheckResult",
    "MAX_ARCHIVE_ENTRIES",
    "MAX_COMPRESSION_RATIO",
    "MAX_UNCOMPRESSED_BYTES",
    "MAX_UPLOAD_BYTES",
    "MaskResult",
    "SSRFBlockedError",
    "SafeZipEntry",
    "SecurityAuditLogger",
    "ZipSecurityError",
    "audit_logger",
    "create_access_token",
    "decode_access_token",
    "detect_injection_phrases",
    "enforce_independent_crosscheck",
    "has_llm_contradiction",
    "hash_ip",
    "hash_password",
    "log_security_event",
    "mask_pii",
    "mask_pii_text",
    "safe_read_zip_bytes",
    "validate_public_url",
    "verify_password",
    "wrap_untrusted_chat",
]
