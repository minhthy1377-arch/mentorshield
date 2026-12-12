"""Authentication utilities: bcrypt password hashing, JWT Bearer tokens (HS256), and IP hashing.

Supports both authenticated users and Guest Mode seamlessly.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import settings

try:
    import bcrypt as _bcrypt
except ImportError:  # pragma: no cover
    _bcrypt = None

try:
    import jwt as _pyjwt
except ImportError:  # pragma: no cover
    _pyjwt = None


def hash_password(plain_password: str) -> str:
    """Hash password with bcrypt (preferred) or random-salted PBKDF2-HMAC-SHA256 fallback."""
    if not plain_password:
        raise ValueError("Password cannot be empty.")
    if _bcrypt is not None:
        return _bcrypt.hashpw(plain_password.encode("utf-8"), _bcrypt.gensalt()).decode("utf-8")

    # Cryptographically sound random-salt fallback if bcrypt is unavailable
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256${salt.hex()}${dk.hex()}"


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Constant-time password verification supporting bcrypt and PBKDF2 fallback hashes."""
    if not plain_password or not password_hash:
        return False

    if password_hash.startswith("pbkdf2_sha256$"):
        parts = password_hash.split("$")
        if len(parts) != 3:
            return False
        _, salt_hex, expected_hex = parts
        try:
            salt = bytes.fromhex(salt_hex)
        except ValueError:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 200_000).hex()
        return hmac.compare_digest(actual, expected_hex)

    if _bcrypt is not None:
        try:
            return bool(_bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8")))
        except ValueError:
            return False
    return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(
    user_id: str,
    email: str,
    *,
    expires_minutes: int | None = None,
) -> str:
    """Issue a signed HS256 JWT access token with standard iat/exp claims."""
    now = datetime.now(timezone.utc)
    ttl = expires_minutes if expires_minutes is not None else settings.jwt_expire_minutes
    payload = {
        "sub": str(user_id),
        "email": email.lower().strip(),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl)).timestamp()),
    }
    if _pyjwt is not None:
        return str(_pyjwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm))

    # Minimal stdlib HS256 JWT fallback when PyJWT is not installed
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Verify HS256 signature and expiration; return claims dict or None on any failure."""
    if not token or not isinstance(token, str):
        return None

    if _pyjwt is not None:
        try:
            decoded = _pyjwt.decode(
                token,
                settings.jwt_secret,
                algorithms=[settings.jwt_algorithm],
            )
            return decoded if isinstance(decoded, dict) else None
        except Exception:
            return None

    # Minimal stdlib HS256 verification fallback
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            return None
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        exp = int(payload.get("exp", 0))
        if exp <= int(datetime.now(timezone.utc).timestamp()):
            return None
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def hash_ip(ip_address: str) -> str:
    """Compute a salted SHA-256 hash of a client IP so raw IPs are never stored in audit logs."""
    raw = (ip_address or "unknown").strip()
    return hashlib.sha256(f"{settings.jwt_secret}:{raw}".encode("utf-8")).hexdigest()[:32]
