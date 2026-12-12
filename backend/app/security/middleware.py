"""OWASP Security Headers + In-Memory Sliding-Window Rate Limiter Middleware.

- Enforces 30 requests / 60 seconds / IP on `/api/v1/analyze/*` and `/api/v1/alerts/*` -> HTTP 429 + RATE_LIMIT_HIT audit log.
- Injects OWASP hardening headers on every response (nosniff, DENY, no-referrer, no-store, Permissions-Policy).
"""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from typing import Any, Iterable

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.security.audit import audit_logger

OWASP_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(self), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-site",
}

_MAX_TRACKED_IPS = 10_000


class SlidingWindowRateLimiter:
    """Lightweight sliding-window counter per client IP (zero external Redis dependency)."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, client_ip: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        current = time.monotonic() if now is None else now
        if len(self._hits) > _MAX_TRACKED_IPS and client_ip not in self._hits:
            self._evict_stale(current)

        bucket = self._hits[client_ip]
        cutoff = current - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(math.ceil(self.window_seconds - (current - bucket[0]))))
            return False, retry_after

        bucket.append(current)
        return True, 0

    def _evict_stale(self, current: float) -> None:
        cutoff = current - self.window_seconds
        stale_keys = [
            ip for ip, bucket in self._hits.items() if not bucket or bucket[-1] <= cutoff
        ]
        for key in stale_keys:
            self._hits.pop(key, None)

    def reset(self) -> None:
        self._hits.clear()


# Shared limiter instance so tests can inspect/reset cleanly
global_rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_max_requests,
    window_seconds=settings.rate_limit_window_seconds,
)


def _apply_security_headers(headers: Any) -> None:
    for key, value in OWASP_SECURITY_HEADERS.items():
        headers[key] = value


class SecurityHeadersAndRateLimitMiddleware(BaseHTTPMiddleware):
    """Attach OWASP security headers and enforce sliding-window rate limits on analysis endpoints."""

    def __init__(
        self,
        app,
        *,
        limiter: SlidingWindowRateLimiter | None = None,
        rate_limited_prefixes: Iterable[str] = (
            "/api/v1/analyze",
            "/api/v1/alerts",
            "/api/v1/playbooks/train",
            "/api/v1/feedback",
        ),
    ) -> None:
        super().__init__(app)
        self.limiter = limiter or global_rate_limiter
        self.rate_limited_prefixes = tuple(rate_limited_prefixes)

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        # Skip CORS preflight OPTIONS; rate limit POST/GET on resource-intensive endpoints
        if request.method != "OPTIONS" and path.startswith(self.rate_limited_prefixes):
            client_ip = request.client.host if request.client else "unknown"
            allowed, retry_after = self.limiter.check_and_record(client_ip)
            if not allowed:
                await audit_logger.record_async(
                    "RATE_LIMIT_HIT",
                    client_ip=client_ip,
                    details={
                        "path": path,
                        "limit": self.limiter.max_requests,
                        "window_seconds": self.limiter.window_seconds,
                    },
                )
                resp = JSONResponse(
                    status_code=429,
                    content={
                        "detail": (
                            f"Too many requests ({self.limiter.max_requests}/"
                            f"{self.limiter.window_seconds}s). Please retry after {retry_after}s."
                        )
                    },
                )
                resp.headers["Retry-After"] = str(retry_after)
                _apply_security_headers(resp.headers)
                return resp

        response = await call_next(request)
        _apply_security_headers(response.headers)
        return response
