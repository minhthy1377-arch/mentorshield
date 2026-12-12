"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass


def _parse_int(env_key: str, default: int) -> int:
    raw = os.getenv(env_key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_bool(env_key: str, default: bool) -> bool:
    raw = os.getenv(env_key, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _parse_cors_origins(raw: str) -> tuple[str, ...]:
    origins = tuple(origin.strip() for origin in raw.split(",") if origin.strip())
    # Never allow wildcard '*' when allow_credentials=True (OWASP strict CORS)
    filtered = tuple(o for o in origins if o != "*")
    return filtered or ("http://localhost:5173", "http://127.0.0.1:5173")


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv(
        "DATABASE_URL",
        "postgresql+asyncpg://mentorshield:mentorshield_dev@localhost:5432/mentorshield",
    )
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    groq_model: str = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    dual_llm_enabled: bool = _parse_bool("DUAL_LLM_ENABLED", True)
    jwt_secret: str = os.getenv(
        "JWT_SECRET",
        "mentorshield-dev-secret-change-me-in-production-32bytes",
    )
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    jwt_expire_minutes: int = _parse_int("JWT_EXPIRE_MINUTES", 120)
    cors_origins: tuple[str, ...] = _parse_cors_origins(
        os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    )
    rate_limit_max_requests: int = _parse_int("RATE_LIMIT_MAX_REQUESTS", 30)
    rate_limit_window_seconds: int = _parse_int("RATE_LIMIT_WINDOW_SECONDS", 60)
    telegram_bot_token: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    default_buddy_chat_id: str = os.getenv("DEFAULT_BUDDY_CHAT_ID", "")
    telegram_api_id: int = _parse_int("TELEGRAM_API_ID", 0)
    telegram_api_hash: str = os.getenv("TELEGRAM_API_HASH", "")
    telegram_session_name: str = os.getenv("TELEGRAM_SESSION_NAME", "mentorshield_local")


def get_settings() -> Settings:
    """Return current runtime settings singleton."""
    return settings


settings = Settings()
