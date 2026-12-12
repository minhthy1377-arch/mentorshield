"""Pydantic schemas aligned with API_CONTRACT.md plus Auth & Buddy Alert contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SourceDevice = Literal["pc_web", "pc_ext", "mobile_pwa", "mobile_bot"]


class ThreadMessage(BaseModel):
    timestamp: str = ""
    sender: Literal["mentor", "student"] = "mentor"
    text: str = Field(..., min_length=1, max_length=8000)
    amount_vnd: int = Field(default=0, ge=0)


class AnalyzeThreadRequest(BaseModel):
    thread_id: str | None = None
    mentor_alias: str = Field(default="Mentor", min_length=1, max_length=120)
    platform: str = Field(default="zalo", max_length=40)
    source_device: SourceDevice = "pc_web"
    messages: list[ThreadMessage] = Field(..., min_length=1, max_length=100)
    guardian_auto_enabled: bool = False
    guardian_chat_id: str | None = Field(default=None, max_length=64)


class AnalyzeUrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    thread_id: str | None = None
    source_device: SourceDevice = "pc_web"


class BuddyAlertRequest(BaseModel):
    thread_id: str | None = None
    mentor_alias: str = Field(default="Mentor", min_length=1, max_length=120)
    message: str = Field(..., min_length=1, max_length=4000)
    buddy_channel: Literal["telegram", "clipboard", "class_group"] = "telegram"
    buddy_telegram_id: str | None = Field(default=None, max_length=64)


class BuddyAlertResponse(BaseModel):
    status: Literal["masked_and_logged"] = "masked_and_logged"
    buddy_channel: str
    masked_alert_text: str
    redactions_applied: int
    telegram_dispatched: bool = False


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=120)
    major: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: str
    email: str
    full_name: str
    major: str = ""
    buddy_telegram_id: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    user: UserPublic


class TrainPlaybookRequest(BaseModel):
    code: str | None = Field(default=None, max_length=64)
    title: str = Field(..., min_length=6, max_length=200)
    scam_category: str = Field(..., min_length=3, max_length=64)
    severity: Literal["MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    trigger_patterns: list[str] = Field(..., min_length=1, max_length=25)
    context_patterns: list[str] = Field(default_factory=list, max_length=25)
    example_utterances: list[str] = Field(default_factory=list, max_length=15)
    risk_explanation: str = Field(..., min_length=12, max_length=500)
    counter_questions: list[str] = Field(default_factory=list, max_length=4)


class FeedbackRequest(BaseModel):
    feedback_type: Literal["missed_scam", "false_positive", "confirmed_scam"]
    messages: list[str] = Field(..., min_length=1, max_length=30)
    expected_verdict: Literal["SAFE", "WARNING", "DANGER"]
    suggested_category: str | None = Field(default=None, max_length=64)
    note: str = Field(default="", max_length=400)
    thread_id: str | None = Field(default=None, max_length=64)
