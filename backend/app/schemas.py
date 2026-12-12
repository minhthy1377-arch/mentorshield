"""Pydantic schemas aligned with API_CONTRACT.md."""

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


class AnalyzeUrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    thread_id: str | None = None
    source_device: SourceDevice = "pc_web"
