"""
Data models (pure dataclasses + optional dict serialization) for Static Artifact & URL Scanner.
Designed so Person 2 (FastAPI) and Person 1 (Frontend) share a strict JSON contract
without forcing heavy external dependencies inside the scanner core.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Verdict = Literal["SAFE", "SUSPICIOUS", "MALICIOUS"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SecurityEventType = Literal[
    "ZIP_BOMB",
    "ZIP_SLIP",
    "SSRF_BLOCKED",
    "INVALID_ARTIFACT",
]


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    file_path: str | None = None
    line_number: int | None = None
    evidence: str | None = None
    mitigation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SecurityEvent:
    event_type: SecurityEventType
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ArtifactScanResult:
    filename: str
    file_size_bytes: int
    sha256: str
    artifact_kind: str  # zip, package_json, js, py, ps1, apk, double_ext, unknown
    verdict: Verdict
    risk_score: int  # 0..100
    category: str  # CLEAN_TOOL, INFOSTEALER, SPYWARE_APK, DROPPER, ARCHIVE_ABUSE
    intel_hit: dict[str, Any] | None = None
    files_inspected: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    security_events: list[SecurityEvent] = field(default_factory=list)
    summary_vi: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "sha256": self.sha256,
            "artifact_kind": self.artifact_kind,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "category": self.category,
            "intel_hit": self.intel_hit,
            "files_inspected": self.files_inspected,
            "findings": [f.to_dict() for f in self.findings],
            "security_events": [e.to_dict() for e in self.security_events],
            "summary_vi": self.summary_vi,
        }


@dataclass(slots=True)
class UrlScanResult:
    url: str
    normalized_url: str
    scheme: str
    host: str
    etld_plus_one: str
    verdict: Verdict
    risk_score: int  # 0..100
    category: str  # CLEAN_URL, TYPOSQUATTING, OAUTH_PHISH, NEW_DOMAIN, SSRF_BLOCKED
    is_oauth: bool = False
    oauth_provider: str | None = None
    oauth_scopes: list[str] = field(default_factory=list)
    dangerous_scopes: list[str] = field(default_factory=list)
    typosquat_target: str | None = None
    typosquat_distance: int | None = None
    domain_age_days: int | None = None
    rdap_status: str = "skipped"  # ok, timeout, error, skipped
    intel_hit: dict[str, Any] | None = None
    findings: list[Finding] = field(default_factory=list)
    security_events: list[SecurityEvent] = field(default_factory=list)
    summary_vi: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "normalized_url": self.normalized_url,
            "scheme": self.scheme,
            "host": self.host,
            "etld_plus_one": self.etld_plus_one,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "category": self.category,
            "is_oauth": self.is_oauth,
            "oauth_provider": self.oauth_provider,
            "oauth_scopes": self.oauth_scopes,
            "dangerous_scopes": self.dangerous_scopes,
            "typosquat_target": self.typosquat_target,
            "typosquat_distance": self.typosquat_distance,
            "domain_age_days": self.domain_age_days,
            "rdap_status": self.rdap_status,
            "intel_hit": self.intel_hit,
            "findings": [f.to_dict() for f in self.findings],
            "security_events": [e.to_dict() for e in self.security_events],
            "summary_vi": self.summary_vi,
        }
