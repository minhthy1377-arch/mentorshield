"""
Main Static Artifact Scanner entry point (RAM-only, Zero-Retention).
Orchestrates SHA-256 hashing, community intel lookup, zip_guard,
apk_inspector, code_scanner, and url_oauth_scanner.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
from typing import Any

from .apk_inspector import inspect_apk_manifest
from .code_scanner import scan_package_json, scan_source_text
from .models import ArtifactScanResult, Finding, SecurityEvent
from .url_oauth_scanner import scan_url
from .zip_guard import MAX_ARCHIVE_BYTES, has_dangerous_filename, safe_inspect_zip

TEXT_CODE_EXTS = {
    ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".py", ".ps1", ".sh", ".bat", ".cmd", ".vbs", ".json",
}

SEVERITY_WEIGHTS = {
    "LOW": 10,
    "MEDIUM": 25,
    "HIGH": 45,
    "CRITICAL": 75,
}


def compute_sha256(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _score_and_verdict(
    findings: list[Finding],
    security_events: list[SecurityEvent],
    intel_lookup: dict[str, Any] | None,
) -> tuple[str, int, str]:
    score = 0
    if intel_lookup and intel_lookup.get("verdict") == "MALICIOUS":
        score = max(score, 95)

    for f in findings:
        score += SEVERITY_WEIGHTS.get(f.severity, 15)

    if security_events:
        score = max(score, 90)

    score = min(100, score)

    rule_ids = {f.rule_id for f in findings}
    if any(ev.event_type in ("ZIP_BOMB", "ZIP_SLIP") for ev in security_events):
        category = "ARCHIVE_ABUSE"
    elif "APK-SPYWARE-COMBO" in rule_ids or any(r.startswith("APK-PERM-") for r in rule_ids):
        category = "SPYWARE_APK"
    elif (
        "COMPOUND-INFOSTEALER" in rule_ids
        or "STEAL-BROWSER-CREDS" in rule_ids
        or "NPM-MALICIOUS-HOOK" in rule_ids
        or "EXFIL-WEBHOOK-ENDPOINT" in rule_ids
    ):
        category = "INFOSTEALER"
    elif "DISGUISED-EXECUTABLE" in rule_ids:
        category = "DROPPER"
    elif intel_lookup and intel_lookup.get("category"):
        category = str(intel_lookup["category"])
    elif score >= 25:
        category = "SUSPICIOUS_ARTIFACT"
    else:
        category = "CLEAN_TOOL"

    if score >= 65 or any(f.severity == "CRITICAL" for f in findings) or security_events:
        verdict = "MALICIOUS"
    elif score >= 25 or findings:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return verdict, score, category


def _scan_text_entry(path: str, raw_bytes: bytes) -> list[Finding]:
    base = posixpath.basename(path.replace("\\", "/")).lower()
    _, ext = os.path.splitext(base)
    if base != "package.json" and ext not in TEXT_CODE_EXTS:
        return []

    text = raw_bytes.decode("utf-8", errors="replace")
    if base == "package.json":
        return scan_package_json(text, file_path=path)
    return scan_source_text(text, file_path=path)


def scan_artifact_bytes(
    filename: str,
    raw_bytes: bytes,
    *,
    intel_lookup: dict[str, Any] | None = None,
) -> ArtifactScanResult:
    """
    Scan an uploaded file (.zip, .apk, package.json, .js, .py, .ps1, etc.) strictly in RAM.
    Zero-Retention: caller should let raw_bytes go out of scope; nothing is written to disk.
    """
    sha256 = compute_sha256(raw_bytes)
    size_bytes = len(raw_bytes)
    base = posixpath.basename(filename.replace("\\", "/")) or "artifact"
    _, ext = os.path.splitext(base.lower())

    findings: list[Finding] = []
    security_events: list[SecurityEvent] = []
    files_inspected: list[str] = []

    if intel_lookup and intel_lookup.get("verdict") == "MALICIOUS":
        findings.append(
            Finding(
                rule_id="INTEL-SHA256-HIT",
                severity="CRITICAL",
                title="File trùng mã băm SHA-256 với mã độc đã bị báo cáo",
                description=(
                    f"Cộng đồng đã ghi nhận {intel_lookup.get('report_count', 1)} lần "
                    f"file có SHA-256 {sha256[:16]}... thuộc loại {intel_lookup.get('category', 'MALICIOUS')}."
                ),
                file_path=base,
                evidence=sha256,
            )
        )

    # Reject oversized non-archive files too (>10MB)
    if size_bytes > MAX_ARCHIVE_BYTES and ext not in {".zip", ".apk"}:
        security_events.append(
            SecurityEvent(
                event_type="INVALID_ARTIFACT",
                details={"filename": base, "reason": "exceeds_10mb", "size_bytes": size_bytes},
            )
        )
        findings.append(
            Finding(
                rule_id="ARTIFACT-SIZE-LIMIT",
                severity="HIGH",
                title="Tệp tải lên vượt quá giới hạn 10MB",
                description="Hệ thống giới hạn tệp kiểm định <= 10MB để đảm bảo an toàn bộ nhớ.",
                file_path=base,
            )
        )
        verdict, score, category = _score_and_verdict(findings, security_events, intel_lookup)
        return ArtifactScanResult(
            filename=base,
            file_size_bytes=size_bytes,
            sha256=sha256,
            artifact_kind="oversized",
            verdict=verdict,  # type: ignore[arg-type]
            risk_score=score,
            category=category,
            intel_hit=intel_lookup,
            files_inspected=files_inspected,
            findings=findings,
            security_events=security_events,
            summary_vi="Từ chối xử lý vì tệp vượt quá 10MB.",
        )

    bad_name, kind = has_dangerous_filename(base)
    if bad_name:
        artifact_kind = "double_ext" if kind == "DOUBLE_EXTENSION" else "executable"
        findings.append(
            Finding(
                rule_id="DISGUISED-EXECUTABLE",
                severity="CRITICAL",
                title="Phát hiện tệp thực thi hoặc ngụy trang đuôi kép nguy hiểm",
                description=f"Tên file '{base}' có dấu hiệu ngụy trang ({kind}).",
                file_path=base,
                evidence=base,
                mitigation="Không mở hoặc chạy file thực thi nhận qua tin nhắn.",
            )
        )
        verdict, score, category = _score_and_verdict(findings, security_events, intel_lookup)
        return ArtifactScanResult(
            filename=base,
            file_size_bytes=size_bytes,
            sha256=sha256,
            artifact_kind=artifact_kind,
            verdict=verdict,  # type: ignore[arg-type]
            risk_score=score,
            category=category,
            intel_hit=intel_lookup,
            files_inspected=[base],
            findings=findings,
            security_events=security_events,
            summary_vi=f"CẢNH BÁO ĐỎ: Tệp '{base}' là file thực thi/ngụy trang nguy hiểm.",
        )

    if ext in {".zip", ".apk"}:
        artifact_kind = "apk" if ext == ".apk" else "zip"
        zip_out = safe_inspect_zip(raw_bytes, filename=base)
        findings.extend(zip_out.findings)
        security_events.extend(zip_out.security_events)

        if not zip_out.aborted:
            manifest_found = False
            for entry in zip_out.entries:
                files_inspected.append(entry.path)
                norm_entry = entry.path.replace("\\", "/").lower()
                if ext == ".apk" and (norm_entry == "androidmanifest.xml" or norm_entry.endswith("/androidmanifest.xml")):
                    manifest_found = True
                    apk_res = inspect_apk_manifest(entry.content, manifest_path=entry.path)
                    findings.extend(apk_res.findings)
                else:
                    findings.extend(_scan_text_entry(entry.path, entry.content))

            if ext == ".apk" and not manifest_found:
                findings.append(
                    Finding(
                        rule_id="APK-MISSING-MANIFEST",
                        severity="MEDIUM",
                        title="File .apk thiếu AndroidManifest.xml chuẩn",
                        description="Không tìm thấy AndroidManifest.xml bên trong gói APK.",
                        file_path=base,
                    )
                )
    elif base.lower() == "package.json":
        artifact_kind = "package_json"
        files_inspected.append(base)
        findings.extend(scan_package_json(raw_bytes.decode("utf-8", errors="replace"), file_path=base))
    elif ext in TEXT_CODE_EXTS:
        artifact_kind = ext.lstrip(".")
        files_inspected.append(base)
        findings.extend(scan_source_text(raw_bytes.decode("utf-8", errors="replace"), file_path=base))
    else:
        artifact_kind = "unknown"
        files_inspected.append(base)

    verdict, score, category = _score_and_verdict(findings, security_events, intel_lookup)
    if verdict == "MALICIOUS":
        summary_vi = (
            f"CẢNH BÁO ĐỎ ({score}/100): Phát hiện {len(findings)} dấu hiệu nguy hiểm "
            f"trong '{base}' ({category}). Tuyệt đối không cài đặt hoặc chạy file này."
        )
    elif verdict == "SUSPICIOUS":
        summary_vi = (
            f"NGHI VẤN ({score}/100): Phát hiện {len(findings)} điểm bất thường trong '{base}'. "
            "Cần kiểm tra lại với nhóm hoặc cố vấn trước khi dùng."
        )
    else:
        summary_vi = f"An toàn ({score}/100): Không phát hiện mã độc hay hành vi đánh cắp dữ liệu trong '{base}'."

    return ArtifactScanResult(
        filename=base,
        file_size_bytes=size_bytes,
        sha256=sha256,
        artifact_kind=artifact_kind,
        verdict=verdict,  # type: ignore[arg-type]
        risk_score=score,
        category=category,
        intel_hit=intel_lookup,
        files_inspected=files_inspected,
        findings=findings,
        security_events=security_events,
        summary_vi=summary_vi,
    )


__all__ = ["compute_sha256", "scan_artifact_bytes", "scan_url"]
