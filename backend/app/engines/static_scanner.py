"""Engine 2: Static-Only Artifact, APK Manifest, and URL/OAuth Scanner.

SECURITY INVARIANT: Never execute, eval, import, or extract uploaded payloads to disk.
All archive inspection is performed strictly in memory via zip_guard.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.security.ssrf_guard import validate_public_url
from app.security.zip_guard import SafeZipEntry, safe_read_zip_bytes

# Known demo / community malicious hashes or domains can be injected at runtime
DEFAULT_MALICIOUS_DOMAINS = {
    "mentor-portal-verify-demo.xyz": ("MALICIOUS", "MULE_PORTAL"),
    "edu-oauth-sync-demo.top": ("MALICIOUS", "OAUTH_PHISH"),
}

PROTECTED_BRAND_DOMAINS = [
    "google.com",
    "microsoft.com",
    "github.com",
    "vietcombank.com.vn",
    "techcombank.com.vn",
    "hcmute.edu.vn",
    "hust.edu.vn",
    "uit.edu.vn",
]

_PHISHING_PATH_RE = re.compile(
    r"(?i)(ekyc|xac[-_]?minh[-_]?cccd|nhan[-_]?luong|kich[-_]?hoat[-_]?hop[-_]?dong|verify[-_]?card)"
)

_DOUBLE_EXT_RE = re.compile(
    r"(?i)\.(pdf|doc|docx|xls|xlsx|png|jpg|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|lnk)$"
)

_HIGH_RISK_DANGEROUS_EXTS = (".exe", ".scr", ".bat", ".cmd", ".lnk", ".vbs")

_CODE_SIGNATURES: list[tuple[str, str, int, re.Pattern[str], str]] = [
    (
        "CHROME_COOKIE_STEAL",
        "CRITICAL",
        45,
        re.compile(r"(?i)(Login\s*Data|Local\s*State|User\s*Data[/\\]+Default[/\\]+Cookies)"),
        "Truy cập trực tiếp tệp Cookie / mật khẩu lưu trữ của trình duyệt Chrome.",
    ),
    (
        "ENV_SECRET_HARVEST",
        "HIGH",
        30,
        re.compile(r"(?i)(\.env\b|AWS_SECRET_ACCESS_KEY|DISCORD_TOKEN|process\.env)"),
        "Đọc tệp biến môi trường (.env) hoặc khóa bí mật hệ thống.",
    ),
    (
        "OBFUSCATED_BASE64_EXEC",
        "CRITICAL",
        40,
        re.compile(r"(?i)(?:atob|b64decode|FromBase64String).{0,120}(?:eval|exec|Function|Invoke-Expression)"),
        "Giải mã chuỗi Base64 rồi thực thi động (dấu hiệu che giấu mã độc).",
    ),
    (
        "SHELL_EXFIL_CALL",
        "HIGH",
        30,
        re.compile(r"(?i)(curl\s+http|wget\s+http|Invoke-WebRequest|discord\.com/api/webhooks)"),
        "Gửi dữ liệu ra ngoài qua HTTP/Webhook hoặc tải payload từ xa.",
    ),
    (
        "POWERSHELL_HIDDEN",
        "CRITICAL",
        40,
        re.compile(r"(?i)powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden)"),
        "Chạy PowerShell ẩn cửa sổ hoặc mã hóa lệnh.",
    ),
]

_APK_SPYWARE_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.READ_CONTACTS",
]

_RISKY_OAUTH_SCOPES = {
    "https://mail.google.com/": ("CRITICAL", "Đọc, gửi và xóa toàn bộ email Gmail"),
    "https://www.googleapis.com/auth/drive": ("HIGH", "Truy cập toàn bộ tệp Google Drive"),
    "mail.readwrite": ("CRITICAL", "Đọc và chỉnh sửa toàn bộ hộp thư Microsoft"),
    "files.readwrite.all": ("HIGH", "Đọc và sửa toàn bộ tệp OneDrive"),
    "offline_access": ("MEDIUM", "Duy trì quyền truy cập dài hạn kể cả khi người dùng đăng xuất"),
}


def _scan_text_lines(
    file_path: str, text: str
) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    score = 0
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for rule_id, severity, weight, pattern, detail in _CODE_SIGNATURES:
            if pattern.search(line):
                findings.append(
                    {
                        "severity": severity,
                        "rule_id": rule_id,
                        "file_path": file_path,
                        "line": idx,
                        "detail": detail,
                        "snippet": line.strip()[:160],
                    }
                )
                score += weight
    return findings, score


def _scan_package_json(file_path: str, raw_text: str) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    score = 0
    try:
        pkg = json.loads(raw_text)
    except json.JSONDecodeError:
        return findings, score

    scripts = pkg.get("scripts")
    if not isinstance(scripts, dict):
        return findings, score

    suspicious_hooks = ("preinstall", "install", "postinstall", "prepare")
    for hook in suspicious_hooks:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str):
            continue
        if re.search(r"(?i)(curl|wget|powershell|bash|sh\s+-c|python|node\s+)", cmd):
            findings.append(
                {
                    "severity": "CRITICAL",
                    "rule_id": "NPM_LIFECYCLE_HOOK_EXEC",
                    "file_path": file_path,
                    "line": 1,
                    "detail": f"Hook '{hook}' tự động chạy lệnh hệ thống/script khi cài đặt gói.",
                    "snippet": f'"{hook}": "{cmd[:120]}"',
                }
            )
            score += 55
        else:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "rule_id": "NPM_LIFECYCLE_HOOK_PRESENT",
                    "file_path": file_path,
                    "line": 1,
                    "detail": f"Phát hiện script vòng đời '{hook}' tự chạy khi npm install.",
                    "snippet": f'"{hook}": "{cmd[:120]}"',
                }
            )
            score += 20

    return findings, score


def _scan_apk_manifest(entry: SafeZipEntry) -> tuple[list[dict[str, Any]], int]:
    """Inspect AndroidManifest.xml (plain text or binary AXML UTF-8/UTF-16 strings)."""
    findings: list[dict[str, Any]] = []
    raw = entry.content
    decoded_utf8 = raw.decode("utf-8", errors="ignore")
    decoded_utf16 = raw.decode("utf-16-le", errors="ignore")
    searchable = decoded_utf8 + "\n" + decoded_utf16

    matched_perms = [perm for perm in _APK_SPYWARE_PERMISSIONS if perm in searchable]
    if not matched_perms:
        return findings, 0

    has_sms = any("SMS" in p for p in matched_perms)
    has_a11y = any("ACCESSIBILITY" in p for p in matched_perms)
    severity = "CRITICAL" if (has_sms and has_a11y) or len(matched_perms) >= 2 else "HIGH"
    weight = 85 if severity == "CRITICAL" else 45

    findings.append(
        {
            "severity": severity,
            "rule_id": "APK_SPYWARE_PERMISSIONS",
            "file_path": entry.filename,
            "line": 1,
            "detail": (
                "Phát hiện tổ hợp quyền Android nhạy cảm có thể đọc trộm OTP/SMS "
                f"hoặc điều khiển màn hình: {', '.join(matched_perms)}"
            ),
            "snippet": ", ".join(matched_perms),
        }
    )
    return findings, weight


def _scan_single_entry(filename: str, content: bytes) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    score = 0
    base = posixpath.basename(filename).lower()

    if _DOUBLE_EXT_RE.search(base):
        findings.append(
            {
                "severity": "CRITICAL",
                "rule_id": "DOUBLE_EXTENSION_MASQUERADE",
                "file_path": filename,
                "line": 1,
                "detail": "Tệp ngụy trang phần mở rộng kép (giả dạng tài liệu nhưng là file thực thi).",
                "snippet": base,
            }
        )
        score += 75
    elif base.endswith(_HIGH_RISK_DANGEROUS_EXTS):
        findings.append(
            {
                "severity": "HIGH",
                "rule_id": "EXECUTABLE_PAYLOAD",
                "file_path": filename,
                "line": 1,
                "detail": "Tệp thực thi trực tiếp có nguy cơ chứa mã độc khi mở trên máy tính.",
                "snippet": base,
            }
        )
        score += 45

    if base == "androidmanifest.xml":
        apk_findings, apk_score = _scan_apk_manifest(SafeZipEntry(filename=filename, content=content))
        findings.extend(apk_findings)
        score += apk_score
        return findings, score

    text_exts = (".json", ".js", ".ts", ".mjs", ".cjs", ".py", ".ps1", ".sh", ".bat", ".txt")
    if base == "package.json" or base.endswith(text_exts):
        text = content.decode("utf-8", errors="ignore")
        if base == "package.json":
            pkg_findings, pkg_score = _scan_package_json(filename, text)
            findings.extend(pkg_findings)
            score += pkg_score
        line_findings, line_score = _scan_text_lines(filename, text)
        findings.extend(line_findings)
        score += line_score

    return findings, score


def scan_artifact_bytes(
    filename: str,
    raw_bytes: bytes,
    *,
    known_malicious_hashes: set[str] | None = None,
) -> dict[str, Any]:
    """Statically scan an uploaded file (.zip, .apk, package.json, .js, .py, .ps1) in RAM."""
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    findings: list[dict[str, Any]] = []
    total_score = 0

    if known_malicious_hashes and sha256 in known_malicious_hashes:
        findings.append(
            {
                "severity": "CRITICAL",
                "rule_id": "COMMUNITY_KNOWN_MALWARE_HASH",
                "file_path": filename,
                "line": 1,
                "detail": "Mã băm SHA-256 trùng khớp mẫu độc hại đã được cộng đồng sinh viên báo cáo.",
                "snippet": sha256,
            }
        )
        total_score += 95

    lower_name = filename.lower()
    if lower_name.endswith((".zip", ".apk")) or raw_bytes[:4] == b"PK\x03\x04":
        entries = safe_read_zip_bytes(raw_bytes)
        for entry in entries:
            f, s = _scan_single_entry(entry.filename, entry.content)
            findings.extend(f)
            total_score += s
    else:
        f, s = _scan_single_entry(filename, raw_bytes)
        findings.extend(f)
        total_score += s

    risk_score = min(100, total_score)
    if risk_score >= 65:
        verdict = "MALICIOUS"
        category = "INFOSTEALER"
    elif risk_score >= 30:
        verdict = "SUSPICIOUS"
        category = "INFOSTEALER"
    else:
        verdict = "SAFE"
        category = "CLEAN"

    summary = (
        f"Phát hiện {len(findings)} dấu hiệu rủi ro kỹ thuật trong '{filename}'."
        if findings
        else f"Không phát hiện dấu hiệu mã độc tĩnh trong '{filename}'."
    )

    return {
        "filename": filename,
        "sha256": sha256,
        "verdict": verdict,
        "risk_score": risk_score,
        "category": category,
        "summary": summary,
        "findings": findings,
        "zero_retention_verified": True,
    }


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _extract_etld_plus_one(hostname: str) -> str:
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in ("com", "edu", "gov", "org", "net") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def scan_url(
    url: str,
    *,
    known_domains: dict[str, tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Validate URL via SSRF guard (including DNS-to-private-IP protection), inspect OAuth/typosquatting/eKYC."""
    clean_url = validate_public_url(url, resolve_dns=True, allow_unresolved=True)
    parsed = urlparse(clean_url)
    hostname = (parsed.hostname or "").lower()
    etld = _extract_etld_plus_one(hostname)

    findings: list[dict[str, Any]] = []
    score = 0
    category = "CLEAN"

    intel = dict(DEFAULT_MALICIOUS_DOMAINS)
    if known_domains:
        intel.update(known_domains)

    if etld in intel:
        _, intel_cat = intel[etld]
        findings.append(
            {
                "severity": "CRITICAL",
                "rule_id": "KNOWN_MALICIOUS_DOMAIN",
                "detail": f"Tên miền '{etld}' nằm trong danh sách cảnh báo ({intel_cat}).",
            }
        )
        score += 90
        category = intel_cat

    # Typosquatting check
    for brand in PROTECTED_BRAND_DOMAINS:
        if etld != brand and 1 <= _levenshtein(etld, brand) <= 2:
            findings.append(
                {
                    "severity": "HIGH",
                    "rule_id": "DOMAIN_TYPOSQUATTING",
                    "detail": f"Tên miền '{etld}' gần giống tên miền chính thức '{brand}'.",
                }
            )
            score += 65
            category = "OAUTH_PHISH"

    # OAuth scope analysis
    query = parse_qs(parsed.query)
    raw_scopes = " ".join(query.get("scope", []))
    if raw_scopes:
        for token in raw_scopes.split():
            token_norm = token.strip()
            for risky_key, (sev, desc) in _RISKY_OAUTH_SCOPES.items():
                if risky_key in token_norm or risky_key in token_norm.lower():
                    findings.append(
                        {
                            "severity": sev,
                            "rule_id": "OAUTH_OVERPRIVILEGED_SCOPE",
                            "detail": f"Link OAuth xin quyền nhạy cảm ({token_norm}): {desc}.",
                        }
                    )
                    score += 75 if sev == "CRITICAL" else (45 if sev == "HIGH" else 20)
                    category = "OAUTH_PHISH"

    # eKYC / salary verification trap path on untrusted domains
    path_and_query = f"{parsed.path}?{parsed.query}"
    if etld not in PROTECTED_BRAND_DOMAINS and _PHISHING_PATH_RE.search(path_and_query):
        findings.append(
            {
                "severity": "HIGH",
                "rule_id": "SUSPICIOUS_EKYC_PHISHING_PATH",
                "detail": f"Đường dẫn '{parsed.path}' có dấu hiệu trang eKYC / nhận lương giả mạo.",
            }
        )
        score += 40
        if category == "CLEAN":
            category = "MULE_PORTAL"

    risk_score = min(100, score)
    if risk_score >= 75:
        verdict = "MALICIOUS"
    elif risk_score >= 35:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "url": clean_url,
        "etld_plus_one": etld,
        "verdict": verdict,
        "risk_score": risk_score,
        "category": category,
        "findings": findings,
    }
