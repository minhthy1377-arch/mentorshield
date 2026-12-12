"""
Static code & manifest scanner for package.json, JS/TS, Python, PowerShell, Shell scripts.
Strictly static regex + JSON parsing in RAM. Never executes untrusted code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .models import Finding

RISKY_NPM_HOOKS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "preuninstall",
    "postuninstall",
)

RISKY_HOOK_CMD_RE = re.compile(
    r"(curl|wget|powershell|pwsh|Invoke-WebRequest|\biwr\b|cmd\s+/c|"
    r"bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|base64|certutil|bitsadmin|"
    r"https?://)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class CodeRule:
    rule_id: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    title: str
    description: str
    pattern: re.Pattern[str]
    mitigation: str


CODE_RULES: tuple[CodeRule, ...] = (
    CodeRule(
        rule_id="STEAL-BROWSER-CREDS",
        severity="CRITICAL",
        title="Truy cập tệp Cookie / Mật khẩu trình duyệt (Infostealer)",
        description="Phát hiện code tìm đọc dữ liệu nhạy cảm của Chrome/Edge/Brave (Cookies, Login Data, Local State).",
        pattern=re.compile(
            r"(Login\s*Data|Local\s*State|User\s*Data[/\\]+Default|"
            r"Google[/\\]+Chrome|Microsoft[/\\]+Edge|BraveSoftware|"
            r"CryptUnprotectData|cookies\.sqlite)",
            re.IGNORECASE,
        ),
        mitigation="Không chạy gói code này trên máy thật; thu hồi ngay session đăng nhập nếu đã lỡ chạy.",
    ),
    CodeRule(
        rule_id="STEAL-ENV-TOKENS",
        severity="HIGH",
        title="Thu thập biến môi trường, file .env hoặc Token Discord/Cloud",
        description="Code có dấu hiệu đọc file .env, key AWS/GCP hoặc leveldb chứa token Discord/ví crypto.",
        pattern=re.compile(
            r"(\.env\b|discord[/\\]+Local\s*Storage|leveldb|MetaMask|Phantom|"
            r"\.aws[/\\]+credentials|id_rsa|TELEGRAM_BOT_TOKEN|OPENAI_API_KEY|"
            r"os\.environ|process\.env)",
            re.IGNORECASE,
        ),
        mitigation="Kiểm tra kỹ lý do thư viện cần đọc toàn bộ .env hoặc thư mục ví/Discord.",
    ),
    CodeRule(
        rule_id="OBFUSCATED-EXEC",
        severity="HIGH",
        title="Giải mã chuỗi ẩn kết hợp thực thi động (eval/exec/powershell -enc)",
        description="Phát hiện kỹ thuật che giấu payload bằng Base64/Hex/CharCode rồi chạy trực tiếp.",
        pattern=re.compile(
            r"(\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|b64decode|"
            r"Buffer\.from\([^)]*['\"]base64['\"]|String\.fromCharCode|"
            r"atob\s*\(|-EncodedCommand\b|\s-enc\s+[A-Za-z0-9+/=]{12,})",
            re.IGNORECASE,
        ),
        mitigation="Mở giải mã chuỗi trước hoặc từ chối cài đặt module có mã bị làm rối (obfuscated).",
    ),
    CodeRule(
        rule_id="EXFIL-WEBHOOK-ENDPOINT",
        severity="CRITICAL",
        title="Gửi dữ liệu ra ngoài qua Webhook / Tunnel ẩn danh",
        description="Phát hiện URL webhook (Discord/Telegram/Ngrok/Webhook.site) thường dùng để tuồn dữ liệu đánh cắp.",
        pattern=re.compile(
            r"(discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
            r"webhook\.site|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|"
            r"pipedream\.net)",
            re.IGNORECASE,
        ),
        mitigation="Tuyệt đối không chạy công cụ gửi dữ liệu máy cá nhân về webhook bên thứ ba.",
    ),
    CodeRule(
        rule_id="SUSPICIOUS-NETWORK-POST",
        severity="MEDIUM",
        title="Gửi HTTP POST / tải payload động từ internet",
        description="Code thực hiện gửi request ra ngoài hoặc tải script từ URL bên ngoài.",
        pattern=re.compile(
            r"(requests\.post\s*\(|urllib\.request\.urlopen|fetch\s*\(|"
            r"axios\.post\s*\(|Invoke-RestMethod|Invoke-WebRequest)",
            re.IGNORECASE,
        ),
        mitigation="Đối chiếu domain đích xem có thuộc hệ thống chính thống của dự án hay không.",
    ),
)


def scan_package_json(content_text: str, file_path: str = "package.json") -> list[Finding]:
    """Inspect package.json lifecycle scripts and suspicious remote dependencies."""
    findings: list[Finding] = []
    try:
        pkg = json.loads(content_text)
    except json.JSONDecodeError:
        findings.append(
            Finding(
                rule_id="PKG-INVALID-JSON",
                severity="LOW",
                title="package.json sai cú pháp JSON",
                description="Không thể parse package.json để kiểm tra scripts.",
                file_path=file_path,
            )
        )
        return findings

    if not isinstance(pkg, dict):
        return findings

    scripts = pkg.get("scripts")
    if isinstance(scripts, dict):
        for hook_name in RISKY_NPM_HOOKS:
            cmd = scripts.get(hook_name)
            if not isinstance(cmd, str) or not cmd.strip():
                continue

            if RISKY_HOOK_CMD_RE.search(cmd):
                findings.append(
                    Finding(
                        rule_id="NPM-MALICIOUS-HOOK",
                        severity="CRITICAL",
                        title=f"Hook '{hook_name}' tự chạy lệnh nguy hiểm khi npm install",
                        description=(
                            f"Script '{hook_name}' chứa lệnh tải/chạy script ngoài ({cmd[:120]}). "
                            "Đây là kỹ thuật phổ biến nhất để lây mã độc ngay lúc cài plugin."
                        ),
                        file_path=file_path,
                        evidence=f'"{hook_name}": "{cmd[:180]}"',
                        mitigation="Không chạy `npm install` với package này; thêm cờ `--ignore-scripts` nếu chỉ đọc code.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="NPM-INSTALL-HOOK",
                        severity="MEDIUM",
                        title=f"package.json có hook tự động chạy '{hook_name}'",
                        description=f"Hook '{hook_name}' sẽ tự động thực thi khi cài đặt: {cmd[:120]}",
                        file_path=file_path,
                        evidence=f'"{hook_name}": "{cmd[:180]}"',
                        mitigation="Kiểm tra nội dung file script được gọi trong hook trước khi cài đặt.",
                    )
                )

    for dep_section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(dep_section)
        if not isinstance(deps, dict):
            continue
        for dep_name, dep_ver in deps.items():
            if isinstance(dep_ver, str) and re.match(r"^(https?://|git\+http://)", dep_ver, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="NPM-REMOTE-DEP-URL",
                        severity="HIGH",
                        title=f"Dependency '{dep_name}' cài trực tiếp từ URL ngoài",
                        description=f"Thay vì từ npm registry chuẩn, dependency trỏ tới '{dep_ver}'.",
                        file_path=file_path,
                        evidence=f'"{dep_name}": "{dep_ver}"',
                        mitigation="Ưu tiên cài thư viện chuẩn từ npmjs.com thay vì tarball/URL ngoài.",
                    )
                )

    return findings


def scan_source_text(content_text: str, file_path: str) -> list[Finding]:
    """Line-by-line static scan for JS/TS/Python/PowerShell/Shell source files."""
    findings: list[Finding] = []
    lines = content_text.splitlines()
    seen_rule_lines: set[tuple[str, int]] = set()

    for line_no, line in enumerate(lines, start=1):
        # Skip overly huge minified lines cleanly by capping slice scanned/shown
        sample = line[:1000]
        for rule in CODE_RULES:
            if rule.pattern.search(sample):
                key = (rule.rule_id, line_no)
                if key in seen_rule_lines:
                    continue
                seen_rule_lines.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,  # type: ignore[arg-type]
                        title=rule.title,
                        description=rule.description,
                        file_path=file_path,
                        line_number=line_no,
                        evidence=sample.strip()[:200],
                        mitigation=rule.mitigation,
                    )
                )

    # Compound escalation: if file reads sensitive data/env AND also posts over network
    rule_ids = {f.rule_id for f in findings}
    if ("STEAL-BROWSER-CREDS" in rule_ids or "STEAL-ENV-TOKENS" in rule_ids) and (
        "SUSPICIOUS-NETWORK-POST" in rule_ids or "EXFIL-WEBHOOK-ENDPOINT" in rule_ids
    ):
        findings.append(
            Finding(
                rule_id="COMPOUND-INFOSTEALER",
                severity="CRITICAL",
                title="Hành vi Infostealer hoàn chỉnh: Đọc dữ liệu nhạy cảm + Đẩy ra mạng",
                description=(
                    f"File '{file_path}' vừa truy cập dữ liệu nhạy cảm (Cookie/ENV/Token) "
                    "vừa có lệnh gửi dữ liệu qua mạng."
                ),
                file_path=file_path,
                mitigation="Xác định mức độ nguy hiểm rất cao — tuyệt đối không chạy file này.",
            )
        )

    return findings
