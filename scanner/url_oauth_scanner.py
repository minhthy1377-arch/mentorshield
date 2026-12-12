"""
Static URL, Typosquatting, OAuth Scope, SSRF Guard, and RDAP Domain-Age Scanner.
- Enforces strict SSRF protection before any outbound RDAP call.
- Extracts eTLD+1 (uses tldextract if available, with built-in multi-label PSL fallback).
- Detects brand typosquatting via Levenshtein distance + leetspeak normalization.
- Parses OAuth consent links (Google / Microsoft / generic) for dangerous scopes.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .models import Finding, SecurityEvent, UrlScanResult

try:
    import tldextract as _tldextract  # type: ignore

    _EXTRACTOR = _tldextract.TLDExtract(suffix_list_urls=None)
except ImportError:
    _EXTRACTOR = None

# Common multi-part suffixes when tldextract is not installed
MULTI_PART_SUFFIXES = {
    "edu.vn", "com.vn", "gov.vn", "org.vn", "net.vn", "int.vn", "info.vn",
    "ac.vn", "biz.vn", "name.vn", "pro.vn",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp",
    "com.sg", "edu.sg",
}

SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq",
    "icu", "vip", "cfd", "shop", "buzz", "work", "support", "loan",
}

PROTECTED_BRANDS: dict[str, list[str]] = {
    "vietcombank": ["vietcombank.com.vn"],
    "techcombank": ["techcombank.com", "techcombank.com.vn"],
    "mbbank": ["mbbank.com.vn"],
    "bidv": ["bidv.com.vn"],
    "vietinbank": ["vietinbank.vn"],
    "tpbank": ["tpb.vn"],
    "vpbank": ["vpbank.com.vn"],
    "momo": ["momo.vn"],
    "zalopay": ["zalopay.vn"],
    "dichvucong": ["dichvucong.gov.vn"],
    "hcmute": ["hcmute.edu.vn"],
    "hcmus": ["hcmus.edu.vn"],
    "hcmut": ["hcmut.edu.vn"],
    "google": ["google.com", "accounts.google.com"],
    "microsoft": ["microsoft.com", "login.microsoftonline.com"],
    "github": ["github.com"],
    "facebook": ["facebook.com"],
    "discord": ["discord.com"],
    "zalo": ["zalo.me", "chat.zalo.me"],
}

LEET_TRANS = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})

DANGEROUS_OAUTH_SCOPES: dict[str, tuple[str, str]] = {
    "https://mail.google.com/": ("CRITICAL", "Toàn quyền đọc, gửi và xóa toàn bộ Gmail"),
    "https://www.googleapis.com/auth/gmail.modify": ("CRITICAL", "Đọc, sửa và xóa email Gmail"),
    "https://www.googleapis.com/auth/gmail.readonly": ("HIGH", "Đọc toàn bộ nội dung hộp thư Gmail"),
    "https://www.googleapis.com/auth/gmail.send": ("HIGH", "Gửi email mạo danh tài khoản sinh viên"),
    "https://www.googleapis.com/auth/drive": ("CRITICAL", "Toàn quyền đọc, sửa, xóa toàn bộ Google Drive"),
    "https://www.googleapis.com/auth/drive.readonly": ("HIGH", "Tải về toàn bộ tài liệu trên Google Drive"),
    "https://www.googleapis.com/auth/contacts.readonly": ("MEDIUM", "Đọc toàn bộ danh bạ liên hệ"),
    "mail.readwrite": ("CRITICAL", "Toàn quyền đọc và sửa hộp thư Microsoft/Outlook"),
    "mail.read": ("HIGH", "Đọc toàn bộ email Microsoft/Outlook"),
    "mail.send": ("HIGH", "Gửi email mạo danh tài khoản Microsoft"),
    "files.readwrite.all": ("CRITICAL", "Toàn quyền đọc/ghi toàn bộ OneDrive"),
    "files.read.all": ("HIGH", "Đọc toàn bộ file trên OneDrive"),
    "offline_access": ("MEDIUM", "Giữ refresh token để truy cập dài hạn ngay cả khi bạn đã tắt trình duyệt"),
}


def extract_etld_plus_one(host: str) -> str:
    host = host.strip(".").lower()
    if not host:
        return ""
    # IP literal has no eTLD+1
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass

    if _EXTRACTOR is not None:
        ext = _EXTRACTOR(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return host

    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def check_ssrf(url: str, resolve_dns: bool = False) -> tuple[bool, str | None]:
    """
    Validate URL scheme and reject localhost, private/link-local/metadata IPs.
    Returns (is_safe, block_reason).
    """
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False, f"unsupported_scheme:{scheme or 'empty'}"

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_hostname"

    if host in {"localhost", "localhost.localdomain", "ip6-localhost"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        return False, f"forbidden_local_host:{host}"

    # Catch decimal or hex IP obfuscation (e.g. 2130706433 or 0x7f000001)
    if host.isdigit():
        try:
            ip_obj = ipaddress.ip_address(int(host))
            if _is_blocked_ip(ip_obj):
                return False, f"blocked_numeric_ip:{ip_obj}"
        except ValueError:
            pass
    elif host.startswith("0x"):
        try:
            ip_obj = ipaddress.ip_address(int(host, 16))
            if _is_blocked_ip(ip_obj):
                return False, f"blocked_hex_ip:{ip_obj}"
        except ValueError:
            pass

    # Standard IP literal check
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if _is_blocked_ip(ip_obj):
            return False, f"blocked_ip_range:{ip_obj}"
        return True, None
    except ValueError:
        pass

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for info in addr_infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                if _is_blocked_ip(resolved_ip):
                    return False, f"dns_resolved_private_ip:{resolved_ip}"
        except OSError:
            # DNS resolution failure alone is not an SSRF event
            pass

    return True, None


def _lookup_rdap_age_days(domain: str, timeout: float = 2.0) -> tuple[int | None, str]:
    """Query rdap.org for domain registration date. Never throws."""
    if not domain or "." not in domain:
        return None, "skipped"
    try:
        ipaddress.ip_address(domain)
        return None, "skipped"
    except ValueError:
        pass

    rdap_url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    req = urllib.request.Request(
        rdap_url,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "PivotGuard/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(256 * 1024).decode("utf-8", errors="replace"))
    except (TimeoutError, socket.timeout):
        return None, "timeout"
    except (urllib.error.URLError, json.JSONDecodeError, OSError):
        return None, "error"

    events = payload.get("events")
    if not isinstance(events, list):
        return None, "ok"

    for ev in events:
        if isinstance(ev, dict) and ev.get("eventAction") in {"registration", "registered"}:
            date_str = ev.get("eventDate")
            if isinstance(date_str, str):
                try:
                    reg_dt = dt.datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    now_dt = dt.datetime.now(dt.timezone.utc)
                    age_days = max(0, (now_dt - reg_dt).days)
                    return age_days, "ok"
                except ValueError:
                    pass
    return None, "ok"


def _detect_typosquatting(host: str, etld_plus_one: str) -> tuple[str | None, int | None]:
    """Check if domain mimics a protected brand via leetspeak or edit distance <= 2."""
    # Exact official host / domain check
    for brand, official_domains in PROTECTED_BRANDS.items():
        if host in official_domains or etld_plus_one in official_domains:
            return None, None

    domain_label = etld_plus_one.split(".")[0].lower()
    normalized_label = domain_label.translate(LEET_TRANS)

    best_brand: str | None = None
    best_dist: int | None = None

    for brand in PROTECTED_BRANDS:
        # Direct leetspeak/keyword mimic inside compound domain (e.g. vietc0mbank-ekyc.top)
        if brand in normalized_label and etld_plus_one not in PROTECTED_BRANDS[brand]:
            return brand, 1 if normalized_label != domain_label else 2

        tokens = [t for t in normalized_label.replace("_", "-").split("-") if t]
        for token in tokens:
            if len(token) < 4:
                continue
            dist = levenshtein(token, brand)
            if 0 <= dist <= 2 and (best_dist is None or dist < best_dist):
                best_brand = brand
                best_dist = dist

    return best_brand, best_dist


def scan_url(
    raw_url: str,
    *,
    enable_rdap: bool = False,
    resolve_dns: bool = False,
    intel_lookup: dict[str, Any] | None = None,
) -> UrlScanResult:
    """
    Analyze a URL or OAuth authorization link statically (SSRF guard, eTLD+1,
    typosquatting, OAuth scope audit, optional RDAP age check, and community intel).
    """
    url = raw_url.strip()
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    etld = extract_etld_plus_one(host)

    findings: list[Finding] = []
    security_events: list[SecurityEvent] = []

    is_safe_target, block_reason = check_ssrf(url, resolve_dns=resolve_dns)
    if not is_safe_target:
        security_events.append(
            SecurityEvent(
                event_type="SSRF_BLOCKED",
                details={"url": url[:300], "host": host, "reason": block_reason},
            )
        )
        findings.append(
            Finding(
                rule_id="SSRF-BLOCKED",
                severity="CRITICAL",
                title="URL bị chặn bởi lớp bảo vệ chống SSRF",
                description=f"Liên kết trỏ tới vùng mạng nội bộ hoặc scheme không hợp lệ ({block_reason}).",
                evidence=url[:200],
                mitigation="Chỉ kiểm tra liên kết http/https công khai hợp lệ.",
            )
        )
        return UrlScanResult(
            url=raw_url,
            normalized_url=url,
            scheme=scheme,
            host=host,
            etld_plus_one=etld,
            verdict="MALICIOUS",
            risk_score=95,
            category="SSRF_BLOCKED",
            findings=findings,
            security_events=security_events,
            summary_vi="Đã chặn URL nghi vấn tấn công SSRF vào địa chỉ nội bộ/metadata.",
        )

    risk_score = 0
    category = "CLEAN_URL"

    # 1. Community Intel hit
    if intel_lookup and intel_lookup.get("verdict") == "MALICIOUS":
        risk_score = max(risk_score, 90)
        category = intel_lookup.get("category", "MULE_PORTAL")
        findings.append(
            Finding(
                rule_id="INTEL-DOMAIN-HIT",
                severity="CRITICAL",
                title=f"Tên miền '{etld}' nằm trong danh sách đen cộng đồng",
                description=f"Đã có {intel_lookup.get('report_count', 1)} báo cáo xác nhận độc hại.",
                evidence=etld,
            )
        )

    # 2. Suspicious TLD & Raw IP URL check
    tld = etld.rsplit(".", 1)[-1] if "." in etld else ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        risk_score += 45
        findings.append(
            Finding(
                rule_id="URL-RAW-IP",
                severity="HIGH",
                title="Link dùng địa chỉ IP trần thay vì tên miền",
                description="Website hợp pháp của ngân hàng/trường học không yêu cầu đăng nhập qua IP trần.",
                evidence=host,
            )
        )
    except ValueError:
        if tld in SUSPICIOUS_TLDS:
            risk_score += 20
            findings.append(
                Finding(
                    rule_id="URL-RISKY-TLD",
                    severity="MEDIUM",
                    title=f"Tên miền sử dụng đuôi '.{tld}' giá rẻ thường gặp trong lừa đảo",
                    description="Các chiến dịch phishing/eKYC giả hay đăng ký hàng loạt tên miền .top, .xyz, .click.",
                    evidence=etld,
                )
            )

    # 3. Typosquatting check
    typo_brand, typo_dist = _detect_typosquatting(host, etld)
    if typo_brand is not None:
        risk_score += 55
        category = "TYPOSQUATTING"
        findings.append(
            Finding(
                rule_id="URL-TYPOSQUATTING",
                severity="CRITICAL",
                title=f"Phát hiện tên miền giả mạo thương hiệu '{typo_brand}'",
                description=(
                    f"Tên miền '{etld}' cố tình viết gần giống '{typo_brand}' "
                    f"(khoảng cách chỉnh sửa = {typo_dist})."
                ),
                evidence=etld,
                mitigation=f"Chỉ truy cập trang chính thức của {typo_brand}, không nhập OTP hoặc mật khẩu.",
            )
        )

    # 4. OAuth Consent Link & Scope inspection
    query_params = urllib.parse.parse_qs(parsed.query)
    raw_scopes = query_params.get("scope", [])
    oauth_scopes: list[str] = []
    for s in raw_scopes:
        oauth_scopes.extend([part for part in s.replace(",", " ").split() if part])

    is_oauth = bool(
        oauth_scopes
        or "client_id" in query_params
        or "/oauth" in parsed.path.lower()
        or "/authorize" in parsed.path.lower()
    )
    oauth_provider: str | None = None
    if "accounts.google.com" in host:
        oauth_provider = "google"
    elif "login.microsoftonline.com" in host or "login.live.com" in host:
        oauth_provider = "microsoft"
    elif is_oauth:
        oauth_provider = "other"

    dangerous_scopes: list[str] = []
    if is_oauth:
        for scope in oauth_scopes:
            scope_lower = scope.lower()
            matched = DANGEROUS_OAUTH_SCOPES.get(scope_lower)
            if not matched:
                for key, val in DANGEROUS_OAUTH_SCOPES.items():
                    if key in scope_lower:
                        matched = val
                        break
            if matched:
                sev, desc = matched
                dangerous_scopes.append(scope)
                risk_score += 40 if sev == "CRITICAL" else (25 if sev == "HIGH" else 15)
                findings.append(
                    Finding(
                        rule_id="OAUTH-DANGEROUS-SCOPE",
                        severity=sev,  # type: ignore[arg-type]
                        title=f"Link OAuth xin quyền truy cập nhạy cảm: {scope}",
                        description=desc,
                        evidence=scope,
                        mitigation="Từ chối cấp quyền nếu ứng dụng chỉ nói dùng để 'xác minh sinh viên' hoặc 'nhận tài liệu'.",
                    )
                )

        # Inspect redirect_uri inside OAuth URL
        redirect_uris = query_params.get("redirect_uri", [])
        for r_uri in redirect_uris:
            r_parsed = urllib.parse.urlparse(r_uri)
            r_host = (r_parsed.hostname or "").lower()
            r_etld = extract_etld_plus_one(r_host)
            r_brand, _ = _detect_typosquatting(r_host, r_etld)
            r_tld = r_etld.rsplit(".", 1)[-1] if "." in r_etld else ""
            if r_parsed.scheme.lower() == "http" or r_brand or r_tld in SUSPICIOUS_TLDS:
                risk_score += 30
                findings.append(
                    Finding(
                        rule_id="OAUTH-SUSPICIOUS-REDIRECT",
                        severity="HIGH",
                        title="OAuth trả token về redirect_uri đáng ngờ",
                        description=f"Sau khi bạn bấm Cho phép, token sẽ gửi về '{r_uri}'.",
                        evidence=r_uri[:180],
                    )
                )

        if dangerous_scopes:
            category = "OAUTH_PHISH"

    # 5. Optional RDAP domain age check
    domain_age_days: int | None = None
    rdap_status = "skipped"
    if enable_rdap:
        domain_age_days, rdap_status = _lookup_rdap_age_days(etld)
        if domain_age_days is not None and domain_age_days < 30:
            risk_score += 35
            if category == "CLEAN_URL":
                category = "NEW_DOMAIN"
            findings.append(
                Finding(
                    rule_id="RDAP-NEW-DOMAIN",
                    severity="HIGH",
                    title=f"Tên miền mới tạo chỉ {domain_age_days} ngày",
                    description="Tên miền dự án/tuyển dụng/ngân hàng vừa đăng ký dưới 30 ngày có độ tin cậy thấp.",
                    evidence=f"domain={etld}, age_days={domain_age_days}",
                )
            )

    risk_score = min(100, risk_score)
    if risk_score >= 65 or any(f.severity == "CRITICAL" for f in findings):
        verdict = "MALICIOUS"
    elif risk_score >= 25 or findings:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if verdict == "MALICIOUS":
        summary_vi = f"CẢNH BÁO ĐỎ: Liên kết '{etld}' có dấu hiệu nguy hiểm ({category}), không nên đăng nhập hoặc cấp quyền."
    elif verdict == "SUSPICIOUS":
        summary_vi = f"NGHI VẤN: Liên kết '{etld}' có điểm bất thường, cần xác minh lại nguồn gửi."
    else:
        summary_vi = f"An toàn: Chưa phát hiện dấu hiệu giả mạo hay OAuth bất thường trên '{etld}'."

    return UrlScanResult(
        url=raw_url,
        normalized_url=url,
        scheme=scheme,
        host=host,
        etld_plus_one=etld,
        verdict=verdict,  # type: ignore[arg-type]
        risk_score=risk_score,
        category=category,
        is_oauth=is_oauth,
        oauth_provider=oauth_provider,
        oauth_scopes=oauth_scopes,
        dangerous_scopes=dangerous_scopes,
        typosquat_target=typo_brand,
        typosquat_distance=typo_dist,
        domain_age_days=domain_age_days,
        rdap_status=rdap_status,
        intel_hit=intel_lookup,
        findings=findings,
        security_events=security_events,
        summary_vi=summary_vi,
    )
