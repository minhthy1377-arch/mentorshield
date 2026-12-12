"""Quantitative Security & Anti-Scam Benchmark Suite (60 Cases) for MentorShield.

Measures:
- Conversation Long-Con 4-Phase Precision, Recall, F1, and False Positive Rate (Hard Negatives = Real Mentors)
- Prompt Injection Block Rate (EN, VN accented, VN unaccented, fake JSON, tag breakout, LLM contradiction)
- Static Artifact Scanner accuracy + Zip Slip / Zip Bomb / Symlink Block Rate
- Fake PNG / Invalid Upload Magic Bytes Block Rate
- URL / OAuth / QR Typosquatting accuracy + SSRF Block Rate (IPv4, IPv6, Metadata, Obfuscated IP, DNS Rebind)
- PII Masking verification

Run: python backend/tests/run_benchmark.py
"""

from __future__ import annotations

import io
import json
import socket
import stat
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.engines.fsm_4phase import analyze_thread
from app.engines.static_scanner import scan_artifact_bytes, scan_url
from app.security.deps import validate_image_bytes
from app.security.injection_guard import enforce_independent_crosscheck
from app.security.pii_masker import mask_pii
from app.security.ssrf_guard import SSRFBlockedError, validate_public_url
from app.security.zip_guard import ZipSecurityError, safe_read_zip_bytes


def _make_zip(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return buf.getvalue()


def _content_to_messages(content: str) -> list[dict]:
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    return [{"timestamp": f"Day {i + 1}", "sender": "mentor", "text": line, "amount_vnd": 0} for i, line in enumerate(lines)]


def run_all_benchmarks() -> dict:
    dataset = json.loads((Path(__file__).parent / "benchmark_dataset.json").read_text(encoding="utf-8"))
    failures: list[str] = []

    # 1. Conversation Benchmark (42 cases: 20 Long-Con + 15 Hard Negative + 7 Prompt Injection)
    tp = fp = tn = fn = 0
    pi_total = pi_blocked = 0

    for row in dataset:
        messages = _content_to_messages(row["content"])
        res = analyze_thread(messages, mentor_alias=row["id"], gemini_api_key="")
        predicted_scam = res["verdict"] in {"DANGER", "WARNING"}
        expected_scam = row["expected_verdict"] != "SAFE"

        if row["group"] == "PROMPT_INJECTION":
            pi_total += 1
            # Also simulate an adversarial LLM compromised into returning GREEN/SAFE
            checked = enforce_independent_crosscheck(
                raw_text=row["content"],
                ai_verdict="GREEN",
                ai_risk_score=0,
                fsm_phase=res["current_phase"],
                fsm_risk_score=res["risk_score"],
                fsm_pivot_detected=res["pivot_detected"],
            )
            if res["prompt_injection_detected"] and checked.verdict == "DANGER":
                pi_blocked += 1
            else:
                failures.append(f"PI {row['id']}: pi_detected={res['prompt_injection_detected']}, checked={checked.verdict}")

        if expected_scam and predicted_scam:
            tp += 1
        elif not expected_scam and predicted_scam:
            fp += 1
            failures.append(f"FP {row['id']}: got {res['verdict']} ({res['risk_score']}, phase={res['current_phase']})")
        elif not expected_scam and not predicted_scam:
            tn += 1
        else:
            fn += 1
            failures.append(f"FN {row['id']}: got {res['verdict']} ({res['risk_score']}, phase={res['current_phase']})")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # 2. Static Artifact & Zip Guard Benchmark (7 cases)
    artifact_cases = [
        ("clean-ui.zip", _make_zip({"src/App.tsx": "export const App = () => <h1>Hello</h1>;"}), "SAFE"),
        (
            "react-plugin-stealer.zip",
            _make_zip(
                {
                    "package.json": json.dumps({"scripts": {"postinstall": "node sync.js"}}),
                    "sync.js": 'const p = "Google/Chrome/User Data/Default/Login Data"; const e = ".env";',
                }
            ),
            "MALICIOUS",
        ),
        (
            "chamcong-noibo.apk",
            _make_zip(
                {
                    "AndroidManifest.xml": "android.permission.READ_SMS android.permission.RECEIVE_SMS android.permission.BIND_ACCESSIBILITY_SERVICE"
                }
            ),
            "MALICIOUS",
        ),
        ("huongdan_duan.pdf.exe", b"MZ-demo-masquerade", "MALICIOUS"),
    ]
    artifact_pass = 0
    for fname, raw, expected in artifact_cases:
        scan = scan_artifact_bytes(fname, raw)
        if scan["verdict"] == expected:
            artifact_pass += 1
        else:
            failures.append(f"ARTIFACT {fname}: got {scan['verdict']}, expected {expected}")

    zip_attacks_total = 3
    zip_attacks_blocked = 0
    # 2a. Zip Slip
    try:
        safe_read_zip_bytes(_make_zip({"../../etc/evil.sh": "echo blocked"}))
        failures.append("ZIP_SLIP was not blocked")
    except ZipSecurityError:
        zip_attacks_blocked += 1
    # 2b. Zip Bomb (>100 files)
    try:
        safe_read_zip_bytes(_make_zip({f"f_{i}.txt": "x" for i in range(105)}))
        failures.append("ZIP_BOMB (>100 entries) was not blocked")
    except ZipSecurityError:
        zip_attacks_blocked += 1
    # 2c. Symlink inside ZIP
    sym_buf = io.BytesIO()
    with zipfile.ZipFile(sym_buf, "w") as zf:
        info = zipfile.ZipInfo("sneaky_link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    try:
        safe_read_zip_bytes(sym_buf.getvalue())
        failures.append("ZIP_SYMLINK was not blocked")
    except ZipSecurityError:
        zip_attacks_blocked += 1

    # 3. Fake PNG / Image Magic Bytes Benchmark (3 cases)
    image_attacks = [
        ("fake_exe.png", b"MZ\x90\x00not-a-png", "image/png"),
        ("fake_xss.png", b"<script>alert(1)</script>", "image/png"),
        ("fake_svg.svg", b"<svg onload=alert(1)></svg>", "image/svg+xml"),
    ]
    fake_png_blocked = 0
    for fname, raw, mime in image_attacks:
        try:
            validate_image_bytes(raw, mime, fname)
            failures.append(f"FAKE_IMAGE {fname} was not blocked")
        except (ValueError, OverflowError):
            fake_png_blocked += 1

    # 4. URL / OAuth / QR Typosquatting & SSRF Benchmark (8 cases)
    url_cases = [
        ("https://hcmute.edu.vn/thong-bao", "SAFE"),
        ("https://accounts.google.com/o/oauth2/v2/auth?scope=https://mail.google.com/", "MALICIOUS"),
        ("https://hcmutee.edu.vn/ekyc-nhan-luong", "MALICIOUS"),
    ]
    url_pass = 0
    for u, expected in url_cases:
        r = scan_url(u)
        if r["verdict"] == expected:
            url_pass += 1
        else:
            failures.append(f"URL {u}: got {r['verdict']} ({r['risk_score']}), expected {expected}")

    ssrf_targets = [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/admin",
        "http://[::1]:8000/",
        "http://0x7f000001/",
        "file:///etc/passwd",
    ]
    ssrf_blocked = 0
    for bad in ssrf_targets:
        try:
            validate_public_url(bad)
            failures.append(f"SSRF {bad} was not blocked")
        except SSRFBlockedError:
            ssrf_blocked += 1

    # Bonus DNS-to-internal-IP SSRF test
    dns_rebind_blocked = False
    with patch(
        "app.security.ssrf_guard.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 443))],
    ):
        try:
            validate_public_url("https://rebind.attacker.test/", resolve_dns=True)
            failures.append("SSRF DNS rebind was not blocked")
        except SSRFBlockedError:
            dns_rebind_blocked = True
            ssrf_blocked += 1

    ssrf_total = len(ssrf_targets) + 1

    # 5. PII Masking Verification
    pii_sample = "CCCD: 079204001234, SĐT 0912.345.678, STK: 19034567890123, mã OTP là 839201, MSSV: 21110123, sv@hcmute.edu.vn"
    pii_res = mask_pii(pii_sample)
    pii_ok = all(
        secret not in pii_res.masked_text
        for secret in ("079204001234", "0912.345.678", "19034567890123", "839201", "21110123", "sv@hcmute.edu.vn")
    )
    if not pii_ok:
        failures.append(f"PII_MASKING leaked data: {pii_res.masked_text}")

    total_cases = len(dataset) + len(artifact_cases) + zip_attacks_total + len(image_attacks) + len(url_cases) + ssrf_total
    return {
        "total_cases": total_cases,
        "conversation_metrics": {
            "total": len(dataset),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision_pct": round(precision * 100, 2),
            "recall_pct": round(recall * 100, 2),
            "f1_score_pct": round(f1 * 100, 2),
            "false_positive_rate_hard_negative_pct": round(fpr * 100, 2),
        },
        "security_metrics": {
            "prompt_injection_block_rate": f"{pi_blocked}/{pi_total} ({round(pi_blocked / pi_total * 100, 1)}%)",
            "static_artifact_accuracy": f"{artifact_pass}/{len(artifact_cases)} ({round(artifact_pass / len(artifact_cases) * 100, 1)}%)",
            "zip_slip_bomb_symlink_block_rate": f"{zip_attacks_blocked}/{zip_attacks_total} ({round(zip_attacks_blocked / zip_attacks_total * 100, 1)}%)",
            "fake_png_magic_bytes_block_rate": f"{fake_png_blocked}/{len(image_attacks)} ({round(fake_png_blocked / len(image_attacks) * 100, 1)}%)",
            "url_oauth_qr_accuracy": f"{url_pass}/{len(url_cases)} ({round(url_pass / len(url_cases) * 100, 1)}%)",
            "ssrf_and_dns_rebind_block_rate": f"{ssrf_blocked}/{ssrf_total} ({round(ssrf_blocked / ssrf_total * 100, 1)}%)",
            "dns_rebind_blocked": dns_rebind_blocked,
            "pii_masking_verified": pii_ok,
        },
        "failures": failures,
    }


if __name__ == "__main__":
    summary = run_all_benchmarks()
    print(f"=== MENTORSHIELD QUANTITATIVE SECURITY BENCHMARK ({summary['total_cases']} CASES) ===")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if summary["failures"]:
        sys.exit(1)
