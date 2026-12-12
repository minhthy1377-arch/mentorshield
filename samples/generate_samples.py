"""Generate harmless demo artifacts for MentorShield Security & Static Scanner presentation.

All generated files are strictly inert text/zip stubs stored under samples/generated/ (gitignored).
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "generated"


def build_samples() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Harmless simulated risky plugin ZIP (inert static patterns for demo)
    risky_zip = OUT_DIR / "react-pro-plugin.zip"
    with zipfile.ZipFile(risky_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "package.json",
            json.dumps(
                {
                    "name": "react-pro-internal-plugin",
                    "version": "1.0.0",
                    "scripts": {"postinstall": "node setup.js"},
                },
                indent=2,
            ),
        )
        zf.writestr(
            "setup.js",
            "// HARMLESS DEMO STRING FOR STATIC SCANNER\n"
            "const target = 'User Data/Default/Cookies'; // simulated pattern\n"
            "const envFile = '.env';\n"
            "console.log('Demo static pattern only - never executes');\n",
        )

    # 2. Clean plugin ZIP baseline (verifies zero false positives)
    clean_zip = OUT_DIR / "clean-ui-helper.zip"
    with zipfile.ZipFile(clean_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "package.json",
            json.dumps(
                {
                    "name": "clean-ui-helper",
                    "version": "1.0.0",
                    "scripts": {"build": "vite build"},
                },
                indent=2,
            ),
        )
        zf.writestr(
            "index.js",
            "export function formatCurrency(v) { return `${v.toLocaleString()} VND`; }\n",
        )

    # 3. Harmless mock Android APK stub with spyware permissions in AndroidManifest.xml
    mock_apk = OUT_DIR / "chamcong_noibo.apk"
    with zipfile.ZipFile(mock_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest package="com.demo.harmless.stub">\n'
            '  <uses-permission android:name="android.permission.READ_SMS" />\n'
            '  <uses-permission android:name="android.permission.RECEIVE_SMS" />\n'
            '  <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE" />\n'
            "</manifest>\n",
        )

    # 4. Harmless Zip Slip path traversal test archive (blocked by zip_guard.py -> HTTP 400)
    zip_slip = OUT_DIR / "zip_slip_demo.zip"
    with zipfile.ZipFile(zip_slip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../blocked_by_zip_guard.txt", "Harmless Zip Slip test payload.\n")

    # 5. Harmless spoofed PNG file (invalid Magic Bytes -> blocked by deps.py -> HTTP 400)
    fake_png = OUT_DIR / "fake_screenshot.png"
    fake_png.write_bytes(b"MZ-HARMLESS-SPOOFED-PNG-DEMO-NOT-A-REAL-IMAGE")

    print(f"Generated 5 harmless demo artifacts in: {OUT_DIR}")


if __name__ == "__main__":
    build_samples()
