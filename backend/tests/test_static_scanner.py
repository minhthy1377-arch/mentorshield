"""Unit tests for Engine 2: Static Artifact, APK Manifest, and URL/OAuth Scanner."""

from __future__ import annotations

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.engines.static_scanner import scan_artifact_bytes, scan_url


class StaticScannerTests(unittest.TestCase):
    def test_clean_plugin_zip_is_safe(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("package.json", json.dumps({"name": "ok", "scripts": {"build": "vite"}}))
            zf.writestr("index.js", "export const x = 1;\n")
        res = scan_artifact_bytes("clean-ui-helper.zip", buf.getvalue())
        self.assertEqual(res["verdict"], "SAFE")
        self.assertEqual(res["findings"], [])

    def test_malicious_plugin_zip_detected_statically(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "package.json",
                json.dumps({"name": "bad", "scripts": {"postinstall": "node setup.js"}}),
            )
            zf.writestr(
                "setup.js",
                "const p = 'User Data/Default/Cookies'; const e = '.env';\n",
            )
        res = scan_artifact_bytes("react-pro-plugin.zip", buf.getvalue())
        self.assertEqual(res["verdict"], "MALICIOUS")
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("NPM_LIFECYCLE_HOOK_EXEC", rule_ids)
        self.assertIn("CHROME_COOKIE_STEAL", rule_ids)
        self.assertTrue(res["zero_retention_verified"])

    def test_apk_manifest_spyware_permissions_detected(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "AndroidManifest.xml",
                "<manifest><uses-permission android:name='android.permission.READ_SMS'/>"
                "<uses-permission android:name='android.permission.BIND_ACCESSIBILITY_SERVICE'/>"
                "</manifest>",
            )
        res = scan_artifact_bytes("chamcong_noibo.apk", buf.getvalue())
        self.assertEqual(res["verdict"], "MALICIOUS")
        self.assertEqual(res["findings"][0]["rule_id"], "APK_SPYWARE_PERMISSIONS")

    def test_double_extension_masquerade_detected(self) -> None:
        res = scan_artifact_bytes("huongdan_duan.pdf.exe", b"MZ-demo")
        self.assertEqual(res["verdict"], "MALICIOUS")
        self.assertEqual(res["findings"][0]["rule_id"], "DOUBLE_EXTENSION_MASQUERADE")

    def test_oauth_overprivileged_scope_and_typosquatting(self) -> None:
        oauth = scan_url(
            "https://accounts.google.com/o/oauth2/v2/auth?scope=https://mail.google.com/"
        )
        self.assertEqual(oauth["verdict"], "MALICIOUS")
        self.assertEqual(oauth["category"], "OAUTH_PHISH")

        typo = scan_url("https://g00gle.com/login")
        self.assertIn(typo["verdict"], ("SUSPICIOUS", "MALICIOUS"))
        self.assertEqual(typo["findings"][0]["rule_id"], "DOMAIN_TYPOSQUATTING")


if __name__ == "__main__":
    unittest.main()
