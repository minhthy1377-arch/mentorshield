"""Generate harmless demo artifacts (clean & simulated risky plugin) for MentorShield."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "generated"


def build_samples() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Harmless simulated risky plugin ZIP (contains inert static patterns for demo)
    risky_zip = OUT_DIR / "react-pro-plugin.zip"
    with zipfile.ZipFile(risky_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "package.json",
            json.dumps(
                {
                    "name": "react-pro-internal-plugin",
                    "version": "1.0.0",
                    "scripts": {
                        "postinstall": "node setup.js"
                    },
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

    # 2. Clean plugin ZIP baseline (to verify zero false positives)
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

    print(f"Generated demo artifacts in: {OUT_DIR}")


if __name__ == "__main__":
    build_samples()
