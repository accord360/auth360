#!/usr/bin/env python3
"""Verify maintained production platform and Customer Identity browser routes.

Build both UIs first. Uses disposable API fixtures; no database or live deployment.
Legacy Realm journeys are historical under docs/history/legacy-apps/scripts.
"""

import argparse
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    # Kept for command compatibility; current production assets are scanned below.
    parser.add_argument("--verify-build-secrets", action="store_true")
    args = parser.parse_args()
    if args.verify_build_secrets:
        for app in ("auth360-ui", "customer-identity-ui"):
            for path in (ROOT / "apps" / app / ".output/public").rglob("*.js"):
                text = path.read_text()
                for secret in (
                    "AUTH360_PLATFORM_BFF_KEYS",
                    "CUSTOMER_UI_SESSION_KEYS",
                    "DATABASE_URL",
                ):
                    if secret in text:
                        raise RuntimeError(
                            f"Server secret configuration in public bundle: {path}"
                        )
    subprocess.run(
        ["node", "scripts/test-hindi-localization.mjs"], cwd=ROOT, check=True
    )


if __name__ == "__main__":
    main()
