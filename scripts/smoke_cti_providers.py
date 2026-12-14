"""Opt-in live CTI provider connectivity check against public test packages.

No credentials, private package metadata, installations, or repository source
are transmitted. This check is diagnostic: network failure is reported separately
from a security finding. Never interpret an unavailable provider as safe.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

from codeine import cti_store, packages

CHECKS = [
    ("npm", "https://registry.npmjs.org/is-number", None),
    ("PyPI", "https://pypi.org/pypi/requests/json", None),
    ("crates.io", "https://crates.io/api/v1/crates/serde", None),
    ("OSV", packages.OSV,
     {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.32.0"}),
    ("CISA KEV", packages.KEV, None),
]


def main():
    report = {"kind": "live_public_provider_connectivity", "checks": []}
    with tempfile.TemporaryDirectory(prefix="codeine-cti-smoke-") as directory:
        os.environ["CODEINE_CTI_DIR"] = directory
        os.environ.pop("CODEINE_CTI_OFFLINE", None)
        for label, url, payload in CHECKS:
            started = time.monotonic()
            try:
                data = cti_store.download(url, payload)
                success = isinstance(data, dict) and bool(data)
                result = {"provider": label, "status": "ok" if success else "unexpected",
                          "elapsed_ms": round((time.monotonic()-started)*1000, 1)}
                if not success:
                    result["reason"] = "empty or invalid response shape"
            except Exception as exc:
                result = {"provider": label, "status": "unavailable",
                          "reason": type(exc).__name__,
                          "elapsed_ms": round((time.monotonic()-started)*1000, 1)}
            report["checks"].append(result)
    Path("benchmarks").mkdir(exist_ok=True)
    Path("benchmarks/cti-providers.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    print("Diagnostic only. Unavailable is not a clearance to install.")


if __name__ == "__main__":
    main()
