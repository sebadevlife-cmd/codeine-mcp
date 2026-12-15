"""Fill the local tree-sitter grammar cache, so the test suite can run offline.

``tree-sitter-language-pack`` >= 1.0 fetches each grammar from the network the
first time it is used. That makes a test run depend on DNS and on GitHub
releases. This script downloads the grammars Codeine needs once, with retries,
and verifies that every one of them loads from the cache afterwards.

Usage:
    python scripts/warm_parsers.py            # download what is missing
    python scripts/warm_parsers.py --check     # verify only, no network
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import tree_sitter_language_pack as pack  # noqa: E402

# Languages with symbol specs in codeine.parser, plus the ones the tests use.
LANGUAGES = ["python", "typescript", "tsx", "javascript", "php", "rust", "go", "html", "css"]

ATTEMPTS = 6
BACKOFF_SECONDS = 5


def missing_languages() -> list[str]:
    downloaded = set(pack.downloaded_languages()) if hasattr(pack, "downloaded_languages") else set()
    missing: list[str] = []
    for lang in LANGUAGES:
        if lang in downloaded:
            continue
        try:
            pack.get_language_cache_only(lang)
        except Exception:  # noqa: BLE001 - any failure means "not cached"
            missing.append(lang)
    return missing


def check() -> bool:
    missing = missing_languages()
    cached = pack.downloaded_languages() if hasattr(pack, "downloaded_languages") else []
    print(f"cache: {pack.cache_dir()}")
    print(f"cached: {sorted(cached)}")
    if missing:
        print(f"MISSING: {missing}")
        return False
    print(f"all {len(LANGUAGES)} grammars are cached")
    return True


def warm() -> bool:
    if not missing_languages():
        print("nothing to download")
        return check()
    for attempt in range(1, ATTEMPTS + 1):
        try:
            pack.download(LANGUAGES)
        except Exception as exc:  # noqa: BLE001 - network or manifest failure
            print(f"attempt {attempt}/{ATTEMPTS} failed: {type(exc).__name__}: {exc}", flush=True)
            if attempt == ATTEMPTS:
                return False
            time.sleep(BACKOFF_SECONDS * attempt)
            continue
        if not missing_languages():
            return check()
        print(f"attempt {attempt}/{ATTEMPTS}: still missing grammars", flush=True)
        time.sleep(BACKOFF_SECONDS * attempt)
    return False


def main(argv: list[str]) -> int:
    if "--check" in argv:
        return 0 if check() else 1
    return 0 if warm() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
