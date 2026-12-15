"""Measure what the HUD + outbound DLP add per tool call (tokens and time).

The HUD cannot be switched off at runtime, so this measures its parts directly:
the trailer token cost, the accounting pass and the outbound filter latency.
"""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

from codeine.hud import SessionHudTracker, encoder
from codeine.outbound import guard_outbound_context, sanitize_external_input

ROOT = Path(__file__).resolve().parents[1]
WEB_BODY = (ROOT / "src" / "codeine" / "server.py").read_text(encoding="utf-8")[:12000]


def tokens(text: str) -> int:
    return len(encoder().encode_ordinary(text))


def median_ms(fn, runs: int = 20) -> float:
    timings = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        timings.append((time.perf_counter() - start) * 1000)
    return round(statistics.median(timings), 3)


def main() -> int:
    body_tokens = tokens(WEB_BODY)
    trailer = SessionHudTracker().finish(WEB_BODY, 0, "read symbol", {})
    trailer_line = trailer.splitlines()[-1]
    fresh = SessionHudTracker()
    report = {
        "kind": "hud_and_outbound_overhead",
        "body_tokens": body_tokens,
        "trailer_line": trailer_line,
        "trailer_tokens": tokens(trailer_line),
        "trailer_overhead_pct": round(100 * tokens(trailer_line) / body_tokens, 2),
        "finish_median_ms": median_ms(lambda: SessionHudTracker().finish(
            WEB_BODY[:4000], 0, "read symbol", {})),
        "sanitize_external_input_median_ms": median_ms(
            lambda: sanitize_external_input(WEB_BODY, external=False)),
        "guard_outbound_context_median_ms": median_ms(
            lambda: guard_outbound_context(WEB_BODY)),
        "notes": [
            "tiktoken o200k_base, exact token counts, not chars/4.",
            "HUD is always on: 'with vs without' is measured on its parts, not by a flag.",
            "Body is the first 12 kB of server.py, used as a representative tool result.",
        ],
    }
    out = ROOT / "benchmarks" / "hud-overhead.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
