"""Aggregate benchmarks/runs/*.json into per-config records and a comparison table."""
from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "benchmarks" / "runs"
BENCH = ROOT / "benchmarks"


def load_runs() -> list[dict]:
    records = []
    for path in sorted(RUNS.glob("*.json")):
        records.append(json.loads(path.read_text(encoding="utf-8")))
    return records


def median(values):
    clean = [v for v in values if v is not None]
    return round(statistics.median(clean), 3) if clean else None


def summarise(records: list[dict]) -> dict:
    solved = [r for r in records if r["success"]["passed"]]
    durations = [r["wall_s"] for r in records]
    uncached = [r["input_tokens"] - (r["cached_input_tokens"] or 0)
                if r["input_tokens"] is not None else None for r in records]
    return {
        "config": records[0]["config"] if records else None,
        "runs": len(records),
        "solved": len(solved),
        "success_rate": round(len(solved) / len(records), 3) if records else None,
        "median_wall_s": median(durations),
        "p95_wall_s": round(sorted(durations)[max(0, int(len(durations) * 0.95) - 1)], 3) if durations else None,
        "median_input_tokens": median([r["input_tokens"] for r in records]),
        "median_cached_input_tokens": median([r["cached_input_tokens"] for r in records]),
        "median_uncached_input_tokens": median(uncached),
        "median_output_tokens": median([r["output_tokens"] for r in records]),
        "median_reasoning_tokens": median([r["reasoning_output_tokens"] for r in records]),
        "median_total_tokens": median([r["total_tokens"] for r in records]),
        "median_mcp_tool_calls": median([r["mcp_tool_calls"] for r in records]),
        "median_model_turns": median([r["model_turns"] for r in records]),
        "cache_ratio": (
            round(sum(r["cached_input_tokens"] or 0 for r in records)
                  / sum(r["input_tokens"] for r in records if r["input_tokens"]), 3)
            if any(r["input_tokens"] for r in records) else None
        ),
        "cost_usd": "unavailable",
        "cost_note": "ChatGPT plan, not per-token billing; apply your own rates to the token columns.",
    }


def main() -> int:
    records = load_runs()
    if not records:
        raise SystemExit("no runs found in benchmarks/runs")

    by_config = defaultdict(list)
    for record in records:
        by_config[record["config"]].append(record)

    for config, group in by_config.items():
        # The deliverable name for the control arm is agent-baseline.json.
        name = "baseline" if config == "control" else config
        (BENCH / f"agent-{name}.json").write_text(
            json.dumps({"config": config, "summary": summarise(group),
                        "runs": sorted(group, key=lambda r: (r["task"], r["replicate"]))},
                       indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    table = []
    for record in sorted(records, key=lambda r: (r["task"], r["config"])):
        uncached = (record["input_tokens"] - (record["cached_input_tokens"] or 0)
                    if record["input_tokens"] is not None else None)
        table.append({
            "task": record["task"],
            "config": record["config"],
            "success": record["success"]["passed"],
            "wall_s": record["wall_s"],
            "input_tokens": record["input_tokens"],
            "cached_input_tokens": record["cached_input_tokens"],
            "uncached_input_tokens": uncached,
            "output_tokens": record["output_tokens"],
            "reasoning_tokens": record["reasoning_output_tokens"],
            "total_tokens": record["total_tokens"],
            "mcp_tool_calls": record["mcp_tool_calls"],
            "model_turns": record["model_turns"],
        })

    with (BENCH / "comparison.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(table[0]))
        writer.writeheader()
        writer.writerows(table)

    comparison = {
        "generated_from": "benchmarks/runs/*.json",
        "summary": {config: summarise(group) for config, group in by_config.items()},
        "per_task": table,
        "unavailable_metrics": [
            "cost_usd (plan billing, no per-token price exposed)",
            "kv_cache_hit_rate (provider does not expose it; cached_input_tokens is a proxy)",
            "time_to_first_token",
            "cpu_percent_per_run",
        ],
    }
    (BENCH / "comparison.json").write_text(
        json.dumps(comparison, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(comparison["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
