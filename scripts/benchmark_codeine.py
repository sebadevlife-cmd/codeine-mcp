"""Deterministic local Codeine microbenchmarks (no model, no network).

Reports token-cost proxies, stdio tool-schema overhead and warm/cold timings.
This is NOT an end-to-end agent benchmark. All inputs are synthetic.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import shutil
import asyncio
import json
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

from codeine import app, indexer, runner, server
from codeine.hud import encoder

NEW_TOOLS = {"check_package_cti", "scan_repo_iocs", "sanitize_external_input"}


def tokens(value: str) -> int:
    return len(encoder().encode_ordinary(value))


def timed(fn, runs: int = 15):
    timings = []
    result = None
    for _ in range(runs):
        start = time.perf_counter()
        result = fn()
        timings.append((time.perf_counter() - start) * 1000)
    return result, timings


def percentile(values, fraction):
    """Nearest-rank percentile; sample sizes here do not support p99."""
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(fraction * len(ordered)) - 1))
    return round(ordered[index], 3)


def metric(name: str, action, original: str, runs: int = 15):
    result, timings = timed(action, runs)
    if not isinstance(result, str):
        raise TypeError(f"{name} must return text")
    raw_tokens = tokens(original)
    result_tokens = tokens(result)
    return {
        "task": name,
        "runs": len(timings),
        "median_ms": round(statistics.median(timings), 3),
        "p95_ms": percentile(timings, 0.95),
        "min_ms": round(min(timings), 3),
        "p99_note": "not reported: fewer than 100 samples",
        "raw_reference_tokens": raw_tokens,
        "tool_result_tokens": result_tokens,
        "reference_reduction_pct": (
            round(100 * (1 - result_tokens / raw_tokens), 1) if raw_tokens else None
        ),
        "reference_note": "raw context proxy, not identical task or model cost",
    }


async def schema_tokens():
    app.register_all()
    tools = await server.mcp.list_tools()
    if len(tools) != 18:
        raise AssertionError(f"Expected 18 tools, got {len(tools)}")
    def encode_tools(subset):
        return tokens(json.dumps(
            [tool.model_dump(exclude_none=True) for tool in subset],
            ensure_ascii=False, sort_keys=True,
        ))
    original = [tool for tool in tools if tool.name not in NEW_TOOLS]
    return {
        "registered_tools": len(tools),
        "old_tool_count": len(original),
        "all_18_schema_tokens": encode_tools(tools),
        "legacy_15_schema_tokens": encode_tools(original),
        "incremental_schema_tokens": encode_tools(tools) - encode_tools(original),
        "note": "complete JSON schemas; no agent prompt caching measured",
    }


def make_fixture(root: Path) -> list[Path]:
    pkg = root / "pkg"
    pkg.mkdir()
    paths = []
    for i in range(80):
        path = pkg / f"module_{i}.py"
        lines = [f"def worker_{i}(x):", f"    return x + {i}", ""]
        for j in range(12):
            lines.extend([
                f"def helper_{i}_{j}(value):",
                f"    # representative source context {i}/{j}",
                f"    return worker_{i}(value) + {j}", "",
            ])
        path.write_text("\n".join(lines), encoding="utf-8")
        paths.append(path)
    return paths


def run():
    report = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "type": "offline_microbenchmark",
        "scope": "synthetic AST search/read, log pruning, MCP schema",
        "limitations": [
            "No LLM or agent used; total task token use and KV-cache hit rate are unknown.",
            "Raw source and log size are reference proxies, not controlled baselines.",
            "No live CTI provider access or Windows client installation measured.",
        ],
        "schemas": asyncio.run(schema_tokens()),
        "cases": [],
    }
    with tempfile.TemporaryDirectory(prefix="codeine-bench-") as dirname:
        root = Path(dirname)
        paths = make_fixture(root)
        raw_all = "\n".join(p.read_text(encoding="utf-8") for p in paths)
        start = time.perf_counter()
        indexed = indexer.ensure_index(root)
        report["cold_index_ms"] = round((time.perf_counter() - start) * 1000, 3)
        report["indexed_symbols"] = indexed["symbols"]
        _, warm = timed(lambda: indexer.ensure_index(root))
        report["warm_index_median_ms"] = round(statistics.median(warm), 3)
        report["warm_index_p95_ms"] = percentile(warm, 0.95)
        report["cold_index_runs"] = 1
        module = paths[42].read_text(encoding="utf-8")
        cases = [
            ("repo_map", lambda: server.repo_map(str(root), 1500), raw_all),
            ("search_symbols", lambda: server.search_symbols(
                "worker_42", workspace_root=str(root)), raw_all),
            ("read_symbol", lambda: server.read_symbol(
                "worker_42", "pkg/module_42.py", str(root)), module),
            ("search_text", lambda: server.search_text(
                "representative source context 42/7", workspace_root=str(root),
                glob="*.py"), raw_all),
        ]
        for name, action, reference in cases:
            report["cases"].append(metric(name, action, reference))
        edit_file = root / "edit.py"
        edit_source = ("def target():\n    return 0\n\n"
                       + "\n".join(f"def sibling_{i}():\n    return {i}\n"
                                    for i in range(120)))
        edit_file.write_text(edit_source, encoding="utf-8")
        def patch_action():
            result = server.surgical_patch(
                "edit.py", "target", "def target():\n    return 42",
                workspace_root=str(root))
            if not result.startswith("[PATCHED]"):
                raise AssertionError("Synthetic patch failed: " + result)
            return result
        report["cases"].append(metric("surgical_patch", patch_action, edit_source))
        raw_log = "\n".join(
            f"progress: operation {i:04d} completed successfully" for i in range(800)
        ) + "\n238 passed in 6.94s\n"
        report["cases"].append(metric(
            "log_pruning",
            lambda: "\n".join(runner.summarize_success(
                runner.clean_lines(raw_log), tail_n=15)),
            raw_log,
        ))
        try:
            import click
        except ImportError:
            report["click_fixture"] = {"status": "not installed"}
        else:
            # Real library fixture, without writing indexes into site-packages.
            click_src = Path(click.__file__).resolve().parent
            copied = root / "click_fixture"
            shutil.copytree(
                click_src, copied,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            start = time.perf_counter()
            indexed_click = indexer.ensure_index(copied)
            indexed_ms = round((time.perf_counter() - start) * 1000, 3)
            qualified = server.read_symbol(
                "Group.invoke", "core.py", str(copied))
            if "Symbol 'Group.invoke' not found" in qualified or "[ERROR]" in qualified:
                raise AssertionError("Group.invoke not resolved on real click code")
            report["click_fixture"] = {
                "status": "ok",
                "click_version": importlib.metadata.version("click"),
                "indexed_symbols": indexed_click["symbols"],
                "cold_index_ms": indexed_ms,
                "candidate_invoke_callers": len(indexer.find_callers(copied, "invoke")),
                "qualified_read_tokens": tokens(qualified),
                "note": "caller candidates, not verified ground truth of Claude's prior click run",
            }
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run()
    body = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body + "\n", encoding="utf-8")
    print(body)


if __name__ == "__main__":
    main()
