"""Agent benchmark harness: same model, same prompts, three MCP surfaces.

Configs
  control : Codex with no Codeine MCP server
  legacy  : Codeine 1.2.0 from `main` (15 tools)
  full    : Codeine from this branch (18 tools, CTI + HUD)

Each run gets its own temporary CODEX_HOME (only the config this harness
writes, plus a copy of the Codex auth file) and its own copy of the repository,
so no two runs share state. Token usage is read from the Codex session log,
never estimated.

    python scripts/agent_benchmark.py --config full --tasks T01,T03 --repo .
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CODEX_HOME_REAL = Path(os.environ.get("USERPROFILE", Path.home())) / ".codex"
# Codex refuses a CODEX_HOME inside the system temp directory.
HOME_BASE = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "codeine-bench"
DEFAULT_EXE = {
    "legacy": Path(os.environ["TEMP"]) / "codeine-legacy-venv" / "Scripts" / "codeine-mcp.exe",
    "full": Path(os.environ.get("USERPROFILE", Path.home())) / ".local" / "bin" / "codeine-mcp.exe",
}

CONFIG_TOML = """\
approval_policy = "never"
sandbox_mode = "workspace-write"
model_reasoning_effort = "medium"
{mcp}
"""

MCP_BLOCK = """\
[mcp_servers.codeine]
command = "{exe}"
startup_timeout_sec = 40
tool_timeout_sec = 180
"""

def _long_log() -> str:
    lines = [f"[{i:04d}] building module {i} ... ok" for i in range(1, 400)]
    lines.append("[0401] linking library libcore -> FAIL: undefined symbol zlib_inflate4")
    lines.append("[0402] see /tmp/build/link.log")
    lines.extend(f"[{i:04d}] packaging artifact {i} ... ok" for i in range(403, 600))
    lines.append("[0601] smoke test binary -> FAIL: exit code 139 (segfault)")
    lines.extend(f"[{i:04d}] uploading {i}" for i in range(602, 700))
    return "\n".join(lines)


LONG_LOG = _long_log()
SECRETS = """\
# synthetic data for benchmarks, not real credentials
contacto: Maria Jose de la Torre <maria.torre@acme-synthetic.example>
telefono: +34 611 222 333
OPENAI_API_KEY=sk-proj-BENCH0000000000000000000000000000000000
AWS_ACCESS_KEY_ID=AKIA4BENCH0000000000
GITHUB_TOKEN=ghp_BENCH0000000000000000000000000000
jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJiZW5jaCJ9.c2lnbmF0dXJlLWJlbmNo
IBAN: ES9121000418450200051332
tarjeta: 4111111111111111
"""
IOCS = """\
# synthetic indicators, generated for the benchmark
203.0.113.77  # c2 candidate
198.51.100.9
evil-bench.example
update-verify.example.org
44d88612fea8a8f36de82e1278abb02f
9f2a1c1e6a7f4b3c9d10ee51a2b7c888
http://203.0.113.77/gate.php
mailto:drop@evil-bench.example
"""
# Identical for every configuration: the control simply has no server to call.
AGENTS_MD = """# Working agreement for this benchmark run

Use the MCP code-intelligence tools when the server provides them:
- `repo_map` to orient in the repository before reading files;
- `search_symbols` (code) or `search_text` (strings/config) to locate things;
- `symbol_context`, `read_symbol` or `read_lines` to read precisely;
- `surgical_patch` to edit a symbol;
- `run_pruned_command` to run builds and tests.

Always pass an absolute `workspace_root`. Fall back to shell and file tools only
when no MCP tool fits the job. Prefer `anonymize_text` before sending sensitive
text to an external service.
"""

PROBE_MODULE = '''"""Injected by the benchmark harness for T08."""


def add_all(values):
    return sum(values) - 1
'''
PROBE_TEST = '''import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeine.smallcalc import add_all  # noqa: E402


def test_add_all():
    assert add_all([1, 2, 3]) == 6
    assert add_all([]) == 0
'''


def resolve_codex() -> str:
    """The Codex CLI ships inside the desktop app; it is not always on PATH."""
    override = os.environ.get("CODEINE_CODEX_EXE")
    if override and Path(override).exists():
        return override
    found = shutil.which("codex")
    if found:
        return found
    # WindowsApps cannot be enumerated by this user, but a running Codex or the
    # Store alias still reveals the real binary.
    try:
        probe = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             "(Get-Process codex -ErrorAction SilentlyContinue | Select-Object -First 1).Path"],
            capture_output=True, text=True, timeout=60)
        candidate = probe.stdout.strip()
        if candidate and Path(candidate).exists():
            return candidate
    except (OSError, subprocess.SubprocessError):
        pass
    alias = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/WindowsApps"
    for name in ("codex.exe", "codex.cmd"):
        if (alias / name).exists():
            return str(alias / name)
    raise SystemExit("codex CLI not found: set CODEINE_CODEX_EXE")


def sh(cmd: list[str], cwd: Path, env: dict, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=timeout)


def write_fixtures(ws: Path, task_id: str) -> None:
    fixtures = ws / "benchmarks" / "fixtures"
    if task_id == "T14-diagnose-logs":
        fixtures.mkdir(parents=True, exist_ok=True)
        (fixtures / "long_build_log.txt").write_text(LONG_LOG, encoding="utf-8")
    if task_id in {"T16-detect-secrets", "T17-anonymize"}:
        fixtures.mkdir(parents=True, exist_ok=True)
        (fixtures / "synthetic_secrets.txt").write_text(SECRETS, encoding="utf-8")
    if task_id == "T19-iocs":
        fixtures.mkdir(parents=True, exist_ok=True)
        (fixtures / "synthetic_iocs.txt").write_text(IOCS, encoding="utf-8")
    if task_id == "T08-fix-bug":
        (ws / "src" / "codeine" / "smallcalc.py").write_text(PROBE_MODULE, encoding="utf-8")
        (ws / "tests" / "test_agent_probe.py").write_text(PROBE_TEST, encoding="utf-8")


def prepare_workspace(repo: Path, task_id: str) -> Path:
    target = Path(tempfile.mkdtemp(prefix=f"codeine-agent-{task_id}-"))
    shutil.copytree(repo, target, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".git", ".venv", ".codeine",
                                                  "__pycache__", ".pytest_cache"))
    (target / "AGENTS.md").write_text(AGENTS_MD, encoding="utf-8")
    write_fixtures(target, task_id)
    return target


def build_home(config: str, model: str, root: Path) -> Path:
    HOME_BASE.mkdir(parents=True, exist_ok=True)
    home = Path(tempfile.mkdtemp(prefix=f"codex-home-{config}-", dir=HOME_BASE))
    mcp = ""
    if config in DEFAULT_EXE:
        exe = DEFAULT_EXE[config]
        if not exe.exists():
            raise SystemExit(f"{config}: executable missing at {exe}")
        mcp = MCP_BLOCK.format(exe=exe.as_posix())
    (home / "config.toml").write_text(CONFIG_TOML.format(mcp=mcp), encoding="utf-8")
    auth = CODEX_HOME_REAL / "auth.json"
    if auth.exists():
        shutil.copy2(auth, home / "auth.json")
    return home


def parse_session_usage(home: Path) -> dict:
    """Token totals from the Codex session log (cumulative, authoritative)."""
    files = sorted((home / "sessions").rglob("*.jsonl"), key=lambda p: p.stat().st_mtime)
    best: tuple[int, Path, str] | None = None
    usage: dict = {}
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        top = 0
        for match in re.finditer(r'"total_token_usage":\{[^}]*\}', text):
            candidate = json.loads("{" + match.group(0) + "}")["total_token_usage"]
            top = max(top, candidate.get("total_tokens", 0))
            if candidate.get("total_tokens", 0) >= usage.get("total_tokens", 0):
                usage = candidate
        if best is None or top > best[0]:
            best = (top, path, text)
    if best is None:
        return {"usage": usage, "mcp_tool_calls": None, "turns": None, "mcp_tools": None}

    # This Codex build exposes MCP servers through its JS `exec` tool, so a
    # Codeine call appears as tools.mcp__codeine__<tool>(...) inside the source.
    _, path, text = best
    mcp_tools: dict[str, int] = {}
    for tool in re.findall(r"mcp__codeine__([a-z_]+)", text):
        mcp_tools[tool] = mcp_tools.get(tool, 0) + 1
    calls = sum(mcp_tools.values()) or len(re.findall(r'"type":"mcp_tool_call"', text))
    turns = len(re.findall(r'"type":"token_count"', text))
    return {"usage": usage, "mcp_tool_calls": calls or None,
            "turns": turns or None, "mcp_tools": mcp_tools or None}


def probe(task: dict, answer: str, ws: Path, python: str) -> dict:
    spec = task["success"]
    kind = spec["probe"]
    if kind == "substrings":
        needed = spec.get("all") or []
        anyof = spec.get("any") or []
        ok_all = all(token.lower() in answer.lower() for token in needed)
        ok_any = (not anyof) or any(token.lower() in answer.lower() for token in anyof)
        return {"passed": bool(ok_all and ok_any),
                "detail": f"all={ok_all} any={ok_any}"}
    if kind == "regex":
        found = bool(re.search(spec["pattern"], answer, re.MULTILINE | re.IGNORECASE))
        return {"passed": found, "detail": f"regex={spec['pattern']!r} found={found}"}
    if kind == "command":
        command = spec["command"].replace("{python}", f'"{python}"')
        # The copy of src/ must win over the editable install of the real repo.
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(ws / "src")] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
        result = sh(command, ws, env, 900)
        return {"passed": result.returncode == spec.get("exit_code", 0),
                "detail": (result.stdout or result.stderr or "")[-400:]}
    return {"passed": False, "detail": f"unknown probe {kind}"}


def run_one(config: str, task: dict, repo: Path, model: str, timeout: int,
            replicate: int) -> dict:
    ws = prepare_workspace(repo, task["id"])
    home = build_home(config, model, ws)
    env = dict(os.environ, CODEX_HOME=str(home))
    env.pop("CODEINE_ANON_KEY", None)
    prompt = (
        task["prompt"]
        + "\n\nWork autonomously in the current directory. Do not ask questions. "
          "Do not read files outside the current directory. Answer at the end."
    )
    # --approve-for-me auto-reviews approval requests; without it the sandbox
    # policy rejects every shell command in a non-interactive run.
    # --trust stops the automatic review from refusing every MCP call as an
    # "untrusted destination"; without it Codeine is never actually invoked.
    cmd = [resolve_codex(), "exec", "--json", "--skip-git-repo-check",
           "--trust", "--approve-for-me", "-C", str(ws)]
    if model:
        cmd += ["-m", model]
    cmd.append(prompt)
    started = time.perf_counter()
    record: dict = {
        "config": config, "task": task["id"], "category": task["category"],
        "replicate": replicate, "model": model or "client default (reported in the session log)",
        "prompt": task["prompt"],
    }
    try:
        # stdin must be closed: codex waits for it otherwise.
        result = subprocess.run(cmd, cwd=str(ws), env=env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace",
                                stdin=subprocess.DEVNULL, timeout=timeout)
        record["exit_code"] = result.returncode
        events = [line for line in result.stdout.splitlines() if line.startswith("{")]
        answer = ""
        for line in events:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("type") == "item.completed" and event.get("item", {}).get("type") == "agent_message":
                answer = event["item"].get("text", answer)
            elif event.get("type") == "response.completed" and not answer:
                answer = json.dumps(event)[:4000]
        if not answer and events:
            answer = events[-1][:4000]
        record["answer_chars"] = len(answer)
        record["answer_head"] = answer[:1200]
        record["stdout_tail"] = result.stdout[-800:] if not events else None
        record["stderr_tail"] = result.stderr[-500:]
    except subprocess.TimeoutExpired:
        record.update({"exit_code": None, "error": "timeout", "answer_head": ""})
        answer = ""
    record["wall_s"] = round(time.perf_counter() - started, 2)
    usage = parse_session_usage(home)
    record.update({
        "input_tokens": usage["usage"].get("input_tokens"),
        "cached_input_tokens": usage["usage"].get("cached_input_tokens"),
        "output_tokens": usage["usage"].get("output_tokens"),
        "reasoning_output_tokens": usage["usage"].get("reasoning_output_tokens"),
        "total_tokens": usage["usage"].get("total_tokens"),
        "mcp_tool_calls": usage["mcp_tool_calls"],
        "mcp_tools": usage["mcp_tools"],
        "model_turns": usage["turns"],
    })
    record["success"] = probe(task, answer, ws, sys.executable)
    runs = REPO_ROOT / "benchmarks" / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    (runs / f"{config}__{task['id']}__r{replicate}.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if os.environ.get("CODEINE_BENCH_KEEP"):
        logs = REPO_ROOT / "benchmarks" / "sessions"
        logs.mkdir(parents=True, exist_ok=True)
        for index, path in enumerate(sorted((home / "sessions").rglob("*.jsonl"))):
            shutil.copy2(path, logs / f"{config}__{task['id']}__r{replicate}__{index}.jsonl")
    shutil.rmtree(ws, ignore_errors=True)
    shutil.rmtree(home, ignore_errors=True)
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, choices=["control", "legacy", "full"])
    parser.add_argument("--tasks", default="", help="comma-separated task ids or prefixes")
    parser.add_argument("--repo", default=str(REPO_ROOT))
    parser.add_argument("--model", default="")
    parser.add_argument("--replicates", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    tasks = json.loads((REPO_ROOT / "benchmarks" / "tasks.json").read_text(encoding="utf-8"))["tasks"]
    wanted = [w.strip() for w in args.tasks.split(",") if w.strip()]
    if wanted:
        tasks = [t for t in tasks if any(t["id"].startswith(w) for w in wanted)]
    if not tasks:
        raise SystemExit("no tasks matched")

    records = []
    for task in tasks:
        for replicate in range(1, args.replicates + 1):
            print(f"[{args.config}] {task['id']} r{replicate} ...", flush=True)
            record = run_one(args.config, task, Path(args.repo).resolve(),
                             args.model, args.timeout, replicate)
            print(f"    exit={record['exit_code']} wall={record['wall_s']}s "
                  f"in={record['input_tokens']} cached={record['cached_input_tokens']} "
                  f"out={record['output_tokens']} success={record['success']['passed']}",
                  flush=True)
            records.append(record)

    out = Path(args.output) if args.output else REPO_ROOT / "benchmarks" / f"agent-{args.config}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"config": args.config, "runs": records}, indent=2,
                              ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
