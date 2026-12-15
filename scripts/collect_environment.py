"""Record the machine and toolchain used for the benchmark (no secrets)."""
from __future__ import annotations

import importlib.metadata as md
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cmd(args: list[str]) -> str:
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=60,
                             stdin=subprocess.DEVNULL)
        return (out.stdout or out.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable ({type(exc).__name__})"


def package(name: str) -> str:
    try:
        return md.version(name)
    except md.PackageNotFoundError:
        return "not installed"


def main() -> int:
    record = {
        "os": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "windows_build": cmd(["powershell.exe", "-NoProfile", "-Command",
                                  "(Get-CimInstance Win32_OperatingSystem).BuildNumber"]),
        },
        "cpu": cmd(["powershell.exe", "-NoProfile", "-Command",
                    "(Get-CimInstance Win32_Processor).Name"]),
        "cpu_cores_threads": cmd(["powershell.exe", "-NoProfile", "-Command",
                                  "'{0}/{1}' -f (Get-CimInstance Win32_Processor).NumberOfCores,(Get-CimInstance Win32_Processor).NumberOfLogicalProcessors"]),
        "ram_gib": cmd(["powershell.exe", "-NoProfile", "-Command",
                        "[math]::Round((Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize/1MB,1)"]),
        "disk_free_gib": cmd(["powershell.exe", "-NoProfile", "-Command",
                              "[math]::Round((Get-CimInstance Win32_LogicalDisk -Filter 'DeviceID=''C:''').FreeSpace/1GB,1)"]),
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "implementation": platform.python_implementation(),
        },
        "codeine": {
            "import_version": cmd([sys.executable, "-c",
                                   "import codeine; print(codeine.__version__)"]),
            "dist_metadata": package("codeine-mcp"),
            "dist_metadata_note": "the project .venv still reports 1.1.0: its console "
                                  "script is locked by a running client",
        },
        "packages": {name: package(name) for name in
                     ("mcp", "tiktoken", "tree-sitter",
                      "tree-sitter-language-pack", "cvss", "pytest", "click")},
        "toolchain": {
            "uv": cmd(["uv", "--version"]),
            "git": cmd(["git", "--version"]),
            "gh": cmd(["gh", "--version"]).splitlines()[0] if cmd(["gh", "--version"]) else "unavailable",
            "codex": cmd(["powershell.exe", "-NoProfile", "-Command",
                          "$p=(Get-Process codex -ErrorAction SilentlyContinue | Select-Object -First 1).Path; if ($p) { & $p --version } else { 'codex not running' }"]),
        },
        "repository": {
            "path": str(ROOT),
            "branch": cmd(["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"]),
            "commit": cmd(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
            "commit_short": cmd(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]),
            "dirty": bool(cmd(["git", "-C", str(ROOT), "status", "--porcelain"])),
            "remote": cmd(["git", "-C", str(ROOT), "remote", "get-url", "origin"]),
        },
        "installs": {
            "global_tool": str(Path.home() / ".local/bin/codeine-mcp.exe"),
            "global_tool_exists": (Path.home() / ".local/bin/codeine-mcp.exe").exists(),
            "project_venv": str(ROOT / ".venv" / "Scripts" / "codeine-mcp.exe"),
            "project_venv_exists": (ROOT / ".venv" / "Scripts" / "codeine-mcp.exe").exists(),
            "legacy_venv": str(Path(os.environ.get("TEMP", "")) / "codeine-legacy-venv" / "Scripts" / "codeine-mcp.exe"),
            "legacy_venv_exists": (Path(os.environ.get("TEMP", "")) / "codeine-legacy-venv" / "Scripts" / "codeine-mcp.exe").exists(),
        },
        "notes": [
            "No GPU; benchmark runs on an Intel i5-6300U (laptop, 2 cores / 4 threads).",
            "Wall-clock timings are sensitive to thermal throttling on this machine.",
        ],
    }
    daemon = shutil.which("codex")
    record["toolchain"]["codex_on_path"] = daemon or "not on PATH"
    out = ROOT / "benchmarks" / "environment.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
