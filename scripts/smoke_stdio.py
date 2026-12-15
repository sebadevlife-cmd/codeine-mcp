"""Real MCP stdio verification for Codeine: handshake, tools, HUD, isolation.

Speaks JSON-RPC directly over the server's pipes, so it tests the same path a
client uses -- not the Python API. Exits non-zero on the first failed check.

    python scripts/smoke_stdio.py
    python scripts/smoke_stdio.py --workspace . --exe "C:/path/to/codeine-mcp.exe"
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_TOOLS = {
    "repo_map", "get_file_skeleton", "search_symbols", "search_text",
    "read_symbol", "read_lines", "symbol_context", "impact_graph",
    "surgical_patch", "run_pruned_command", "inspect_external_schema",
    "codeine_stats", "anonymize_text", "reveal_text", "detect_sensitive",
    "check_package_cti", "scan_repo_iocs", "sanitize_external_input",
}
CTI_TOOLS = {"check_package_cti", "scan_repo_iocs", "sanitize_external_input"}


class Client:
    def __init__(self, command: list[str], cwd: Path, env: dict[str, str]):
        self.proc = subprocess.Popen(
            command, cwd=str(cwd), env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
        )
        self._next_id = 0

    def send(self, msg: dict) -> None:
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": self._next_id, "method": method,
               "params": params or {}}
        self.send(msg)
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise SystemExit(f"server closed stdout during {method}\n{err}")
            line = line.strip()
            if not line:
                continue
            # stdout must stay pure JSON-RPC: anything else corrupts the client.
            try:
                reply = json.loads(line)
            except json.JSONDecodeError:
                raise SystemExit(f"NON-JSON ON STDOUT ({method}): {line[:200]!r}")
            if reply.get("id") == self._next_id:
                return reply

    def notify(self, method: str, params: dict | None = None) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def call(self, name: str, arguments: dict | None = None) -> str:
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in reply:
            raise SystemExit(f"tools/call {name} failed: {reply['error']}")
        return reply["result"]["content"][0]["text"]

    def close(self) -> int:
        self.proc.stdin.close()
        return self.proc.wait(timeout=20)


def strip_hud(text: str) -> tuple[str, str | None]:
    """The HUD is the final line; split it before parsing tool JSON output."""
    lines = text.rstrip("\n").splitlines()
    if lines and lines[-1].startswith("[CODEINE_HUD]"):
        return "\n".join(lines[:-1]), lines[-1]
    return text, None


def sum_calls(stats_text: str) -> int:
    """Total tool calls from codeine_stats (rows are `tool | calls | raw | sent`)."""
    total = 0
    for line in strip_hud(stats_text)[0].splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) == 4 and cells[1].isdigit():
            total += int(cells[1])
    return total


def check(condition: bool, label: str, detail: str = "") -> None:
    print(f"{'PASS' if condition else 'FAIL'}  {label}{('  ' + detail) if detail else ''}")
    if not condition:
        raise SystemExit(f"check failed: {label}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", default=None,
                        help="codeine-mcp executable; default: this interpreter -m codeine.app")
    parser.add_argument("--workspace", default=None,
                        help="workspace_root passed to tools; default: repo root")
    args = parser.parse_args()

    root = Path(args.workspace or Path(__file__).resolve().parents[1]).resolve()
    command = [args.exe] if args.exe else [sys.executable, "-m", "codeine.app"]
    env = dict(os.environ, PYTHONIOENCODING="utf-8")

    client = Client(command, root, env)
    hello = client.request("initialize", {
        "protocolVersion": "2024-11-05", "capabilities": {},
        "clientInfo": {"name": "codeine-smoke", "version": "1.0"},
    })
    server = hello["result"]["serverInfo"]
    check(server["name"] == "codeine", "initialize handshake", f"serverInfo={server}")
    client.notify("notifications/initialized")

    tools = client.request("tools/list")["result"]["tools"]
    names = {tool["name"] for tool in tools}
    check(len(tools) == 18, "tools/list exposes 18 tools", f"got {len(tools)}")
    missing = EXPECTED_TOOLS - names
    check(not missing, "all 18 expected tool names present", f"missing={sorted(missing)}")
    schema_chars = len(json.dumps(tools, ensure_ascii=False))
    print(f"      schema bytes on the wire: {schema_chars}")

    # 1. Absolute workspace_root path resolution, outside the process cwd.
    with tempfile.TemporaryDirectory(prefix="codeine-smoke-") as tmp:
        sandbox = Path(tmp).resolve()
        (sandbox / "sample.py").write_text(
            "class Engine:\n"
            "    def start(self, speed):\n"
            "        return speed * 2\n\n"
            "def stop():\n"
            "    return Engine().start(3)\n", encoding="utf-8")

        index = strip_hud(client.call("repo_map", {"workspace_root": str(sandbox)}))[0]
        check("sample.py" in index, "repo_map indexes an absolute workspace_root",
              f"({len(index.splitlines())} lines)")

        listing = strip_hud(client.call("search_symbols", {
            "query": "start", "workspace_root": str(sandbox)}))[0]
        check("sample.py" in listing, "search_symbols finds a symbol by absolute root")

        body = client.call("read_symbol", {
            "symbol_name": "Engine.start", "file_path": "sample.py",
            "workspace_root": str(sandbox)})
        text, hud = strip_hud(body)
        check("speed * 2" in text, "read_symbol resolves a qualified method")
        check(hud is not None, "HUD trailer present", (hud or "")[:90])
        check("Saved:" in hud and "Action:" in hud and "CTI:" in hud,
              "HUD trailer has the documented fields")

        # 2. Session counters accumulate per process, never across processes.
        first_stats = client.call("codeine_stats")
        check("TOTAL" in first_stats, "codeine_stats reports session totals")
        calls_here = sum_calls(first_stats)
        check(calls_here >= 3, "session counted every tool call", f"calls={calls_here}")

        second = Client(command, root, env)
        second.request("initialize", {"protocolVersion": "2024-11-05",
                                      "capabilities": {}, "clientInfo": {"name": "iso", "version": "1"}})
        second.notify("notifications/initialized")
        second.call("repo_map", {"workspace_root": str(sandbox)})
        second_stats = second.call("codeine_stats")
        calls_there = sum_calls(second_stats)
        check(calls_there == 1, "second session starts from zero", f"calls={calls_there}")
        check(calls_there != calls_here, "session counters are isolated")
        check(second.close() == 0, "second session exits cleanly")

    # 3. Containment: escaping the workspace must be rejected, not read.
    escape = client.call("get_file_skeleton", {
        "file_path": "../../../../Windows/win.ini", "workspace_root": str(root)})
    check(any(word in escape.lower() for word in ("error", "outside", "escape", "reject")),
          "workspace escape rejected", escape.splitlines()[0][:90])

    # 4. Privacy round trip through the real wire.
    secret_text = "Contacto: maria.torre@acme.es, OPENAI_API_KEY=sk-proj-THISISFAKE1234567890"
    masked = client.call("anonymize_text", {"text": secret_text, "scope": "smoke"})
    payload = json.loads(strip_hud(masked)[0])
    check("sk-proj-THISISFAKE1234567890" not in payload["text"], "anonymize_text masks the key")
    check("maria.torre@acme.es" not in payload["text"], "anonymize_text masks the email")
    restored = client.call("reveal_text", {"text": payload["text"], "scope": "smoke"})
    restored_text = json.loads(strip_hud(restored)[0])["text"]
    # PII comes back; credentials stay redacted on the way out (outbound DLP).
    check("maria.torre@acme.es" in restored_text, "reveal_text restores the email")
    check("sk-proj-THISISFAKE1234567890" not in restored_text,
          "reveal_text still redacts a credential token", restored_text[-60:])

    # 4b. Same text outside its scope must not be restored.
    foreign = client.call("reveal_text", {"text": payload["text"], "scope": "other-tenant"})
    foreign_text = json.loads(strip_hud(foreign)[0])["text"]
    check("maria.torre@acme.es" not in foreign_text, "tokens do not reveal under a foreign scope")

    # 5. CTI answers without executing anything from the inspected package.
    cti_body = strip_hud(client.call("check_package_cti", {
        "package": "left-pad", "ecosystem": "npm"}))[0]
    check(bool(cti_body.strip()), "check_package_cti returns a verdict", cti_body.splitlines()[0][:110])

    # 5b. Offline must degrade to "unavailable", never to an implicit "safe".
    with tempfile.TemporaryDirectory(prefix="codeine-cti-") as cache:
        offline_env = dict(env, CODEINE_CTI_OFFLINE="1", CODEINE_CTI_DIR=cache)
        offline = Client(command, root, offline_env)
        offline.request("initialize", {"protocolVersion": "2024-11-05",
                                        "capabilities": {}, "clientInfo": {"name": "off", "version": "1"}})
        offline.notify("notifications/initialized")
        verdict = strip_hud(offline.call("check_package_cti", {
            "package": "left-pad", "ecosystem": "npm"}))[0]
        check("unavailable" in verdict.lower(), "offline CTI reports unavailable, not safe", verdict[:110])
        check(offline.close() == 0, "offline session exits cleanly")

    exit_code = client.close()
    check(exit_code == 0, "server exits cleanly on stdin close", f"code={exit_code}")
    print("\nSMOKE OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
