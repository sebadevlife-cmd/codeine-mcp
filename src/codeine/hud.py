"""One tracker per MCP session. Only the transport sees the trailer."""

import sqlite3
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import lru_cache
from weakref import WeakKeyDictionary, finalize

import tiktoken
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

from .outbound import guard_outbound_context, sanitize_external_input

active_tracker = ContextVar("active_tracker", default=None)
baseline = ContextVar("raw_chars", default=0)
events = ContextVar("cti", default=None)
ACTIONS = {
    "get_file_skeleton": "AST skeleton",
    "surgical_patch": "AST patch",
    "run_pruned_command": "log trim",
    "check_package_cti": "pkg audit",
    "scan_repo_iocs": "IoC scan",
    "sanitize_external_input": "sanitize",
}


def note(kind, n=1):
    if events.get() is not None:
        events.get()[kind] += n


@lru_cache(maxsize=1)
def encoder():
    return tiktoken.get_encoding("o200k_base")


@dataclass
class SessionHudTracker:
    rawTokensEstimate: int = 0
    actualTokensSent: int = 0
    savedTokens: int = 0
    savedPercent: int = 0
    lastActions: str = ""
    ctiStats: Counter = field(default_factory=Counter)
    estimated: bool = False

    def __post_init__(self):
        # Aggregate rows only, destroyed with this session.
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        finalize(self, self.db.close)
        self.db.execute(
            "CREATE TABLE totals(tool TEXT PRIMARY KEY, calls INTEGER, raw INTEGER, sent INTEGER)"
        )

    def report(self):
        rows = self.db.execute("SELECT tool,calls,raw,sent FROM totals ORDER BY tool")
        lines = ["tool | calls | raw | sent"]
        lines.extend(f"{tool} | {calls} | {raw} | {sent}" for tool, calls, raw, sent in rows)
        lines.append(
            f"TOTAL raw={self.rawTokensEstimate} sent={self.actualTokensSent} saved={self.savedTokens}"
        )
        return "\n".join(lines)

    def finish(self, body, raw_chars, action, changes, tool=None):
        self.ctiStats.update(changes)
        self.lastActions = action
        counts = " ".join(
            f"{n}{label}"
            for key, label in [
                ("blocked", "B"),
                ("detected", "D"),
                ("secretsMasked", "S"),
                ("injections", "I"),
                ("unknown", "?"),
            ]
            if (n := self.ctiStats[key])
        )
        status = counts or "clean"
        try:
            encode = None if self.estimated else encoder().encode_ordinary
        except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
            self.estimated = True
            encode = None
        if not encode:
            status += " ~tok"
        prefix = body.rstrip("\n") + "\n"
        size = len(encode(prefix)) if encode else (len(prefix) + 3) // 4
        raw = self.rawTokensEstimate + ((raw_chars + 3) // 4 if raw_chars else size)
        sent = self.actualTokensSent + size
        # The digits printed in the trailer affect its own token count.
        for _ in range(5):
            saved = max(0, raw - sent)
            pct = round(100 * saved / raw) if raw else 0
            line = (
                f"[CODEINE_HUD] Saved: {saved / 1000:.1f}k tok (-{pct}%)"
                f" | Action: {action} | CTI: {status}"
            )
            cost = size + len(encode(line)) if encode else (len(prefix + line) + 3) // 4
            if sent == self.actualTokensSent + cost:
                break
            sent = self.actualTokensSent + cost
        self.db.execute(
            "INSERT INTO totals VALUES(?,1,?,?) ON CONFLICT(tool) DO UPDATE SET "
            "calls=calls+1, raw=raw+excluded.raw, sent=sent+excluded.sent",
            (tool or action, raw - self.rawTokensEstimate, sent - self.actualTokensSent),
        )
        self.rawTokensEstimate, self.actualTokensSent = raw, sent
        self.savedTokens = max(0, raw - sent)
        self.savedPercent = round(100 * self.savedTokens / raw) if raw else 0
        return prefix + line


class GuardedMCP(FastMCP):
    def __init__(self, *args, **kwargs):
        self.sessions = WeakKeyDictionary()
        self.local = SessionHudTracker()
        super().__init__(*args, **kwargs)

    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            # Text-only transport: do not advertise a duplicate structured result.
            tool.outputSchema = None
            tool.description = DESCRIPTIONS.get(tool.name, tool.description)
        return tools

    async def call_tool(self, name, arguments):
        ctx = self.get_context()
        try:
            session = ctx.request_context.session
        except ValueError:
            session = None
        if session is not None and session not in self.sessions:
            self.sessions[session] = SessionHudTracker()
        tracker = self.sessions[session] if session is not None else self.local
        current = active_tracker.set(tracker)
        changes = Counter()
        token, prev = events.set(changes), baseline.set(0)
        error = False
        action = ACTIONS.get(
            name, name.replace("_", " ") if name in self._tool_manager._tools else "error"
        )
        if name == "surgical_patch" and arguments and arguments.get("check_command"):
            action += " + log trim"
        try:
            try:
                result = await super().call_tool(name, arguments)
                blocks = result[0] if isinstance(result, tuple) else result
                body = "\n".join(b.text for b in blocks)
                if name in {"anonymize_text", "detect_sensitive", "reveal_text"}:
                    body = protect_json(body, changes)
                else:
                    if name == "surgical_patch" and "\n[check]\n" in body:
                        header, log = body.split("\n[check]\n", 1)
                        header, first = sanitize_external_input(header)
                        log, n = sanitize_external_input(log, True)
                        body = header + "\n[check]\n" + log
                        changes["injections"] += first
                    elif name == "sanitize_external_input":
                        n = 0  # Filtered by the explicit tool.
                    else:
                        body, n = sanitize_external_input(
                            body,
                            name
                            in {
                                "run_pruned_command",
                                "inspect_external_schema",
                            },
                        )
                    changes["injections"] += n
                    body, n, _ = guard_outbound_context(body)
                    changes["secretsMasked"] += n
            except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
                changes["blocked"] += 1
                body, error = "[ERROR] Tool or output validation failed", True
            content = [
                TextContent(
                    type="text",
                    text=tracker.finish(
                        body,
                        baseline.get(),
                        action,
                        changes,
                        name if action != "error" else "error",
                    ),
                )
            ]
            return CallToolResult(content=content, isError=True) if error else content
        finally:
            active_tracker.reset(current)
            events.reset(token)
            baseline.reset(prev)


def protect_json(body, changes):
    import json

    data = json.loads(body)
    if "text" in data:
        text, n = sanitize_external_input(data["text"])
        changes["injections"] += n
        data["text"], n, _ = guard_outbound_context(text)
        changes["secretsMasked"] += n
    return json.dumps(data, ensure_ascii=False)


DESCRIPTIONS = {
    "repo_map": "Rank files and symbols under a token budget.",
    "get_file_skeleton": "Read imports and signatures with body ranges.",
    "search_symbols": "Rank symbol definitions by BM25.",
    "search_text": "Search text by literal or regex with capped results.",
    "read_symbol": "Read comma-separated symbols with line numbers and stale-edit hashes.",
    "read_lines": "Read up to 300 lines from a 1-based range.",
    "symbol_context": "Read a symbol, its callees and call sites.",
    "impact_graph": "List callees and confidence-ranked callers.",
    "surgical_patch": "Replace, insert before/after or delete a symbol with syntax and risk checks.",
    "run_pruned_command": "Run a command and return pruned logs.",
    "inspect_external_schema": "Inspect a service schema without row data.",
    "codeine_stats": "Report per-tool size estimates.",
    "anonymize_text": "Replace sensitive values with reversible tokens.",
    "reveal_text": "Restore local tokens with credential filtering.",
    "detect_sensitive": "List sensitive spans without revealing their values.",
}
