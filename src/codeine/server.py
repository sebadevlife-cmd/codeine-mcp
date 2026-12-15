"""Codeine MCP server - FastMCP over stdio.

Tools are designed for LLM *context offloading*: every response is dense
plain text/Markdown with exact file:line references, never raw JSON dumps.
Tool descriptions are deliberately terse: they are sent with every request.

Cross-OS guarantees: 100 % ``pathlib`` path handling, forced UTF-8 on every
file operation, and strict workspace containment (paths that escape the
workspace root are rejected).
"""
from __future__ import annotations

import collections
import datetime
import fnmatch
import functools
import hashlib
import inspect
import json
import os
import re
import time
from pathlib import Path

from .hud import GuardedMCP, active_tracker, baseline, note
from .guard import ast_security_guard
from .outbound import restore_patch
from .packages import manifest_warning, preflight

from . import __version__, connectors, indexer, parser, runner

# --------------------------------------------------------------------------
# Token accounting (always on, in memory) + opt-in activity log
# --------------------------------------------------------------------------
# Every tool call records the size of its answer and, where it makes sense,
# the size of what the model would have read without Codeine (the whole
# file, the raw log ...). ``codeine_stats`` reports the session totals.
#
# The activity log is disabled unless CODEINE_ACTIVITY_LOG=1. Argument
# *values* are never written (they can carry commands, source code or
# secrets): only tool name, argument names with value lengths, duration and
# output size. The file is rotated at LOG_MAX_BYTES, keeping one ``.1``.

LOG_DIR = Path.home() / ".codeine"
LOG_FILE = LOG_DIR / "activity.log"
LOG_MAX_BYTES = 1_000_000
CHARS_PER_TOKEN = 4

_STATS: dict[str, dict[str, int]] = collections.defaultdict(
    lambda: {"calls": 0, "out_chars": 0, "baseline_chars": 0})
_SESSION_START = time.time()



def _note_baseline(chars: int) -> None:
    """Record what the call would have cost without Codeine (in chars)."""
    baseline.set(baseline.get() + max(0, int(chars)))


def _log_enabled() -> bool:
    return os.environ.get("CODEINE_ACTIVITY_LOG", "").strip().lower() in {"1", "true", "yes", "on"}


def _describe_args(kwargs: dict) -> str:
    parts = []
    for key, value in kwargs.items():
        size = len(value) if isinstance(value, (str, bytes, list, tuple, dict)) else None
        parts.append(f"{key}(len={size})" if size is not None else f"{key}(<{type(value).__name__}>)")
    return ", ".join(parts)


def _write_log(line: str) -> None:
    if not _log_enabled():
        return
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size >= LOG_MAX_BYTES:
            os.replace(LOG_FILE, LOG_FILE.with_name(LOG_FILE.name + ".1"))
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except Exception:
        pass


mcp = GuardedMCP(
    "codeine",
    instructions=(
        "Codeine: token-efficient code intelligence. Prefer it over reading "
        "whole files or raw grep/shell. Orient with repo_map, locate with "
        "search_symbols (code) or search_text (strings/config), read with "
        "symbol_context / read_symbol / read_lines, edit with surgical_patch, "
        "run builds/tests with run_pruned_command. Line numbers are 1-based."
    ),
)
# The low-level server answers `initialize`: without this line the client sees
# the mcp library version instead of Codeine's own.
mcp._mcp_server.version = __version__

_orig_tool = mcp.tool


def _tool_with_logging(*dargs, **dkwargs):
    dec = _orig_tool(*dargs, **dkwargs)

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            tool_name = fn.__name__
            baseline.set(0)
            start = time.time()
            try:
                res = fn(*args, **kwargs)
            except Exception as e:
                if _log_enabled():
                    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    _write_log(f"[{ts}] [{tool_name}] -> ERROR: {type(e).__name__}\n")
                raise
            dur = time.time() - start
            chars_out = len(res) if isinstance(res, str) else 0
            base = baseline.get()
            if active_tracker.get() is None:
                stat = _STATS[tool_name]
                stat["calls"] += 1
                stat["out_chars"] += chars_out
                stat["baseline_chars"] += max(base, chars_out) if base else chars_out
            if _log_enabled():
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                try:
                    bound = inspect.signature(fn).bind(*args, **kwargs)
                    bound.apply_defaults()
                    call = dict(bound.arguments)
                except TypeError:
                    call = dict(kwargs)
                note = ""
                if base > chars_out:
                    saved = round((base - chars_out) / CHARS_PER_TOKEN)
                    pct = round((1 - chars_out / base) * 100)
                    note = (f" | baseline ~{round(base / CHARS_PER_TOKEN)} tokens,"
                            f" ~{saved} saved ({pct}% reduction)")
                _write_log(f"[{ts}] [{tool_name}] {_describe_args(call)} -> "
                           f"{dur:.2f}s | ~{round(chars_out / CHARS_PER_TOKEN)} tokens{note}\n")
            return res

        return dec(wrapper)

    return decorator


mcp.tool = _tool_with_logging


# --------------------------------------------------------------------------
# Internal helpers (pathlib-only, containment-enforced)
# --------------------------------------------------------------------------

def _abs(root: str | Path) -> Path:
    return Path(root if root else ".").resolve()


def _resolve(root: str | Path, file_path: str | Path) -> tuple[Path, Path]:
    """Return (abs_root, abs_file); reject paths escaping the workspace root."""
    root = _abs(root)
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(
            f"path escapes workspace root ({root}): {file_path}")
    return root, candidate


def _rel(root: Path, abs_file: Path) -> str:
    try:
        return abs_file.relative_to(root).as_posix()
    except ValueError:
        return abs_file.as_posix()


def _read_text(abs_file: Path) -> str:
    with abs_file.open(encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def block_hash(lines: list[str]) -> str:
    """Short content hash of a block of lines (used to detect stale edits)."""
    data = "\n".join(l.rstrip("\r") for l in lines).encode("utf-8")
    return hashlib.sha1(data).hexdigest()[:8]


def _numbered(lines: list[str], lo: int, hi: int) -> str:
    return "\n".join(f"L{i}: {lines[i - 1]}" for i in range(lo, hi + 1))


def _definitions(root: Path, symbol_name: str, file_path: str | None) -> list[dict]:
    defs = indexer.find_definitions(root, symbol_name)
    if not defs and "." in symbol_name:  # Class.method -> bare method name
        defs = indexer.find_definitions(root, symbol_name.split(".")[-1])
    if file_path:
        want = Path(file_path).as_posix().removeprefix("./")
        defs = [d for d in defs
                if d["file_path"] == want or d["file_path"].endswith(f"/{want}")]
    if "." in symbol_name and defs:
        # The SQLite index stores bare names. Resolve the requested container
        # through Tree-sitter rather than accidentally reading A.method when
        # the caller explicitly asked for B.method.
        targets = {}
        qualified = []
        for definition in defs:
            rel = definition["file_path"]
            if rel not in targets:
                path = root / rel
                lang = parser.lang_for_path(path)
                targets[rel] = (_find_symbol_node(_read_text(path), lang, symbol_name)
                                if lang else None)
            node = targets[rel]
            if node is not None and definition["start_line"] == node.start_point[0] + 1:
                qualified.append(definition)
        defs = qualified
    return defs


_CONFIDENCE_RANK = {"sure": 0, "likely": 1, "maybe": 2}


def _ranked_callers(root: Path, defs: list[dict]) -> list[dict]:
    """Callers of any of *defs*, each tagged with its best confidence."""
    imports_cache: dict[str, list[str]] = {}
    callers = indexer.find_callers(root, defs[0]["name"])
    # A class body "calls" everything its methods call: keep the method only.
    callers = [c for c in callers if not (
        c["kind"] in ("class", "interface") and any(
            o is not c and o["file_path"] == c["file_path"]
            and c["start_line"] <= o["start_line"] <= c["end_line"]
            for o in callers))]
    for c in callers:
        imps = imports_cache.setdefault(
            c["file_path"], indexer.imports_for(root, c["file_path"]))
        c["confidence"] = min(
            (indexer.caller_confidence(c, d, imps) for d in defs),
            key=_CONFIDENCE_RANK.__getitem__)
    callers.sort(key=lambda c: (_CONFIDENCE_RANK[c["confidence"]],
                                c["file_path"], c["start_line"]))
    return callers


def _call_lines(lines: list[str], caller: dict, name: str, limit: int = 2) -> list[str]:
    pat = re.compile(rf"(?<![\w$]){re.escape(name)}\s*\(")
    hits = []
    for i in range(caller["start_line"], min(caller["end_line"], len(lines)) + 1):
        if pat.search(lines[i - 1]):
            hits.append(f"L{i}: {lines[i - 1].strip()[:140]}")
            if len(hits) >= limit:
                break
    return hits


# --------------------------------------------------------------------------
# Orientation: repo_map / get_file_skeleton
# --------------------------------------------------------------------------

@mcp.tool()
def repo_map(workspace_root: str = ".", budget_tokens: int = 1500,
             path_prefix: str = "") -> str:
    """Ranked map of the repo: files with their top-level symbols and line
    numbers, most-referenced first, cut to budget_tokens. Use first to orient."""
    try:
        root = _abs(workspace_root)
        stats = indexer.ensure_index(root)
        prefix = Path(path_prefix).as_posix().removeprefix("./") if path_prefix else ""
        symbols = [s for s in indexer.all_symbols(root)
                   if not prefix or s["file_path"].startswith(prefix)]
        if not symbols:
            return f"[repo map] no indexed symbols under {path_prefix or root.name}."

        # call sites per bare name; class bodies repeat their methods' calls
        refs: collections.Counter = collections.Counter()
        for s in indexer.all_symbols(root):
            if s["kind"] in ("class", "interface"):
                continue
            try:
                names = {indexer._call_target(c)[1] for c in json.loads(s["calls_raw"])}  # noqa: SLF001
            except json.JSONDecodeError:
                continue
            refs.update(names)

        by_file: dict[str, list[dict]] = collections.defaultdict(list)
        for s in symbols:
            by_file[s["file_path"]].append(s)

        blocks: dict[str, list[str]] = {}
        scores: dict[str, float] = {}
        for path, syms in by_file.items():
            rules = [s for s in syms if s["kind"] == "rule"]
            syms = [s for s in syms if s["kind"] != "rule"]
            # top level = not nested in another symbol of the same file
            top = [s for s in syms if not any(
                o is not s and o["start_line"] <= s["start_line"]
                and s["end_line"] <= o["end_line"] and o["kind"] != "method"
                and (o["start_line"], o["end_line"]) != (s["start_line"], s["end_line"])
                for o in syms)]
            lines = []
            for s in top:
                n = refs.get(s["name"], 0)
                tag = f" ·{n}" if n else ""
                if s["kind"] in ("class", "interface"):
                    members = [m["name"] for m in syms if m is not s
                               and s["start_line"] < m["start_line"] <= s["end_line"]]
                    shown = ", ".join(members[:12])
                    more = f" +{len(members) - 12}" if len(members) > 12 else ""
                    body = f" [{shown}{more}]" if members else ""
                    lines.append(f"  L{s['start_line']} {parser._collapse(s['signature'], 90)}"  # noqa: SLF001
                                 f"{tag}{body}")
                else:
                    lines.append(f"  L{s['start_line']} {parser._collapse(s['signature'], 100)}{tag}")  # noqa: SLF001
            if len(lines) > 15:
                lines = lines[:15] + [f"  +{len(lines) - 15} more"]
            header = path + (f"  ({len(rules)} css rules)" if rules else "")
            blocks[path] = [header] + lines
            scores[path] = sum(refs.get(s["name"], 0) for s in syms) + 0.1 * len(syms)

        budget = max(200, min(budget_tokens, 20000)) * CHARS_PER_TOKEN
        chosen, used = [], 0
        for path in sorted(blocks, key=lambda p: (-scores[p], p)):
            size = sum(len(l) + 1 for l in blocks[path])
            if used + size > budget and chosen:
                continue
            chosen.append(path)
            used += size
        out = [f"[repo map: {len(chosen)}/{len(blocks)} files, {stats['symbols']} symbols"
               f" indexed, ~{used // CHARS_PER_TOKEN} tok; ·N = call sites]"]
        for path in sorted(chosen):
            out.extend(blocks[path])
        if len(chosen) < len(blocks):
            out.append(f"(+{len(blocks) - len(chosen)} files over budget: raise "
                       "budget_tokens or use path_prefix)")
        return "\n".join(out)
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] repo_map failed: {exc!r}"


@mcp.tool()
def get_file_skeleton(file_path: str, workspace_root: str = ".") -> str:
    """File outline: imports + signatures, bodies collapsed to
    `[body: lines X-Y]`. ~3-10x fewer tokens than reading the file."""
    try:
        root, abs_file = _resolve(workspace_root, file_path)
        lang = parser.lang_for_path(abs_file)
        if not lang:
            return f"Unsupported file type: {file_path} (use read_lines)"
        skeleton = parser.generate_skeleton(_read_text(abs_file), lang)
        _note_baseline(_file_size(abs_file))
        return f"[skeleton {file_path} ({lang})]\n{skeleton}"
    except ValueError as exc:
        return f"[ERROR] {exc}"
    except OSError as exc:
        return f"[ERROR] cannot read {file_path}: {exc!r}"
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] skeleton failed: {exc!r}"


# --------------------------------------------------------------------------
# Search: search_symbols / search_text
# --------------------------------------------------------------------------

@mcp.tool()
def search_symbols(query: str, limit: int = 10, workspace_root: str = ".") -> str:
    """BM25 search over symbol names/signatures/docstrings. Returns
    `[file:L10-L45] (kind) signature — doc` rows."""
    try:
        root = _abs(workspace_root)
        stats = indexer.ensure_index(root)
        rows = indexer.search_symbols(root, query, limit)
        if not rows:
            return (f"No symbols match {query!r} ({stats['symbols']} symbols "
                    "indexed). For strings/config try search_text.")
        out = [f"[BM25 '{query}' - {len(rows)} hit(s), index {stats['symbols']} symbols]"]
        for r in rows:
            doc = f" — {r['docstring'][:60]}" if r["docstring"] else ""
            out.append(f"[{r['file_path']}:L{r['start_line']}-L{r['end_line']}] "
                       f"({r['kind']}) {r['signature']}{doc}")
        return "\n".join(out)
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] search failed: {exc!r}"


_TEXT_MAX_BYTES = 1_000_000


def _iter_text_files(root: Path, glob: str):
    patterns = [g.strip() for g in glob.split(",") if g.strip()]
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir(), reverse=True)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    if entry.name not in indexer.IGNORED_DIRS:
                        stack.append(entry)
                    continue
                if not entry.is_file() or entry.stat().st_size > _TEXT_MAX_BYTES:
                    continue
            except OSError:
                continue
            rel = entry.relative_to(root).as_posix()
            if patterns and not any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(entry.name, p)
                                    for p in patterns):
                continue
            yield entry, rel


@mcp.tool()
def search_text(pattern: str, workspace_root: str = ".", glob: str = "",
                regex: bool = False, ignore_case: bool = False,
                max_hits: int = 40) -> str:
    """Grep for literal text (or regex=true) in any text file; hits grouped
    by file as `L12: line`. glob filters, e.g. "*.py,src/*.ts"."""
    try:
        root = _abs(workspace_root)
        flags = re.I if ignore_case else 0
        rx = re.compile(pattern if regex else re.escape(pattern), flags)
        max_hits = max(1, min(max_hits, 200))
        per_file_cap = 8
        groups: list[tuple[str, list[str], int]] = []
        total = files_hit = grep_chars = 0
        truncated = False
        for abs_file, rel in _iter_text_files(root, glob):
            try:
                data = abs_file.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:2048]:
                continue  # binary
            text = data.decode("utf-8", errors="replace")
            if not rx.search(text):
                continue
            hits, count = [], 0
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    count += 1
                    grep_chars += len(rel) + len(line) + 8  # plain `grep -rn` row
                    if len(hits) < per_file_cap and total < max_hits:
                        hits.append(f"  L{i}: {line.strip()[:160]}")
                        total += 1
            files_hit += 1
            groups.append((rel, hits, count))
            if total >= max_hits:
                truncated = True
                break
        if not groups:
            return f"No matches for {pattern!r}" + (f" in {glob}" if glob else "") + "."
        out = [f"[text '{pattern}' - {sum(g[2] for g in groups)} match(es) in "
               f"{files_hit} file(s){' (truncated: raise max_hits or narrow glob)' if truncated else ''}]"]
        for rel, hits, count in groups:
            extra = f"  (+{count - len(hits)} more)" if count > len(hits) else ""
            out.append(f"{rel}{extra}")
            out.extend(hits)
        _note_baseline(grep_chars)
        return "\n".join(out)
    except re.error as exc:
        return f"[ERROR] bad regex: {exc}"
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] search_text failed: {exc!r}"


# --------------------------------------------------------------------------
# Reading: read_symbol / read_lines / symbol_context
# --------------------------------------------------------------------------

@mcp.tool()
def read_symbol(symbol_name: str, file_path: str | None = None,
                workspace_root: str = ".") -> str:
    """Exact source of a function/class/method (`L<n>:` prefixed) plus a
    `#hash` for surgical_patch(expected_hash). Several: "a, B.c, d"."""
    try:
        root = _abs(workspace_root)
        indexer.ensure_index(root)
        names = [n.strip() for n in symbol_name.split(",") if n.strip()]
        out: list[str] = []
        files_read: set[str] = set()
        for name in names[:10]:
            defs = _definitions(root, name, file_path)
            if not defs:
                out.append(f"Symbol '{name}' not found in index.")
                continue
            blocks = []
            for d in defs[:3]:
                lines = _read_text(root / d["file_path"]).splitlines()
                files_read.add(d["file_path"])
                lo, hi = d["start_line"], min(d["end_line"], len(lines))
                blocks.append(f"[{d['file_path']}:{lo}-{hi}] ({d['kind']}) "
                              f"{d['signature']}  #{block_hash(lines[lo - 1:hi])}\n"
                              f"{_numbered(lines, lo, hi)}")
            text = "\n\n".join(blocks)
            if len(defs) > 3:
                text += (f"\n\n({len(defs) - 3} more definitions omitted; "
                         "pass file_path to choose)")
            out.append(text)
        _note_baseline(sum(_file_size(root / f) for f in files_read))
        return "\n\n".join(out)
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] read_symbol failed: {exc!r}"


_MAX_READ_LINES = 300


@mcp.tool()
def read_lines(file_path: str, start: int = 1, end: int = 0,
               workspace_root: str = ".") -> str:
    """Read a line range of any text file (config, docs, non-symbol code),
    `L<n>:` prefixed, max 300 lines. end=0 -> start+99."""
    try:
        root, abs_file = _resolve(workspace_root, file_path)
        source = _read_text(abs_file)
        _note_baseline(len(source))
        warning = manifest_warning(abs_file)
        suffix = "\n" + warning if warning else ""
        lines = source.splitlines()
        if not lines:
            return f"[{file_path}] (empty file)"
        lo = max(1, start)
        hi = end if end > 0 else lo + 99
        hi = min(hi, len(lines), lo + _MAX_READ_LINES - 1)
        if lo > len(lines):
            return f"[{file_path}] has only {len(lines)} lines."
        more = f" (file has {len(lines)} lines)" if hi < len(lines) or lo > 1 else ""
        return f"[{_rel(root, abs_file)}:{lo}-{hi}]{more}\n{_numbered(lines, lo, hi)}{suffix}"
    except ValueError as exc:
        return f"[ERROR] {exc}"
    except OSError as exc:
        return f"[ERROR] cannot read {file_path}: {exc!r}"


@mcp.tool()
def symbol_context(symbol_name: str, file_path: str | None = None,
                   workspace_root: str = ".", max_lines: int = 120) -> str:
    """One-shot context for a symbol: its source, the signatures of what it
    calls, and its callers with the exact call lines. Use before editing."""
    try:
        root = _abs(workspace_root)
        indexer.ensure_index(root)
        defs = _definitions(root, symbol_name, file_path)
        if not defs:
            return f"Symbol '{symbol_name}' not found in index."
        d = defs[0]
        files_read = {d["file_path"]}
        lines = _read_text(root / d["file_path"]).splitlines()
        lo, hi = d["start_line"], min(d["end_line"], len(lines))
        cap = max(10, min(max_lines, 400))
        shown_hi = min(hi, lo + cap - 1)
        out = [f"[{d['file_path']}:{lo}-{hi}] ({d['kind']}) {d['signature']}"
               f"  #{block_hash(lines[lo - 1:hi])}"]
        if len(defs) > 1:
            others = ", ".join(f"{o['file_path']}:{o['start_line']}" for o in defs[1:4])
            out[0] += f"\n(also defined at {others}; pass file_path to choose)"
        out.append(_numbered(lines, lo, shown_hi))
        if shown_hi < hi:
            out.append(f"[... L{shown_hi + 1}-L{hi} not shown: read_lines or raise max_lines]")

        try:
            callees = json.loads(d["calls_raw"])
        except json.JSONDecodeError:
            callees = []
        callee_rows = []
        seen = set()
        for call in callees:
            name = indexer._call_target(call)[1]  # noqa: SLF001
            if name in seen or name == d["name"]:
                continue
            seen.add(name)
            cdefs = indexer.find_definitions(root, name)
            if cdefs:
                c = cdefs[0]
                extra = f" (+{len(cdefs) - 1} defs)" if len(cdefs) > 1 else ""
                callee_rows.append(f"  {c['file_path']}:{c['start_line']} "
                                   f"{parser._collapse(c['signature'], 110)}{extra}")  # noqa: SLF001
        if callee_rows:
            out.append("Calls:")
            out.extend(callee_rows[:10])
            if len(callee_rows) > 10:
                out.append(f"  +{len(callee_rows) - 10} more")

        callers = [c for c in _ranked_callers(root, defs)
                   if not (c["file_path"] == d["file_path"]
                           and c["start_line"] == d["start_line"])]
        if callers:
            out.append("Called by:")
            file_cache: dict[str, list[str]] = {}
            for c in callers[:6]:
                clines = file_cache.setdefault(
                    c["file_path"], _read_text(root / c["file_path"]).splitlines())
                files_read.add(c["file_path"])
                conf = "" if c["confidence"] == "sure" else f" [{c['confidence']}]"
                out.append(f"  {c['file_path']}:{c['start_line']} ({c['kind']}) {c['name']}{conf}")
                for hit in _call_lines(clines, c, d["name"]):
                    out.append(f"    {hit}")
            if len(callers) > 6:
                out.append(f"  +{len(callers) - 6} more callers (impact_graph)")
        else:
            out.append("Called by: (none found)")
        _note_baseline(sum(_file_size(root / f) for f in files_read))
        return "\n".join(out)
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] symbol_context failed: {exc!r}"


# --------------------------------------------------------------------------
# impact_graph
# --------------------------------------------------------------------------

@mcp.tool()
def impact_graph(symbol_name: str, workspace_root: str = ".",
                 file_path: str | None = None) -> str:
    """Before refactor/rename: where a symbol is defined, what it calls and
    who calls it (confidence-tagged), in <=20 lines."""
    try:
        root = _abs(workspace_root)
        indexer.ensure_index(root)
        defs = _definitions(root, symbol_name, file_path)
        if not defs:
            return f"Symbol '{symbol_name}' not found in index."

        lines = [f"IMPACT '{symbol_name}'"
                 + (f" ({len(defs)} definitions - ambiguous name)" if len(defs) > 1 else "")]
        lines.append("Defined at:")
        for d in defs[:5]:
            lines.append(f"  {d['file_path']}:{d['start_line']} ({d['kind']}) "
                         f"{d['signature'][:90]}")

        callee_names: list[str] = []
        for d in defs:
            try:
                for call in json.loads(d["calls_raw"]):
                    name = indexer._call_target(call)[1]  # noqa: SLF001
                    if name not in callee_names:
                        callee_names.append(name)
            except json.JSONDecodeError:
                pass
        resolved = []
        for cname in sorted(callee_names):
            cdefs = indexer.find_definitions(root, cname)
            if cdefs:
                resolved.append(f"  {cname} -> " + ", ".join(
                    f"{c['file_path']}:{c['start_line']}" for c in cdefs[:2]))
        if resolved:
            lines.append("Calls (callees):")
            lines.extend(resolved[:6])
            if len(resolved) > 6:
                lines.append(f"  +{len(resolved) - 6} more callees")

        callers = _ranked_callers(root, defs)
        if callers:
            lines.append("Called by (callers):")
            for c in callers[:8]:
                conf = "" if c["confidence"] == "sure" else f" [{c['confidence']}]"
                lines.append(f"  {c['file_path']}:{c['start_line']} "
                             f"({c['kind']}) {c['name']}{conf}")
            if len(callers) > 8:
                lines.append(f"  +{len(callers) - 8} more callers")
            if any(c["confidence"] == "maybe" for c in callers[:8]):
                lines.append("  [maybe] = name match only; verify with symbol_context")
        else:
            lines.append("Called by: (none found)")

        return "\n".join(lines[:20])
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] impact_graph failed: {exc!r}"


# --------------------------------------------------------------------------
# surgical_patch
# --------------------------------------------------------------------------

def _find_symbol_node(source: str, lang: str, symbol_name: str):
    """Tree-sitter node of *symbol_name* (``func`` or ``Class.method``)."""
    tree = parser.get_cached_parser(lang).parse(source.encode("utf-8"))
    src_bytes = source.encode("utf-8")
    specs = parser._SYMBOL_SPECS.get(lang, {})  # noqa: SLF001
    containers = parser._CONTAINER_TYPES.get(lang, set())  # noqa: SLF001
    found = None
    stack = [(tree.root_node, "")]
    while stack and found is None:
        node, container = stack.pop()
        spec = specs.get(node.type)
        new_container = container
        if spec is not None:
            kind, name_field, _ = spec
            name_node = node.child_by_field_name(name_field)
            if name_node is not None:
                name = src_bytes[name_node.start_byte:name_node.end_byte].decode(
                    "utf-8", errors="replace")
                qualified = f"{container}.{name}" if container else name
                if symbol_name in (name, qualified):
                    found = node
                    break
                if kind == "class":
                    new_container = name
        elif node.type in containers:
            cn = node.child_by_field_name("name")
            if cn is not None:
                new_container = src_bytes[cn.start_byte:cn.end_byte].decode(
                    "utf-8", errors="replace")
        stack.extend((c, new_container) for c in reversed(node.named_children))
    return found


def _outer_node(node):
    """Include decorators / export wrappers when inserting or deleting."""
    parent = node.parent
    while parent is not None and parent.type in ("decorated_definition",
                                                 "export_statement"):
        node, parent = parent, parent.parent
    return node


@mcp.tool()
def surgical_patch(file_path: str, symbol_name: str, new_code: str,
                   workspace_root: str = ".", position: str = "replace",
                   expected_hash: str = "", check_command: str = "",
                   acknowledge_risk: bool = False) -> str:
    """Edit one symbol (`func` or `Class.method`). position: replace |
    before | after (insert new_code); replace with empty new_code deletes;
    symbol_name="" + after appends to file. Tree-sitter validates first:
    syntax errors are REJECTED, disk untouched. expected_hash (from
    read_symbol) rejects stale edits; check_command runs after writing."""
    try:
        root, abs_file = _resolve(workspace_root, file_path)
        lang = parser.lang_for_path(abs_file)
        if not lang:
            return f"Unsupported file type: {file_path}"
        if position not in ("replace", "before", "after"):
            return "[ERROR] position must be replace, before or after"

        original_bytes = abs_file.read_bytes() if abs_file.exists() else b""
        try:
            source = original_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            return ("[REJECTED - no changes written] file is not valid UTF-8 "
                    f"(byte {exc.start}): convert it to UTF-8 first.")
        _note_baseline(len(source))
        src_lines = source.splitlines()
        if "<REDACTED_" in new_code and (position != "replace" or not symbol_name):
            return "[REJECTED] Secret references require in-place replacement"
        new_lines = new_code.rstrip("\n").splitlines() if new_code.strip() else []

        if not symbol_name:
            if position != "after" or not new_lines:
                return "[ERROR] symbol_name is required (or use position='after' to append)"
            sep = [""] if src_lines and src_lines[-1].strip() else []
            edit_start = edit_end = len(src_lines)
            replacement = sep + new_lines
            where, action = len(src_lines) + len(sep) + 1, "appended"
        else:
            target = _find_symbol_node(source, lang, symbol_name)
            if target is None:
                return (f"Symbol '{symbol_name}' not found in {file_path}. "
                        "Use get_file_skeleton to see available names.")
            s_idx, e_idx = target.start_point[0], target.end_point[0]
            if expected_hash:
                current = block_hash(src_lines[s_idx:e_idx + 1])
                if current != expected_hash.lstrip("#"):
                    return (f"[REJECTED - stale] '{symbol_name}' changed since it was "
                            f"read (hash now #{current}). Re-read it, then patch.")
            if "<REDACTED_" in new_code:
                new_code = restore_patch(new_code, "\n".join(src_lines[s_idx:e_idx+1]))
                new_lines = new_code.rstrip("\n").splitlines()
            outer = _outer_node(target)
            o_s, o_e = outer.start_point[0], outer.end_point[0]
            if position == "replace" and new_lines:
                edit_start, edit_end = s_idx, e_idx + 1
                replacement = new_lines
                where, action = s_idx + 1, "replaced"
            elif position == "replace":
                edit_start, edit_end = o_s, o_e + 1
                while (edit_start > 0 and edit_end < len(src_lines)
                       and not src_lines[edit_start - 1].strip()
                       and not src_lines[edit_end].strip()):
                    edit_end += 1  # do not leave a double gap behind
                replacement = []
                where, action = o_s + 1, "deleted"
            elif not new_lines:
                return "[ERROR] new_code is empty: nothing to insert"
            elif position == "before":
                edit_start = edit_end = o_s
                replacement = new_lines + [""]
                where, action = o_s + 1, "inserted before"
            else:
                edit_start = edit_end = o_e + 1
                replacement = [""] + new_lines
                where, action = o_e + 3, "inserted after"

        # Linear splice: untouched lines retain their exact CRLF/LF bytes.
        # Avoid whole-file diffs (quadratic on large files with repeated lines).
        originals = source.splitlines(keepends=True)
        default_newline = ("\r\n" if source.count("\r\n") * 2 > source.count("\n")
                           else "\n")
        head = "".join(originals[:edit_start])
        tail = "".join(originals[edit_end:])
        body = default_newline.join(replacement)
        if body:
            if head and not head.endswith(("\r", "\n")):
                head += default_newline
            if tail or not source or source.endswith(("\r", "\n")):
                body += default_newline
        elif head and tail and not head.endswith(("\r", "\n")):
            head += default_newline
        patched = head + body + tail
        ok, err = parser.validate_syntax(patched, lang)
        if not ok:
            return f"[REJECTED - no changes written] Tree-sitter says:\n  {err}"

        if check_command and (msg := preflight(check_command, root)):
            return "[REJECTED] " + msg
        risk = ast_security_guard(source, patched, lang)
        if risk:
            note("detected" if acknowledge_risk else "blocked")
            if not acknowledge_risk:
                return risk

        # Binary write avoids universal-newline conversions on Windows.
        abs_file.write_bytes(patched.encode("utf-8"))
        rel = _rel(root, abs_file)
        indexer.reindex(root, rel)
        new_hash = block_hash(new_lines) if new_lines else ""
        subject = f" symbol '{symbol_name}'" if symbol_name else ""
        msg = (f"[PATCHED] {rel}:{where} {action}{subject} "
               f"({len(new_lines)} new lines). Syntax OK, index updated."
               + (f" #{new_hash}" if new_hash and action == "replaced" else ""))
        if check_command:
            check, raw_chars = runner.run_pruned_raw(check_command, str(root), 120)
            _note_baseline(raw_chars)
            msg += "\n[check]\n" + check
        return msg
    except ValueError as exc:
        return f"[ERROR] {exc}"
    except OSError as exc:
        return f"[ERROR] cannot write {file_path}: {exc!r}"
    except Exception as exc:  # noqa: BLE001
        return f"[ERROR] surgical_patch failed: {exc!r}"


# --------------------------------------------------------------------------
# run_pruned_command / inspect_external_schema / codeine_stats
# --------------------------------------------------------------------------

@mcp.tool()
def run_pruned_command(command: str, workspace_root: str = ".",
                       timeout: int = 30, tail: int = 15) -> str:
    """Run a shell command (tests/build/lint) with cleaned, pruned output:
    ANSI and third-party stack frames removed, repeats folded; success ->
    summary + last `tail` lines; failure -> head + error lines + tail."""
    if msg := preflight(command, _abs(workspace_root)):
        return "[BLOCKED] " + msg
    text, raw_chars = runner.run_pruned_raw(command, str(_abs(workspace_root)),
                                            timeout, tail)
    _note_baseline(raw_chars)
    return text


@mcp.tool()
def inspect_external_schema(service: str, target: str = "",
                            workspace_root: str = ".") -> str:
    """Distilled schemas from .env credentials: supabase/postgres, odoo,
    wordpress, typeform; n8n (target = exported workflow JSON). service=""
    lists active ones. `target` filters table/model/form."""
    return connectors.inspect_external_schema(service, target,
                                              str(_abs(workspace_root)))


@mcp.tool()
def codeine_stats() -> str:
    """Token savings of this session per tool (estimated, chars/4)."""
    if tracker := active_tracker.get():
        return tracker.report()
    if not _STATS:
        return "[codeine stats] no tool calls yet."
    mins = (time.time() - _SESSION_START) / 60
    out = [f"[codeine stats] session {mins:.0f} min; tokens ~ chars/4",
           "tool | calls | returned | without codeine | saved"]
    tot_out = tot_base = 0
    for name in sorted(_STATS):
        s = _STATS[name]
        o, b = s["out_chars"] // CHARS_PER_TOKEN, s["baseline_chars"] // CHARS_PER_TOKEN
        tot_out, tot_base = tot_out + o, tot_base + b
        pct = f" ({round((1 - o / b) * 100)}%)" if b > o else ""
        out.append(f"{name} | {s['calls']} | {o} | {b} | {max(0, b - o)}{pct}")
    pct = f" ({round((1 - tot_out / tot_base) * 100)}%)" if tot_base > tot_out else ""
    out.append(f"TOTAL | {sum(s['calls'] for s in _STATS.values())} | {tot_out} | "
               f"{tot_base} | {max(0, tot_base - tot_out)}{pct}")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main() -> None:
    """Run the Codeine MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
