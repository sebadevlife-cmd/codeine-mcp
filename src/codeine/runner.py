"""Smart command runner with heuristic log/test-output pruning.

Every transcript is first *cleaned*:

* ANSI colour/cursor codes are stripped and carriage-return progress bars
  keep only their final state;
* stack frames from third-party code (``node_modules``, ``site-packages``,
  ``<frozen ...>``, Node internals ...) collapse into one marker per run;
* consecutive identical lines collapse into ``line  [x N]``.

Then it is *pruned*:

* Success (exit 0)  -> summary lines (``N passed``, ``Done in``...) + tail.
* Failure (exit!=0) -> head + error-pattern lines (with one line of context)
  + tail, with explicit omission markers.

The header reports raw vs. returned line counts so savings are visible.
"""
from __future__ import annotations

import os
import re
import subprocess

_SUCCESS_TAIL = 15
_FAIL_HEAD = 10
_FAIL_TAIL = 25
_FAIL_THRESHOLD = 60
_MAX_ERROR_LINES = 30
_MAX_LINE_CHARS = 400

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

_ERROR_PATTERNS = [
    re.compile(r"Traceback", re.I),
    re.compile(r"^\s*File \"[^\"]+\", line \d+"),
    re.compile(r"\bError\b\s*[:=]?", re.I),
    re.compile(r"\bException\b", re.I),
    re.compile(r"\bFAILED\b|^FAIL\b|^FAIL:", re.I),
    re.compile(r"error\[E\d+\]"),                       # rustc
    re.compile(r"^\s*-->\s+\S+:\d+:\d+"),               # rustc notes
    re.compile(r"AssertionError|AssertError", re.I),
    re.compile(r"\berror TS\d+\b"),                     # tsc
    re.compile(r"^\s*\d+:\d+\s+error\b"),               # eslint
    re.compile(r"^\s*●\s"),                             # jest
    re.compile(r"^E\s{2,}\S"),                          # pytest
    re.compile(r"^--- FAIL:|^panic:"),                  # go
    re.compile(r"^\S+\.\w+:\d+(:\d+)?:\s*(error|fatal)", re.I),  # gcc/go/mypy
    re.compile(r"\bcommand not found\b|\bNo such file or directory\b", re.I),
]

_SUMMARY_PATTERNS = [
    re.compile(r"\b\d+ (passed|failed|errors?|skipped|warnings?)\b", re.I),   # pytest
    re.compile(r"^\s*(Tests|Test Suites|Snapshots):\s", re.I),             # jest
    re.compile(r"^(ok|PASS|FAIL)\s+\S+", re.I),                            # go
    re.compile(r"\btest result:", re.I),                                   # cargo
    re.compile(r"\b(Done|Finished|Compiled|Built) .*\bin\b", re.I),
    re.compile(r"\bFound \d+ errors?\b|\b\d+ problems?\b", re.I),          # tsc / eslint
]

# Stack-frame lines that point into third-party or runtime code.
_EXTERNAL_FRAME = re.compile(
    r"(node_modules|site-packages|dist-packages|<frozen |node:internal|"
    r"internal/(modules|process)|/usr/lib/python|\\lib\\python|"
    r"/rustc/|/go/src/runtime/|\.cargo/registry)")
_FRAME_START = re.compile(r"^\s*(File \"|at\s|#\d+\s|\d+:\s+0x)")

_OMIT = "[... {n} lines omitted ...]"


def _classify(line: str) -> bool:
    return any(p.search(line) for p in _ERROR_PATTERNS)


def _is_summary(line: str) -> bool:
    return any(p.search(line) for p in _SUMMARY_PATTERNS)


def _decode(data: bytes | str | None) -> str:
    if not data:
        return ""
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    return data.replace("\r\n", "\n")


def strip_ansi(text: str) -> str:
    """Remove ANSI escapes and resolve carriage-return progress output."""
    text = _ANSI_RE.sub("", text.replace("\r\n", "\n"))
    out = []
    for line in text.split("\n"):
        if "\r" in line:
            parts = [p for p in line.split("\r") if p.strip()]
            line = parts[-1] if parts else ""
        out.append(line)
    return "\n".join(out)


def collapse_external_frames(lines: list[str]) -> list[str]:
    """Fold runs of third-party stack frames into a single marker line.

    A Python frame is two lines (``File "..."`` + source); the source line
    belonging to a dropped frame is dropped with it.
    """
    out: list[str] = []
    run = 0
    skip_source = False
    for line in lines:
        if skip_source:
            skip_source = False
            if line.startswith("    ") and not _FRAME_START.match(line):
                continue
        if _FRAME_START.match(line) and _EXTERNAL_FRAME.search(line):
            run += 1
            skip_source = line.lstrip().startswith('File "')
            continue
        if run:
            out.append(f"    [... {run} external frame(s) hidden ...]")
            run = 0
        out.append(line)
    if run:
        out.append(f"    [... {run} external frame(s) hidden ...]")
    return out


def dedupe_consecutive(lines: list[str]) -> list[str]:
    """Collapse runs of identical lines into ``line  [x N]``."""
    out: list[str] = []
    prev = None
    count = 0
    for line in lines + [None]:  # sentinel flushes the last run
        if line == prev:
            count += 1
            continue
        if prev is not None:
            out.append(prev if count == 1 else f"{prev}  [x {count}]")
        prev, count = line, 1
    return out


def clean_lines(text: str) -> list[str]:
    """Full cleaning pipeline: ANSI -> blank trimming -> frames -> dedupe."""
    lines = [l.rstrip() for l in strip_ansi(text).splitlines()]
    lines = [l if len(l) <= _MAX_LINE_CHARS else l[:_MAX_LINE_CHARS] + " …"
             for l in lines]
    # squeeze runs of blank lines
    squeezed: list[str] = []
    for line in lines:
        if not line.strip() and squeezed and not squeezed[-1].strip():
            continue
        squeezed.append(line)
    return dedupe_consecutive(collapse_external_frames(squeezed))


def prune_output(lines: list[str]) -> list[str]:
    """Heuristic prune for failing output > _FAIL_THRESHOLD lines."""
    total = len(lines)
    if total <= _FAIL_THRESHOLD:
        return lines

    head = lines[:_FAIL_HEAD]
    tail = lines[-_FAIL_TAIL:]
    middle = lines[_FAIL_HEAD:-_FAIL_TAIL]

    keep: list[int] = []
    for i, line in enumerate(middle):
        if _classify(line) and line.strip():
            keep.append(i)
            if i + 1 < len(middle):
                keep.append(i + 1)  # one line of context (source / message)
    seen: set[str] = set()
    errors: list[str] = []
    last = -2
    for i in sorted(set(keep)):
        if len(errors) >= _MAX_ERROR_LINES:
            break
        line = middle[i]
        if line in seen and _classify(line):
            continue  # same error message repeated far away
        if i != last + 1 and errors:
            errors.append("  ...")
        seen.add(line)
        errors.append(line)
        last = i

    out: list[str] = list(head)
    if errors:
        kept = sum(1 for e in errors if e != "  ...")
        out.append(f"[... {len(middle)} lines omitted, {kept} error/context "
                   "line(s) kept ...]")
        out.extend(errors)
    else:
        out.append(_OMIT.format(n=len(middle)))
    out.append("--- tail ---")
    out.extend(tail)
    return out


def summarize_success(lines: list[str], tail_n: int = _SUCCESS_TAIL) -> list[str]:
    """Success transcript: summary lines found earlier + the last *tail_n*."""
    tail = lines[-tail_n:] if tail_n > 0 else []
    earlier = lines[: len(lines) - len(tail)]
    summary = [l for l in earlier if _is_summary(l)][-5:]
    out: list[str] = []
    if summary:
        out.append("[summary]")
        out.extend(summary)
    omitted = len(earlier) - len(summary)
    if omitted > 0:
        out.append(_OMIT.format(n=omitted))
    out.extend(tail)
    return out


_SECRET_ENV_PREFIX = "CODEINE_ANON_"


def child_env(source: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for shell commands: never inherit anonymization secrets (S1)."""
    env = dict(os.environ if source is None else source)
    return {key: value for key, value in env.items()
            if not key.upper().startswith(_SECRET_ENV_PREFIX)}


def run_pruned_raw(command: str, workspace_root: str = ".", timeout: int = 30,
                   tail: int = _SUCCESS_TAIL) -> tuple[str, int]:
    """Like :func:`run_pruned` but also returns the raw transcript size."""
    try:
        proc = subprocess.run(
            command,
            cwd=workspace_root,
            shell=True,
            capture_output=True,
            env=child_env(),
            timeout=max(1, min(timeout, 600)),
        )
    except subprocess.TimeoutExpired as exc:
        partial = _decode(exc.stdout)
        tail_lines = clean_lines(partial)[-10:]
        body = ("\n[last output]\n" + "\n".join(tail_lines)) if tail_lines else ""
        return (f"[TIMEOUT] command exceeded {timeout}s and was killed:\n"
                f"  $ {command}{body}"), len(partial)
    except OSError as exc:
        return f"[ERROR] could not spawn command: {exc!r}\n  $ {command}", 0

    # Bytes in, decoded here: text mode would turn progress-bar "\r" into
    # newlines before strip_ansi() could resolve them.
    out = _decode(proc.stdout)
    err = _decode(proc.stderr)
    raw_chars = len(out) + len(err)
    merged = out.rstrip("\n")
    if err.strip():
        merged = (merged + "\n[stderr]\n" + err.rstrip("\n")).strip("\n")
    raw_lines = merged.count("\n") + 1 if merged else 0
    lines = clean_lines(merged) if merged else []

    if proc.returncode == 0:
        body = summarize_success(lines, max(0, min(tail, 200)))
        status = "[OK]"
    else:
        body = prune_output(lines)
        status = "[FAILED - output pruned to errors + head + tail]"
    header = (f"$ {command}\n[exit code: {proc.returncode} | "
              f"{raw_lines} raw lines -> {len(body)} shown]")
    return "\n".join([header, status] + body), raw_chars


def run_pruned(command: str, workspace_root: str = ".", timeout: int = 30,
               tail: int = _SUCCESS_TAIL) -> str:
    """Run *command* in *workspace_root* and return a pruned, dense summary."""
    return run_pruned_raw(command, workspace_root, timeout, tail)[0]
