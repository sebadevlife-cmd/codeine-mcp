"""Command line interface for reversible anonymization."""

from __future__ import annotations

import argparse
import io
import json
import sys
from typing import IO, Sequence

from . import anonymize as core
from .anonymize_mcp import _entity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeine-anonymize",
        description="Reversibly anonymize sensitive text read from stdin and write one JSON object to stdout.",
    )
    parser.add_argument("mode", nargs="?", choices=("anonymize", "reveal", "detect", "types"), default="anonymize")
    parser.add_argument("--scope", default="", help="namespace of the tokens; reveal with the same scope")
    parser.add_argument("--types", default="", help="comma separated sensitive types to detect (default: all)")
    parser.add_argument("--term", action="append", default=[], metavar="TERM", help="sensitive name to tokenize; repeatable")
    return parser


def main(argv: Sequence[str] | None = None, *, stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.mode == "types":
        all_types = core.sensitive_types()
        payload = {"count": len(all_types), "types": all_types}
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        target = stdout or sys.stdout
        if hasattr(target, "buffer"):
            target.buffer.write(line.encode("utf-8"))
            target.buffer.flush()
        else:
            target.write(line)
        return 0
    source = (stdin or io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")).read()
    types = [item.strip() for item in args.types.split(",") if item.strip()] or None
    try:
        if args.mode == "reveal":
            text, revealed, unrevealed = core.reveal(source, scope=args.scope)
            payload = {"text": text, "revealed": revealed, "unrevealed": unrevealed}
        elif args.mode == "detect":
            entities = core.detect(source, types=types, extra_terms=args.term)
            payload = {"count": len(entities), "entities": [_entity(entity) for entity in entities]}
        else:
            result = core.anonymize(source, scope=args.scope, types=types, extra_terms=args.term)
            payload = {
                "text": result.text,
                "count": len(result.entities),
                "entities": [_entity(entity) for entity in result.entities],
                "key_fingerprint": core.key_fingerprint(),
            }
    except core.AnonymizeError as exc:
        print(f"codeine-anonymize: {exc}", file=sys.stderr)
        return 1
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    target = stdout or sys.stdout
    if hasattr(target, "buffer"):
        target.buffer.write(line.encode("utf-8"))
        target.buffer.flush()
    else:
        target.write(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
