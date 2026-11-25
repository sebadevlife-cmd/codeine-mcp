"""Codeine server: context offloading tools plus reversible anonymization."""

from __future__ import annotations

from codeine import server
from codeine.anonymize_mcp import register_tools


def main() -> None:
    register_tools(server.mcp)
    server.main()


if __name__ == "__main__":
    main()
