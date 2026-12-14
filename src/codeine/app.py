"""Codeine server: context offloading tools plus reversible anonymization."""

from __future__ import annotations

from codeine import server
from codeine.anonymize_mcp import register_tools

from .hud import note
from .iocs import scan_repo_iocs
from .outbound import sanitize_external_input as sanitize
from .packages import check_package_cti


def sanitize_external_input(text: str) -> str:
    """Neutralize untrusted directives and delimit external data."""
    clean, n = sanitize(text, external=True)
    note("injections", n)
    return clean


def register_all():
    if "check_package_cti" in server.mcp._tool_manager._tools:
        return
    register_tools(server.mcp)
    for tool in (check_package_cti, scan_repo_iocs, sanitize_external_input):
        server.mcp.tool()(tool)


def main() -> None:
    register_all()
    server.main()


if __name__ == "__main__":
    main()
