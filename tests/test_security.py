"""Regression tests for audit findings S1, S2, S4 and S6."""
from __future__ import annotations

import asyncio
import sys

import pytest
from mcp.server.fastmcp import FastMCP

from codeine import anonymize as core
from codeine import anonymize_mcp, indexer, runner
from codeine import server as srv

SECRET = "s" * 32


@pytest.fixture(autouse=True)
def _isolated_key(monkeypatch):
    monkeypatch.setenv("CODEINE_ANON_KEY", SECRET)
    monkeypatch.delenv("CODEINE_ANON_ALLOW_REVEAL", raising=False)
    core.reset_key_cache()
    yield
    core.reset_key_cache()


# --------------------------------------------------------------------------
# S1: the shell subprocess must not inherit anonymization secrets
# --------------------------------------------------------------------------

def test_child_env_drops_all_anonymization_variables():
    env = runner.child_env({
        "PATH": "x",
        "CODEINE_ANON_KEY": "secret",
        "CODEINE_ANON_KEY_FILE": "/tmp/key",
        "CODEINE_ANON_ALLOW_REVEAL": "1",
        "codeine_anon_extra": "1",
    })
    assert env == {"PATH": "x"}


def test_run_pruned_command_does_not_leak_anon_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEINE_ANON_KEY", "super-secret-key")
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(tmp_path / "anon.key"))
    code = ("import os; "
            "print(sum(k.upper().startswith('CODEINE_ANON_') for k in os.environ))")
    out = srv.run_pruned_command(f'{sys.executable} -c "{code}"', str(tmp_path))
    assert "super-secret-key" not in out
    assert "anon.key" not in out
    assert out.rsplit("[OK]", 1)[1].strip() == "0"


# --------------------------------------------------------------------------
# S2: reveal_text is not exposed to the model by default
# --------------------------------------------------------------------------

def test_reveal_tool_is_not_registered_by_default():
    mcp = FastMCP("test")
    anonymize_mcp.register_tools(mcp)
    names = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert names == {"anonymize_text", "detect_sensitive"}
    payload = anonymize_mcp.anonymize_text("mail juan@example.com", scope="s")
    assert "juan@example.com" not in payload
    with pytest.raises(PermissionError, match="CODEINE_ANON_ALLOW_REVEAL"):
        anonymize_mcp.reveal_text(payload, scope="s")


def test_reveal_tool_can_be_enabled_explicitly(monkeypatch):
    monkeypatch.setenv("CODEINE_ANON_ALLOW_REVEAL", "1")
    mcp = FastMCP("test")
    anonymize_mcp.register_tools(mcp)
    names = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert names == {"anonymize_text", "detect_sensitive", "reveal_text"}
    payload = anonymize_mcp.anonymize_text("mail juan@example.com", scope="s")
    import json
    text = json.loads(payload)["text"]
    assert json.loads(anonymize_mcp.reveal_text(text, scope="s"))["text"] == "mail juan@example.com"


# --------------------------------------------------------------------------
# S4: workspace_root must fall inside the configured roots
# --------------------------------------------------------------------------

def test_workspace_root_outside_allowed_roots_is_rejected(monkeypatch, tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "victim.py").write_text("def victim():\n    return 1\n", encoding="utf-8")
    monkeypatch.setenv("CODEINE_WORKSPACE_ROOTS", str(allowed))

    mapped = srv.repo_map(str(outside))
    assert "[ERROR]" in mapped and "outside allowed roots" in mapped

    res = srv.surgical_patch("victim.py", "victim", "def victim():\n    return 2\n",
                             workspace_root=str(outside))
    assert "[ERROR]" in res and "outside allowed roots" in res
    assert "return 1" in (outside / "victim.py").read_text(encoding="utf-8")
    assert not (outside / ".codeine").exists()

    out = srv.search_text("victim", str(outside))
    assert "[ERROR]" in out and "outside allowed roots" in out


def test_workspace_root_inside_allowed_roots_works(monkeypatch, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "inside.py").write_text("def inside():\n    return 1\n", encoding="utf-8")
    monkeypatch.setenv("CODEINE_WORKSPACE_ROOTS", str(allowed))
    out = srv.repo_map(str(allowed))
    assert out.startswith("[repo map:") and "inside.py" in out


def test_unset_roots_defaults_to_current_directory(monkeypatch, tmp_path):
    workdir = tmp_path / "cwd"
    outside = tmp_path / "outside"
    workdir.mkdir()
    outside.mkdir()
    (workdir / "ok.py").write_text("def ok():\n    pass\n", encoding="utf-8")
    (outside / "no.py").write_text("def no():\n    pass\n", encoding="utf-8")
    monkeypatch.delenv("CODEINE_WORKSPACE_ROOTS", raising=False)
    monkeypatch.chdir(workdir)
    assert srv.repo_map(str(workdir)).startswith("[repo map:")
    rejected = srv.repo_map(str(outside))
    assert "[ERROR]" in rejected and "outside allowed roots" in rejected


# --------------------------------------------------------------------------
# S6: the indexer and grep must not follow symlinks outside the workspace
# --------------------------------------------------------------------------

def test_indexer_ignores_outside_symlink_and_breaks_loops(tmp_path):
    workspace = tmp_path / "ws"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "good.py").write_text("def good_symbol():\n    return 1\n", encoding="utf-8")
    (outside / "secret.py").write_text("def secret_symbol():\n    return 42\n", encoding="utf-8")
    try:
        (workspace / "link.py").symlink_to(outside / "secret.py")
        (workspace / "loop").symlink_to(workspace, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this machine")

    stats = indexer.ensure_index(str(workspace))
    assert indexer.find_definitions(str(workspace), "secret_symbol") == []
    good = indexer.find_definitions(str(workspace), "good_symbol")
    assert len(good) == 1
    assert stats["symbols"] == 1
    assert "No matches" in srv.search_text("secret_symbol", str(workspace))
