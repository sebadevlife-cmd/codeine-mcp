"""v1.2 features: cleaner log pruning, import-aware callers, one-shot context
tools, extended surgical_patch and token accounting (all offline)."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from codeine import indexer, parser, runner  # noqa: E402
from codeine import server as srv  # noqa: E402

UTILS_PY = '''import os


def helper(x):
    return x + 1


def decorate(fn):
    return fn


@decorate
def wrapped():
    return helper(1)
'''

MAIN_PY = '''from utils import helper
import utils


class Service:
    def run(self):
        a = helper(2)
        b = utils.helper(3)
        return self.finish(a + b)

    def finish(self, v):
        return v


def unrelated(obj):
    return obj.helper()
'''

CONFIG_YAML = "database:\n  host: localhost\n  port: 5432\nfeature_flag: true\n"


@pytest.fixture()
def ws(tmp_path):
    (tmp_path / "utils.py").write_text(UTILS_PY, encoding="utf-8")
    (tmp_path / "main.py").write_text(MAIN_PY, encoding="utf-8")
    (tmp_path / "config.yaml").write_text(CONFIG_YAML, encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.py").write_text("feature_flag = 1\n", encoding="utf-8")
    return tmp_path


# --------------------------------------------------------------------------
# runner v2
# --------------------------------------------------------------------------

class TestRunnerV2:
    def test_strip_ansi_and_progress(self):
        text = "\x1b[31mred\x1b[0m\nload 10%\rload 50%\rload 100%\n"
        assert runner.strip_ansi(text).splitlines() == ["red", "load 100%"]

    def test_dedupe_consecutive(self):
        assert runner.dedupe_consecutive(["a", "a", "a", "b", "a"]) == ["a  [x 3]", "b", "a"]

    def test_collapse_external_python_frames(self):
        lines = [
            "Traceback (most recent call last):",
            '  File "/app/main.py", line 3, in <module>',
            "    run()",
            '  File "/venv/lib/python3.12/site-packages/lib/a.py", line 9, in f',
            "    g()",
            '  File "/venv/lib/python3.12/site-packages/lib/b.py", line 4, in g',
            "    raise X",
            "ValueError: boom",
        ]
        out = runner.collapse_external_frames(lines)
        assert out == lines[:3] + ["    [... 2 external frame(s) hidden ...]", "ValueError: boom"]

    def test_collapse_external_node_frames(self):
        lines = ["Error: nope", "    at main (/app/index.js:3:1)",
                 "    at Module._compile (node:internal/modules/cjs/loader:1:1)",
                 "    at x (/app/node_modules/lib/index.js:1:1)"]
        out = runner.collapse_external_frames(lines)
        assert out == lines[:2] + ["    [... 2 external frame(s) hidden ...]"]

    def test_new_error_patterns(self):
        for line in ("src/a.ts(3,5): error TS2322: Type 'x'", "  12:5  error  no-unused-vars",
                     "E       assert 1 == 2", "--- FAIL: TestX (0.00s)", "panic: runtime error"):
            assert runner._classify(line), line

    def test_success_keeps_summary_and_reports_sizes(self, tmp_path):
        code = ("print('3 passed in 0.1s'); [print('noise', i) for i in range(50)]")
        out = runner.run_pruned(f'{sys.executable} -c "{code}"', str(tmp_path), tail=5)
        assert "[OK]" in out and "3 passed" in out and "[summary]" in out
        assert "51 raw lines" in out
        assert "noise 10" not in out and "noise 49" in out

    def test_failure_keeps_error_context(self, tmp_path):
        code = ("[print('noise', i) for i in range(80)]; print('E   assert 1 == 2'); "
                "print('detail line'); [print('more', i) for i in range(40)]; "
                "import sys; sys.exit(1)")
        out = runner.run_pruned(f'{sys.executable} -c "{code}"', str(tmp_path))
        assert "[FAILED" in out and "E   assert 1 == 2" in out and "detail line" in out
        assert "noise 40" not in out

    def test_bytes_and_crlf_decoding(self):
        assert runner._decode(b"a\r\nb") == "a\nb"
        assert runner._decode(None) == ""


# --------------------------------------------------------------------------
# imports + callers
# --------------------------------------------------------------------------

class TestIndexV12:
    def test_extract_imports(self):
        imps = parser.extract_imports(MAIN_PY, "python")
        assert imps == ["from utils import helper", "import utils"]
        ts = parser.extract_imports('import {a} from "./svc";\nconst b = require("./b");', "typescript")
        assert 'import {a} from "./svc";' in ts and any("require" in i for i in ts)

    def test_imports_are_indexed(self, ws):
        indexer.ensure_index(ws)
        assert "from utils import helper" in indexer.imports_for(ws, "main.py")

    def test_attribute_calls_are_found(self, ws):
        indexer.ensure_index(ws)
        callers = {(c["name"], c["via"]) for c in indexer.find_callers(ws, "finish")}
        assert ("run", "attr") in callers
        helper_callers = {c["name"]: c for c in indexer.find_callers(ws, "helper")}
        assert {"run", "wrapped", "unrelated"} <= set(helper_callers)

    def test_caller_confidence(self, ws):
        indexer.ensure_index(ws)
        d = indexer.find_definitions(ws, "helper")[0]
        callers = {c["name"]: c for c in indexer.find_callers(ws, "helper")}
        conf = {name: indexer.caller_confidence(c, d, indexer.imports_for(ws, c["file_path"]))
                for name, c in callers.items()}
        assert conf["wrapped"] == "sure"          # same file
        assert conf["run"] == "sure"              # from utils import helper
        assert conf["unrelated"] == "maybe"       # obj.helper(): unknown receiver

    def test_old_index_is_rebuilt(self, ws):
        indexer.ensure_index(ws)
        conn = indexer.connect(ws)
        conn.execute("PRAGMA user_version=1")
        conn.execute("DELETE FROM imports")
        conn.commit()
        conn.close()
        stats = indexer.ensure_index(ws)
        assert stats["indexed"] == 2
        assert indexer.imports_for(ws, "main.py")


# --------------------------------------------------------------------------
# new tools
# --------------------------------------------------------------------------

class TestNewTools:
    def test_repo_map(self, ws):
        out = srv.repo_map(str(ws), 1500)
        assert out.startswith("[repo map: 2/2 files")
        assert "utils.py" in out and "L4 def helper(x): ·3" in out
        assert "L5 class Service: [run, finish]" in out
        assert "node_modules" not in out

    def test_repo_map_budget_and_prefix(self, ws):
        assert "files over budget" in srv.repo_map(str(ws), 1) or "2/2" in srv.repo_map(str(ws), 1)
        out = srv.repo_map(str(ws), 1500, path_prefix="main")
        assert "main.py" in out and "utils.py" not in out

    def test_symbol_context(self, ws):
        out = srv.symbol_context("helper", workspace_root=str(ws))
        assert "[utils.py:4-5] (function) def helper(x):" in out
        assert "L5:     return x + 1" in out
        assert "Called by:" in out and "main.py:6 (function) run\n" in out
        assert "main.py:15 (function) unrelated [maybe]" in out
        assert "L7: a = helper(2)" in out

    def test_symbol_context_callees(self, ws):
        out = srv.symbol_context("Service.run", workspace_root=str(ws))
        assert "Calls:" in out and "utils.py:4 def helper(x):" in out
        assert "main.py:11 def finish(self, v):" in out

    def test_impact_graph_tags_confidence(self, ws):
        out = srv.impact_graph("helper", str(ws))
        assert "utils.py:13 (function) wrapped\n" in out + "\n"
        assert "(function) run\n" in out and "unrelated [maybe]" in out
        assert "[maybe] = name match only" in out

    def test_search_text(self, ws):
        out = srv.search_text("feature_flag", str(ws))
        assert "config.yaml" in out and "L4: feature_flag: true" in out
        assert "node_modules" not in out
        assert "1 match(es) in 1 file(s)" in out

    def test_search_text_glob_regex_and_errors(self, ws):
        out = srv.search_text(r"def \w+\(", str(ws), glob="*.py", regex=True)
        assert "utils.py" in out and "config.yaml" not in out
        assert "No matches" in srv.search_text("zzz_none", str(ws))
        assert "[ERROR] bad regex" in srv.search_text("(", str(ws), regex=True)

    def test_read_lines(self, ws):
        out = srv.read_lines("config.yaml", 2, 3, str(ws))
        assert out.startswith("[config.yaml:2-3] (file has 4 lines)")
        assert "L2:   host: localhost" in out and "L4:" not in out
        assert "[ERROR]" in srv.read_lines("../x", 1, 2, str(ws))

    def test_read_symbol_batch_and_hash(self, ws):
        out = srv.read_symbol("helper, Service.finish, nope", workspace_root=str(ws))
        assert "def helper(x):  #" in out and "def finish(self, v):  #" in out
        assert "Symbol 'nope' not found" in out

    def test_stats_accumulate(self, ws):
        srv._STATS.clear()
        srv.read_symbol("helper", workspace_root=str(ws))
        srv.read_symbol("helper", workspace_root=str(ws))
        out = srv.codeine_stats()
        assert "read_symbol | 2 |" in out and "TOTAL | 2 |" in out


# --------------------------------------------------------------------------
# surgical_patch v2
# --------------------------------------------------------------------------

def _hash_of(ws, name):
    out = srv.read_symbol(name, workspace_root=str(ws))
    return out.split("  #", 1)[1].split()[0]


class TestPatchV2:
    def test_insert_after_and_before(self, ws):
        res = srv.surgical_patch("utils.py", "helper", "def added():\n    return 2",
                                 str(ws), position="after")
        assert "[PATCHED]" in res and "inserted after" in res
        res = srv.surgical_patch("utils.py", "wrapped", "def first():\n    return 0",
                                 str(ws), position="before")
        assert "[PATCHED]" in res
        text = (ws / "utils.py").read_text(encoding="utf-8")
        # inserted above the decorator, not between decorator and function
        assert "def first():\n    return 0\n\n@decorate\ndef wrapped():" in text
        assert "return x + 1\n\ndef added():" in text
        assert indexer.find_definitions(ws, "added")

    def test_append_to_file(self, ws):
        res = srv.surgical_patch("utils.py", "", "def tail():\n    pass", str(ws),
                                 position="after")
        assert "appended" in res
        assert (ws / "utils.py").read_text(encoding="utf-8").endswith("def tail():\n    pass\n")

    def test_delete_with_decorator(self, ws):
        res = srv.surgical_patch("utils.py", "wrapped", "", str(ws))
        assert "deleted" in res
        text = (ws / "utils.py").read_text(encoding="utf-8")
        assert "wrapped" not in text and "@decorate" not in text
        assert not indexer.find_definitions(ws, "wrapped")

    def test_expected_hash_guards_stale_edits(self, ws):
        h = _hash_of(ws, "helper")
        new = "def helper(x):\n    return x + 2"
        res = srv.surgical_patch("utils.py", "helper", new, str(ws), expected_hash="#" + h)
        assert "[PATCHED]" in res
        # the old hash no longer matches the new content
        res = srv.surgical_patch("utils.py", "helper", new, str(ws), expected_hash=h)
        assert "[REJECTED - stale]" in res

    def test_patch_returns_hash_matching_read(self, ws):
        res = srv.surgical_patch("utils.py", "helper", "def helper(x):\n    return x * 3",
                                 str(ws))
        assert res.endswith("#" + _hash_of(ws, "helper"))

    def test_check_command_output_is_appended(self, ws):
        res = srv.surgical_patch("utils.py", "helper", "def helper(x):\n    return x",
                                 str(ws), check_command=f'{sys.executable} -c "print(42)"')
        assert "[PATCHED]" in res and "[check]" in res and "42" in res

    def test_invalid_position_and_bad_insert_syntax(self, ws):
        assert "[ERROR] position" in srv.surgical_patch("utils.py", "helper", "x", str(ws),
                                                        position="middle")
        before = (ws / "utils.py").read_text(encoding="utf-8")
        res = srv.surgical_patch("utils.py", "helper", "def broken(:\n  pass", str(ws),
                                 position="after")
        assert "[REJECTED" in res
        assert (ws / "utils.py").read_text(encoding="utf-8") == before


def test_tool_descriptions_stay_compact():
    """Tool schemas ship with every request: keep the whole surface small."""
    import asyncio
    import json

    tools = asyncio.run(srv.mcp.list_tools())
    codeine_tools = [t for t in tools if t.name not in
                     {"anonymize_text", "reveal_text", "detect_sensitive", "check_package_cti", "scan_repo_iocs", "sanitize_external_input"}]
    size = sum(len(json.dumps({"n": t.name, "d": t.description, "s": t.inputSchema}))
               for t in codeine_tools)
    assert len(codeine_tools) == 12
    assert size / 4 < 2400, f"codeine tool schemas grew to ~{size // 4} tokens"


def test_qualified_method_read_only_returns_requested_class(tmp_path):
    (tmp_path / "multi.py").write_text(
        "class A:\n"
        "    def invoke(self):\n"
        "        return 1\n\n"
        "class B:\n"
        "    def invoke(self):\n"
        "        return 2\n", encoding="utf-8"
    )
    out = srv.read_symbol("B.invoke", "multi.py", str(tmp_path))
    assert "return 2" in out
    assert "return 1" not in out
    context = srv.symbol_context("B.invoke", "multi.py", str(tmp_path))
    assert "return 2" in context and "return 1" not in context


def test_attribute_caller_in_impact_graph(tmp_path):
    (tmp_path / "service.py").write_text(
        "class Service:\n"
        "    def _helper(self):\n"
        "        return 1\n\n"
        "    def run(self):\n"
        "        return self._helper()\n", encoding="utf-8"
    )
    result = srv.impact_graph("_helper", str(tmp_path))
    assert "Called by" in result and "run" in result
    assert any(x["name"] == "run" and x["via"] == "attr"
               for x in indexer.find_callers(tmp_path, "_helper"))


def test_call_site_after_first_32_is_indexed(tmp_path):
    body = "\n".join(f"    func{i}()" for i in range(40))
    (tmp_path / "many.py").write_text(
        "def late():\n    return 1\n\n"
        f"def runner():\n{body}\n    return late()\n",
        encoding="utf-8",
    )
    indexer.ensure_index(tmp_path)
    assert any(row["name"] == "runner" for row in indexer.find_callers(tmp_path, "late"))


def test_patch_releases_index_handle(tmp_path):
    """Windows: a patched workspace must stay deletable (no leaked index.db)."""
    import shutil

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "mod.py").write_text("def target():\n    return 0\n", encoding="utf-8")
    indexer.ensure_index(ws)
    res = srv.surgical_patch("mod.py", "target", "def target():\n    return 1",
                             workspace_root=str(ws))
    assert "[PATCHED]" in res
    shutil.rmtree(ws)  # PermissionError (WinError 32) if the connection leaked


def test_initialize_advertises_codeine_version():
    from codeine import __version__

    assert srv.mcp._mcp_server.version == __version__


def test_index_skips_links_outside_workspace(tmp_path):
    """A symlink inside the workspace must not index files from outside it."""
    import os

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("def leaked_secret():\n    return 1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "ok.py").write_text("def fine():\n    return 1\n", encoding="utf-8")
    try:
        os.symlink(outside, ws / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available on this platform")

    indexer.ensure_index(ws)
    assert not indexer.find_definitions(ws, "leaked_secret")
    assert indexer.find_definitions(ws, "fine")
    assert "leaked_secret" not in srv.repo_map(str(ws))
