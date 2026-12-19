"""Shared test setup.

Workspaces are restricted to configured roots (S4). Tests use pytest's tmp_path,
so allow the temporary base directory unless a test overrides the variable.
"""
from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _allow_pytest_tmp_workspaces(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEINE_WORKSPACE_ROOTS", str(tmp_path.parent))


@pytest.fixture(autouse=True)
def _isolate_anonymization_key(monkeypatch):
    """Tests must never read or write the real credential store or key file."""
    if "CODEINE_ANON_KEY" not in os.environ:
        monkeypatch.setenv("CODEINE_ANON_KEY", "00" * 32)
