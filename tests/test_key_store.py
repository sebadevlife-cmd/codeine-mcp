"""S1 regression tests: the master key lives in the system credential store."""
from __future__ import annotations

import uuid

import pytest

from codeine import anonymize as core


def _hide_home(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


@pytest.fixture
def fake_store(monkeypatch, tmp_path):
    store: dict[str, str] = {}
    monkeypatch.delenv("CODEINE_ANON_KEY", raising=False)
    monkeypatch.delenv("CODEINE_ANON_KEY_FILE", raising=False)
    monkeypatch.setattr(core, "_store_backend", lambda: "fake")
    monkeypatch.setattr(core, "_store_read", lambda target: store.get(target, ""))
    monkeypatch.setattr(core, "_store_write", lambda target, secret: store.__setitem__(target, secret))
    home = _hide_home(monkeypatch, tmp_path)
    core.reset_key_cache()
    yield store, home
    core.reset_key_cache()


def test_default_key_is_created_in_the_system_store_not_in_a_file(fake_store):
    store, home = fake_store
    first = core.load_key()
    assert len(first) == 32
    assert store[core.DEFAULT_KEYRING_TARGET] == first.hex()
    core.reset_key_cache()
    assert core.load_key() == first
    assert len(store) == 1
    assert not (home / ".codeine" / "anon.key").exists()
    assert not (home / ".codeine").exists()


def test_legacy_key_file_is_migrated_to_the_system_store_and_removed(fake_store):
    store, home = fake_store
    legacy = home / ".codeine" / "anon.key"
    legacy.parent.mkdir()
    old_secret = "ab" * 32
    legacy.write_text(old_secret + "\n", encoding="utf-8")
    assert core.load_key() == bytes.fromhex(old_secret)
    assert store[core.DEFAULT_KEYRING_TARGET] == old_secret
    assert not legacy.exists()
    core.reset_key_cache()
    assert core.load_key() == bytes.fromhex(old_secret)


def test_stale_legacy_key_file_is_deleted_when_store_has_a_key(fake_store):
    store, home = fake_store
    store[core.DEFAULT_KEYRING_TARGET] = "cd" * 32
    legacy = home / ".codeine" / "anon.key"
    legacy.parent.mkdir()
    legacy.write_text("ab" * 32 + "\n", encoding="utf-8")
    assert core.load_key() == bytes.fromhex("cd" * 32)
    assert not legacy.exists()


def test_missing_system_store_reports_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.delenv("CODEINE_ANON_KEY", raising=False)
    monkeypatch.delenv("CODEINE_ANON_KEY_FILE", raising=False)
    monkeypatch.setattr(core, "_store_backend", lambda: None)
    _hide_home(monkeypatch, tmp_path)
    core.reset_key_cache()
    try:
        with pytest.raises(core.AnonymizeError, match="CODEINE_ANON_KEY"):
            core.load_key()
    finally:
        core.reset_key_cache()


def test_real_system_store_round_trip(monkeypatch, tmp_path):
    if core._store_backend() is None:
        pytest.skip("no system credential store on this machine")
    target = f"codeine-anon/test-{uuid.uuid4().hex}"
    monkeypatch.setenv("CODEINE_ANON_KEYRING_TARGET", target)
    monkeypatch.delenv("CODEINE_ANON_KEY", raising=False)
    monkeypatch.delenv("CODEINE_ANON_KEY_FILE", raising=False)
    home = _hide_home(monkeypatch, tmp_path)
    core.reset_key_cache()
    try:
        core.delete_stored_key(target)
        core.reset_key_cache()
        token = core.make_token("EMAIL", "a@b.co", scope="s")
        first = core.load_key()
        assert len(first) == 32
        assert core._store_read(target) == first.hex()
        core.reset_key_cache()
        assert core.load_key() == first
        assert core.reveal(token, scope="s")[0] == "a@b.co"
        assert not (home / ".codeine" / "anon.key").exists()
    finally:
        core.delete_stored_key(target)
        core.reset_key_cache()
