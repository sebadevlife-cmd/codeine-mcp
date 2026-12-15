"""User-owned intelligence data, never loaded from a scanned repository."""

import json
import os
import sqlite3
import time
import urllib.request
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path

cache_only = ContextVar("cache_only", default=False)


@contextmanager
def database():
    directory = Path(os.getenv("CODEINE_CTI_DIR") or Path.home() / ".codeine")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(directory / "cti.sqlite", timeout=0.5)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cache(k TEXT PRIMARY KEY, expires REAL, value TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS iocs(host TEXT PRIMARY KEY, category TEXT)")
        yield db


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload else None,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "codeine-mcp/1.2 (+https://github.com/sebadevlife-cmd/codeine-mcp)",
        },
    )
    with urllib.request.build_opener(NoRedirect).open(req, timeout=3) as response:
        return json.loads(response.read(16_000_000))


def cached(url, payload=None, project=None):
    key = json.dumps([url, payload], sort_keys=True)
    with database() as db:
        row = db.execute(
            "SELECT value FROM cache WHERE k=? AND expires>?", (key, time.time())
        ).fetchone()
        if row:
            return json.loads(row[0])
    if cache_only.get() or os.getenv("CODEINE_CTI_OFFLINE") == "1":
        raise OSError("Offline cache miss")
    value = download(url, payload)
    if project:
        value = project(value)
    with database() as db:
        db.execute("DELETE FROM cache WHERE expires<=?", (time.time(),))
        db.execute(
            "INSERT OR REPLACE INTO cache VALUES(?,?,?)",
            (key, time.time() + 86400, json.dumps(value)),
        )
    return value
