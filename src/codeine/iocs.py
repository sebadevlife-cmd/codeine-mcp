"""Static indicator matching. Never execute hooks or resolve scanned hosts."""

import base64
import ipaddress
import re
from urllib.parse import urlsplit

from .cti_store import database
from .hud import note

HOST = re.compile(
    r"(?i)(?:https?://[^\s\"'<>]+|(?<![\w.-])(?:[a-z0-9-]{1,63}\.){1,32}[a-z]{2,63}\b|(?<![\w:])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{1,4}(?![\w:])|(?:\d{1,3}\.){3}\d{1,3}\b)"
)
ENCODED = re.compile(r"(?<![\w/])([A-Za-z0-9+/]{20,8192}={0,2})(?![\w/])")
COMMAND = re.compile(r"(?i)\b(?:curl|wget|powershell|cmd\.exe|bash|sh -c|exec|eval)\b")
HOOK = re.compile(r"""["'](?:preinstall|postinstall|install)["']\s*:""")


def host(value):
    if value.count(":") >= 2 and "/" not in value:
        addr = ipaddress.ip_address(value.strip("[]"))
        return str(addr) if addr.is_global else ""
    name = urlsplit(value if "://" in value else "//" + value).hostname
    if not name:
        return ""
    try:
        addr = ipaddress.ip_address(name)
        return str(addr) if addr.is_global else ""
    except ValueError:
        return name.rstrip(".").lower()


def import_list(path):
    with database() as db:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            value, *label = line.split()
            category = label[0] if label else "blocklist"
            key = host(value)
            if key and re.fullmatch(r"[\w.-]{1,40}", category):
                db.execute("INSERT OR REPLACE INTO iocs VALUES(?,?)", (key, category))


def indicators(line, blocked):
    for m in HOST.finditer(line):
        try:
            key = host(m[0])
        except ValueError:
            continue
        parts = key.split(".")
        for i in range(len(parts)):
            if category := blocked.get(".".join(parts[i:])):
                yield key, category
                break
    for m in ENCODED.finditer(line):
        value = m[1]
        try:
            data = (
                bytes.fromhex(value)
                if re.fullmatch(r"(?:[a-fA-F0-9]{2})+", value)
                else base64.b64decode(value + "==")
            )
            if COMMAND.search(data.replace(b"\0", b"").decode(errors="replace")):
                yield "encoded command", "suspicious"
        except ValueError:
            continue


def scan_repo_iocs(workspace_root: str = ".") -> str:
    """Scan repository text and install hooks for local indicators and encoded commands."""
    from .server import _abs, _iter_text_files

    with database() as db:
        blocked = dict(db.execute("SELECT host,category FROM iocs"))
    output = []
    for path, rel in _iter_text_files(_abs(workspace_root), ""):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            hook = path.name == "setup.py" or (path.name == "package.json" and HOOK.search(line))
            hits = list(dict.fromkeys(indicators(line, blocked)))
            if hook and re.search(r"(?i)\b(?:curl|wget)\b.*\|\s*(?:bash|sh|powershell)\b", line):
                hits.append(("download to shell", "suspicious"))
            for key, category in hits:
                note("detected")
                output.append(f"{rel}:{n} -> {key} -> " + ("install/" if hook else "") + category)
                if len(output) == 4:
                    return "\n".join(output)
    if not blocked:
        note("unknown")
        if not output:
            # Empty output reads as "clean". Say that coverage is partial instead.
            return ("[IOC] no local indicators loaded: coverage is partial. "
                    "Load a list with codeine-setup --blocklist PATH")
    return "\n".join(output)
