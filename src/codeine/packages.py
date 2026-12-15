"""Check public, direct dependencies. Unknown facts cannot authorize an install."""

import json
import os
import re
import shlex
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote

from cvss import CVSS2, CVSS3, CVSS4

from .cti_store import cache_only, cached
from .hud import note
from .outbound import guard_outbound_context

OSV = "https://api.osv.dev/v1/query"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
POPULAR = {
    "npm": "react react-dom express lodash axios typescript webpack next vite vue chalk moment eslint jquery dotenv commander debug uuid",
    "PyPI": "requests flask django numpy pandas pydantic pillow pytest boto3 urllib3 fastapi tensorflow scipy beautifulsoup4 cryptography openai",
    "crates.io": "serde tokio regex rand clap anyhow syn libc serde_json",
}
VERSION = re.compile(r"[0-9][a-zA-Z0-9.+-]{0,80}")
NAME = re.compile(r"(?:@[a-z0-9_-]+/)?[a-z0-9][a-z0-9_.-]{0,150}")


def distance(a, b):
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row = row, [i]
        for j, y in enumerate(b, 1):
            row.append(min(row[-1] + 1, prev[j] + 1, prev[j - 1] + (x != y)))
    return row[-1]


def registry(name, ecosystem):
    slug = quote(name, safe="@")
    if ecosystem == "npm":

        def npm(d):
            return [d["dist-tags"]["latest"], d["time"]["created"], list(d["versions"])]

        latest, created, versions = cached("https://registry.npmjs.org/" + slug, project=npm)
        try:
            downloads = cached("https://api.npmjs.org/downloads/point/last-month/" + slug)[
                "downloads"
            ]
        except (OSError, ValueError, KeyError):
            downloads = None
    elif ecosystem == "PyPI":

        def pypi(d):
            releases = d["releases"]
            return [
                d["info"]["version"],
                min(f["upload_time_iso_8601"] for v in releases.values() for f in v),
                [k for k, v in releases.items() if any(not f.get("yanked") for f in v)],
            ]

        latest, created, versions = cached(f"https://pypi.org/pypi/{slug}/json", project=pypi)
        downloads = None
    else:

        def crate(d):
            c = d["crate"]
            return [
                c["max_stable_version"],
                c["created_at"],
                [v["num"] for v in d["versions"] if not v["yanked"]],
                c.get("recent_downloads"),
            ]

        latest, created, versions, downloads = cached(
            "https://crates.io/api/v1/crates/" + slug, project=crate
        )
    return latest, created, versions, downloads


def high(v):
    if str(v.get("database_specific", {}).get("severity")).upper() in {"HIGH", "CRITICAL"}:
        return True
    for rating in v.get("severity", []):
        score = rating["score"]
        if score in {"HIGH", "CRITICAL"}:
            return True
        parser = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}.get(rating.get("type"))
        if parser and parser(score).scores()[0] >= 7:
            return True
    return False


def risks(name, ecosystem, version):
    payload = {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    vulns = []
    for _ in range(5):
        page = cached(OSV, payload)
        if not isinstance(page, dict) or "error" in page or "code" in page:
            raise ValueError()
        vulns.extend(page.get("vulns", []))
        if not page.get("next_page_token"):
            break
        payload["page_token"] = page["next_page_token"]
    else:
        raise ValueError()
    if not vulns:
        return []
    kev = set(cached(KEV, project=lambda d: [v["cveID"] for v in d["vulnerabilities"]]))
    if not kev:
        raise ValueError()
    alerts = []
    for v in vulns:
        if v.get("withdrawn"):
            continue
        hits = kev.intersection([v["id"], *v.get("aliases", [])])
        if hits:
            alerts.insert(0, "KEV " + min(hits))
        elif v["id"].startswith("MAL-") or high(v):
            alerts.append("HIGH " + v["id"])
    return alerts


def audit(name, ecosystem, version=""):
    if len(name) > 214 or len(version) > 81:
        return "Unverified package or version"
    if guard_outbound_context(name)[1] or guard_outbound_context(version)[1]:
        return "Unverified package or version"
    name = name.lower()
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name)
    if (
        ecosystem not in POPULAR
        or not NAME.fullmatch(name)
        or (version and not VERSION.fullmatch(version))
    ):
        return "Unverified package or version"
    popular = POPULAR[ecosystem].split()
    typo = next((x for x in popular if name not in popular and distance(name, x) == 1), None)
    try:
        try:
            latest, created, versions, downloads = registry(name, ecosystem)
        except HTTPError as exc:
            if exc.code == 404:
                return f"{name}: not registered, possible slopsquatting"
            raise
        selected = version or latest
        if not VERSION.fullmatch(selected) or selected not in versions:
            return f"{name}: unverified release"
        age = datetime.now(UTC) - datetime.fromisoformat(created)
        alerts = risks(name, ecosystem, selected)
        if alerts:
            msg = f"{name}@{selected}: {alerts[0]}"
            if latest != selected and latest in versions and VERSION.fullmatch(latest):
                try:
                    if not risks(name, ecosystem, latest):
                        return msg + f" -> checked {latest}"
                except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
                    return msg + " (fix check unavailable)"
            return msg + " (no verified fix)"
        if typo:
            return f"{name}: possible typo of {typo}"
        if age.days < 14 or (downloads is not None and downloads < 100):
            return f"{name}: possible slopsquatting (age {age.days}d, downloads {downloads})"
        return ""
    except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
        return f"{name}: CTI unavailable"


def check_package_cti(package: str, ecosystem: str = "PyPI", version: str = "") -> str:
    """Check a public npm, PyPI or crates.io release against registry, OSV and KEV."""
    result = audit(package, ecosystem, version)
    if result:
        note(classification(result))
    return result or "OK"


def classification(message):
    return (
        "unknown"
        if any(word in message.lower() for word in ("unavailable", "unverified", "incomplete"))
        else "detected"
    )


def manifest(path):
    if path.name == "package.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            for name, version in data.get(section, {}).items():
                yield name, "npm", version or "*"
    elif path.name == "requirements.txt":
        for line in path.read_text(encoding="utf-8").splitlines():
            spec = line.split("#")[0].strip()
            if spec:
                yield parse_spec(spec, "PyPI")


def parse_spec(spec, eco):
    if eco == "PyPI":
        match = re.fullmatch(r"([\w.-]+)(?:\[[\w,.-]+\])?(?:==([\w.+-]+))?", spec)
        if not match:
            return "invalid!", "PyPI", ""
        return match[1], eco, match[2] or ""
    name, sep, version = spec.rpartition("@")
    return (name, eco, version) if name and sep else (spec, eco, "")


def batch(specs):
    start = time.monotonic()
    alerts = []
    for i, spec in enumerate(specs):
        if i >= 12 or time.monotonic() - start > 6:
            alerts.append("CTI incomplete: budget reached")
            break
        if msg := audit(*spec):
            alerts.append(msg)
            if len(alerts) == 3:
                alerts.append("CTI stopped after 3 alerts")
                break
    return "\n".join(alerts)


def manifest_warning(path):
    if path.name not in {"package.json", "requirements.txt"}:
        return ""
    token = cache_only.set(os.getenv("CODEINE_CTI_MANIFEST_ONLINE") != "1")
    try:
        msg = batch(manifest(path))
    except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
        msg = "CTI incomplete: invalid manifest"
    finally:
        cache_only.reset(token)
    if msg:
        for line in msg.splitlines():
            note(classification(line))
    return msg


INSTALL = re.compile(r"\b(npm|pnpm|yarn|pip3?|uv|cargo)\s+(?:install|add|i)\b", re.IGNORECASE)


def preflight(command, root):
    match = INSTALL.search(command)
    if not match:
        return ""
    manager = match[1].lower()
    eco = {"pip": "PyPI", "pip3": "PyPI", "uv": "PyPI", "cargo": "crates.io"}.get(manager, "npm")
    try:
        if re.search(r"[;&|$\x60\n<>]", command):
            raise ValueError()
        args = shlex.split(command[match.end() :])
        specs = []
        while args:
            arg = args.pop(0)
            if arg in {
                "--save",
                "--save-dev",
                "-D",
                "-S",
                "--dev",
                "--user",
                "-U",
                "--upgrade",
                "--no-audit",
                "--ignore-scripts",
            }:
                continue
            if arg in {"-r", "--requirement"} and args and args.pop(0) == "requirements.txt":
                specs.extend(manifest(Path(root) / "requirements.txt"))
            elif arg.startswith("-"):
                raise ValueError()
            else:
                specs.append(parse_spec(arg, eco))
        if not specs and eco == "npm":
            specs = list(manifest(Path(root) / "package.json"))
        msg = batch(specs) if specs else "No verifiable direct packages"
    except Exception:  # noqa: BLE001 - never forward raw provider or tool errors
        msg = "Unverified installation command"
    if msg:
        note("blocked")
    return msg
