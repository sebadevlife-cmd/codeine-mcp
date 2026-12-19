"""Reversible anonymization of sensitive data.

Sensitive values are replaced by opaque, self-contained tokens of the form
``[TYPE_<id>.<ciphertext>.<tag>]``. Tokens are produced with a deterministic
authenticated construction keyed by a local secret, so the exact original text
can always be restored with :func:`reveal` by anyone holding the same key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

SEP = "\x1f"

KEYRING_TARGET_ENV = "CODEINE_ANON_KEYRING_TARGET"
DEFAULT_KEYRING_TARGET = "codeine-anon/master"
KEYRING_SERVICE = "codeine-anon"

TOKEN_RE = re.compile(r"\[([A-Z][A-Z0-9_]*?)_([0-9a-f]{12})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{22})\]")

__all__ = [
    "AnonymizeError",
    "AnonymizeResult",
    "Entity",
    "anonymize",
    "detect",
    "key_fingerprint",
    "load_key",
    "reset_key_cache",
    "reveal",
    "sensitive_types",
]


class AnonymizeError(Exception):
    """Raised when anonymization cannot be performed safely."""


@dataclass(frozen=True)
class Entity:
    """One sensitive span in the original text and its reversible token."""

    type: str
    start: int
    end: int
    token: str


@dataclass(frozen=True)
class AnonymizeResult:
    """Anonymized text plus the entities that were replaced."""

    text: str
    entities: list[Entity]


def _hkdf(material: bytes, info: str) -> bytes:
    prk = hmac.new(b"\x00" * 32, material, hashlib.sha256).digest()
    return hmac.new(prk, info.encode("utf-8") + b"\x01", hashlib.sha256).digest()


class _Keys:
    __slots__ = ("id", "nonce", "enc", "mac", "fingerprint")

    def __init__(self, master: bytes) -> None:
        self.id = _hkdf(master, "codeine-anon/id")
        self.nonce = _hkdf(master, "codeine-anon/nonce")
        self.enc = _hkdf(master, "codeine-anon/enc")
        self.mac = _hkdf(master, "codeine-anon/mac")
        self.fingerprint = hashlib.sha256(master).hexdigest()[:16]


_keys: _Keys | None = None


def reset_key_cache() -> None:
    """Forget the cached key so the next call resolves it again."""

    global _keys
    _keys = None


def _decode_secret(secret: str) -> bytes:
    stripped = secret.strip()
    if re.fullmatch(r"[0-9a-fA-F]{32,}", stripped) and len(stripped) % 2 == 0:
        return bytes.fromhex(stripped)
    try:
        decoded = base64.b64decode(stripped + "=" * (-len(stripped) % 4), altchars=b"-_", validate=True)
    except ValueError:
        decoded = b""
    if len(decoded) >= 32:
        return decoded
    return hashlib.sha256(("codeine-anon-passphrase:" + stripped).encode("utf-8")).digest()


class _StoreUnavailable(Exception):
    """The operating system credential store cannot be used on this machine."""


def _legacy_key_file() -> Path:
    return Path.home() / ".codeine" / "anon.key"


def _read_key_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return ""


def _load_key_file(path: Path) -> bytes:
    existing = _read_key_file(path)
    if existing:
        return _decode_secret(existing)
    path.parent.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(32)
    try:
        handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        existing = _read_key_file(path)
        if existing:
            return _decode_secret(existing)
        raise AnonymizeError(f"Key file {path} exists but is empty") from exc
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(secret + "\n")
    return bytes.fromhex(secret)


def keyring_target() -> str:
    """Entry name used in the operating system credential store."""

    return os.environ.get(KEYRING_TARGET_ENV, "").strip() or DEFAULT_KEYRING_TARGET


def _store_backend() -> str | None:
    """Name of the available system credential store, or ``None``."""

    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos" if shutil.which("security") else None
    if sys.platform.startswith("linux"):
        return "libsecret" if shutil.which("secret-tool") else None
    return None


_win_api_cache: tuple | None = None


def _windows_api() -> tuple:
    global _win_api_cache
    if _win_api_cache is None:
        import ctypes
        from ctypes import wintypes

        class _FileTime(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        class _CredentialW(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", _FileTime),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi.CredReadW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CredentialW)),
        ]
        advapi.CredReadW.restype = wintypes.BOOL
        advapi.CredWriteW.argtypes = [ctypes.POINTER(_CredentialW), wintypes.DWORD]
        advapi.CredWriteW.restype = wintypes.BOOL
        advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        advapi.CredDeleteW.restype = wintypes.BOOL
        advapi.CredFree.argtypes = [ctypes.c_void_p]
        advapi.CredFree.restype = None
        _win_api_cache = (ctypes, _CredentialW, advapi)
    return _win_api_cache


_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
_ERROR_NOT_FOUND = 1168


def _windows_read(target: str) -> str:
    ctypes, credential_type, advapi = _windows_api()
    pointer = ctypes.POINTER(credential_type)()
    if not advapi.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
        error = ctypes.get_last_error()
        if error == _ERROR_NOT_FOUND:
            return ""
        raise _StoreUnavailable(f"CredReadW failed with error {error}")
    try:
        credential = pointer.contents
        raw = ctypes.string_at(credential.CredentialBlob, credential.CredentialBlobSize)
        return raw.decode("utf-16-le").strip()
    finally:
        advapi.CredFree(pointer)


def _windows_write(target: str, secret: str) -> None:
    ctypes, credential_type, advapi = _windows_api()
    data = secret.encode("utf-16-le")
    blob = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    credential = credential_type()
    credential.Type = _CRED_TYPE_GENERIC
    credential.TargetName = target
    credential.CredentialBlobSize = len(data)
    credential.CredentialBlob = ctypes.cast(blob, ctypes.POINTER(ctypes.c_ubyte))
    credential.Persist = _CRED_PERSIST_LOCAL_MACHINE
    credential.UserName = "codeine"
    if not advapi.CredWriteW(ctypes.byref(credential), 0):
        raise _StoreUnavailable(f"CredWriteW failed with error {ctypes.get_last_error()}")


def _windows_delete(target: str) -> bool:
    ctypes, _credential_type, advapi = _windows_api()
    if advapi.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
        return True
    error = ctypes.get_last_error()
    if error == _ERROR_NOT_FOUND:
        return False
    raise _StoreUnavailable(f"CredDeleteW failed with error {error}")


def _macos_read(target: str) -> str:
    proc = subprocess.run(
        ["security", "find-generic-password", "-s", KEYRING_SERVICE, "-a", target, "-w"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    if proc.returncode == 44:
        return ""
    raise _StoreUnavailable(proc.stderr.strip() or f"security exited with {proc.returncode}")


def _macos_write(target: str, secret: str) -> None:
    proc = subprocess.run(
        ["security", "add-generic-password", "-U", "-s", KEYRING_SERVICE, "-a", target, "-w", secret],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise _StoreUnavailable(proc.stderr.strip() or f"security exited with {proc.returncode}")


def _macos_delete(target: str) -> bool:
    proc = subprocess.run(
        ["security", "delete-generic-password", "-s", KEYRING_SERVICE, "-a", target],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode == 0


def _libsecret_read(target: str) -> str:
    proc = subprocess.run(
        ["secret-tool", "lookup", "service", KEYRING_SERVICE, "account", target],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    if not proc.stderr.strip():
        return ""
    raise _StoreUnavailable(proc.stderr.strip())


def _libsecret_write(target: str, secret: str) -> None:
    proc = subprocess.run(
        ["secret-tool", "store", "--label", f"{KEYRING_SERVICE} ({target})",
         "service", KEYRING_SERVICE, "account", target],
        input=secret, capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise _StoreUnavailable(proc.stderr.strip() or f"secret-tool exited with {proc.returncode}")


def _libsecret_delete(target: str) -> bool:
    proc = subprocess.run(
        ["secret-tool", "clear", "service", KEYRING_SERVICE, "account", target],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode == 0


_STORE_FUNCTIONS = {
    "windows": (_windows_read, _windows_write, _windows_delete),
    "macos": (_macos_read, _macos_write, _macos_delete),
    "libsecret": (_libsecret_read, _libsecret_write, _libsecret_delete),
}


def _store_functions() -> tuple | None:
    return _STORE_FUNCTIONS.get(_store_backend() or "")


def _store_read(target: str) -> str:
    functions = _store_functions()
    if functions is None:
        raise _StoreUnavailable("no system credential store is available")
    return functions[0](target)


def _store_write(target: str, secret: str) -> None:
    functions = _store_functions()
    if functions is None:
        raise _StoreUnavailable("no system credential store is available")
    functions[1](target, secret)


def _store_delete(target: str) -> bool:
    functions = _store_functions()
    return functions[2](target) if functions else False


def delete_stored_key(target: str | None = None) -> bool:
    """Remove the key from the system credential store (rotation/reset helper)."""

    return _store_delete(target or keyring_target())


def _store_error(backend: str, action: str, exc: Exception) -> AnonymizeError:
    return AnonymizeError(
        f"No anonymization key available: cannot {action} the {backend} credential store ({exc}); "
        "set CODEINE_ANON_KEY"
    )


def _remove_legacy_key_file(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def load_key() -> bytes:
    """Return the master key.

    Order: ``CODEINE_ANON_KEY``, an explicit ``CODEINE_ANON_KEY_FILE``, then the
    operating system credential store. ``~/.codeine/anon.key`` is never written;
    a leftover file is read only to migrate its key into an empty store, and is
    deleted in every case.
    """

    from_env = os.environ.get("CODEINE_ANON_KEY", "").strip()
    if from_env:
        return _decode_secret(from_env)
    custom = os.environ.get("CODEINE_ANON_KEY_FILE", "").strip()
    if custom:
        try:
            return _load_key_file(Path(custom).expanduser())
        except OSError as exc:
            raise AnonymizeError(
                f"No anonymization key available: cannot use CODEINE_ANON_KEY_FILE {custom} ({exc}); "
                "set CODEINE_ANON_KEY"
            ) from exc
    backend = _store_backend()
    if backend is None:
        raise AnonymizeError(
            "No anonymization key available: set CODEINE_ANON_KEY, set "
            "CODEINE_ANON_KEY_FILE, or install a system credential store"
        )
    target = keyring_target()
    try:
        stored = _store_read(target)
    except _StoreUnavailable as exc:
        raise _store_error(backend, "read", exc) from exc
    legacy = _legacy_key_file()
    if stored:
        _remove_legacy_key_file(legacy)
        return _decode_secret(stored)
    try:
        existing = _read_key_file(legacy)
    except OSError:
        existing = ""
    secret = existing or secrets.token_hex(32)
    try:
        _store_write(target, secret)
    except _StoreUnavailable as exc:
        raise _store_error(backend, "write", exc) from exc
    if existing:
        _remove_legacy_key_file(legacy)
    return _decode_secret(secret)


def _current_keys() -> _Keys:
    global _keys
    if _keys is None:
        _keys = _Keys(load_key())
    return _keys


def key_fingerprint() -> str:
    """Public identifier of the active key, safe to display and compare."""

    return _current_keys().fingerprint


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64u(text: str) -> bytes | None:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError:
        return None


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = (length + 31) // 32
    stream = b"".join(hmac.new(key, nonce + index.to_bytes(4, "big"), hashlib.sha256).digest() for index in range(blocks))
    return stream[:length]


def _xor(data: bytes, mask: bytes) -> bytes:
    return (int.from_bytes(data, "big") ^ int.from_bytes(mask, "big")).to_bytes(len(data), "big")


def make_token(entity_type: str, value: str, *, scope: str = "") -> str:
    """Build the reversible token that represents ``value``."""

    keys = _current_keys()
    data = value.encode("utf-8")
    context = f"{scope}{SEP}{entity_type}{SEP}".encode("utf-8")
    token_id = hmac.new(keys.id, context + value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    nonce = hmac.new(keys.nonce, context + token_id.encode("ascii"), hashlib.sha256).digest()[:16]
    ciphertext = _xor(data, _keystream(keys.enc, nonce, len(data)))
    tag = hmac.new(keys.mac, context + token_id.encode("ascii") + SEP.encode("utf-8") + ciphertext, hashlib.sha256).digest()[:16]
    return f"[{entity_type}_{token_id}.{_b64u(ciphertext)}.{_b64u(tag)}]"


def open_token(entity_type: str, token_id: str, ciphertext_b64: str, tag_b64: str, *, scope: str = "") -> str | None:
    """Restore the original value of a token, or ``None`` if it does not verify."""

    keys = _current_keys()
    ciphertext = _unb64u(ciphertext_b64)
    tag = _unb64u(tag_b64)
    if ciphertext is None or tag is None or len(tag) != 16 or len(ciphertext) == 0:
        return None
    context = f"{scope}{SEP}{entity_type}{SEP}".encode("utf-8")
    suffix = context + token_id.encode("ascii") + SEP.encode("utf-8")
    expected = hmac.new(keys.mac, suffix + ciphertext, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected, tag):
        return None
    nonce = hmac.new(keys.nonce, context + token_id.encode("ascii"), hashlib.sha256).digest()[:16]
    try:
        return _xor(ciphertext, _keystream(keys.enc, nonce, len(ciphertext))).decode("utf-8")
    except UnicodeDecodeError:
        return None


Verdict = bool | int | None
Validator = Callable[[re.Match[str], str], Verdict]

_UPPER = "A-ZÁÉÍÓÚÑÜÀÈÌÒÙÂÊÎÔÛÇ"
_LOWER = "a-záéíóúñüàèìòùâêîôûç"
_NAME_WORD = rf"(?:[{_UPPER}][{_LOWER}'’\-]+|[{_UPPER}]{{2,}}\.?)"
_NAME_CONNECTOR = r"(?:(?:de|del|la|las|los|van|von|da|di|du|y|e|Mac|Mc)\s+)?"
_NAME = rf"{_NAME_WORD}(?:\s+{_NAME_CONNECTOR}{_NAME_WORD}){{0,3}}"
_PERSON_CUE = (
    r"(?i:nombre(?:\s+(?:completo|y\s+apellidos))?|se\s+llama|contacto|solicitante|titular|a\s+nombre\s+de"
    r"|firmado\s+por|suscrito\s+por|atendido\s+por|Sr\.|Sra\.|Srta\.|D\.|Dña\.?|Dr\.|Dra\.|Mr\.|Mrs\.|Ms\.|Prof\.)"
)
_COMPANY_CUE = r"(?i:empresa|compañ[íi]a|sociedad|cliente|raz[óo]n\s+social|organizaci[óo]n|customer|company|client|tenant)"
_ADDRESS_CUE = r"(?i:direcci[óo]n|domicilio|address)"
_STREET = r"(?i:Calle|Avenida|Avda\.|Paseo|Plaza|Camino|Carretera|Pol[íi]gono|Callej[óo]n|Ronda|Traves[íi]a|Urbanizaci[óo]n)"
_LEGAL = (
    r"(?:S\.?\s?L\.?U?\.?|S\.?\s?A\.?U?\.?|S\.?\s?R\.?\s?L\.?|S\.?\s?A\.?\s?S\.?"
    r"|S\.?\s?A\.?\s+de\s+C\.?\s?V\.?|SLU|SAL|SL|SA|SRL|SAS|SpA|Ltda\.?"
    r"|Ltd\.?|Limited|Inc\.?|LLC|GmbH|Corp\.?|Corporation|C[íi]a\.?)"
)
_SECRET_KEY = (
    r"(?:password|passwd|pwd|[\w-]*secret|[\w-]*token|api[_-]?key|apikey|access[_-]?key"
    r"|auth|authorization|credentials?|private[_-]?key)"
)

_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_SECRET_STOPWORDS = {
    "string", "strings", "changeme", "change_me", "example", "placeholder", "none", "null", "true", "false",
    "undefined", "required", "redacted", "hidden", "your_key", "your_token", "your_secret",
}
_IBAN_LENGTHS = {
    "AD": 24, "AT": 20, "AZ": 28, "BE": 16, "BH": 22, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27,
    "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "KW": 30, "LT": 20, "LU": 20, "LV": 21, "MC": 27,
    "MD": 24, "ME": 22, "MK": 19, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24,
    "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26, "VA": 22,
}


def _iban_pattern() -> str:
    parts = []
    for country, length in sorted(_IBAN_LENGTHS.items()):
        rest = length - 4
        full, tail = divmod(rest, 4)
        body = "(?: ?[A-Z0-9]{4}){%d}" % full + ("(?: ?[A-Z0-9]{%d})" % tail if tail else "")
        parts.append(country + r"\d{2}" + body)
    return "(?:" + "|".join(parts) + ")"


def _luhn_ok(digits: Sequence[int]) -> bool:
    total = 0
    for offset, digit in enumerate(reversed(digits)):
        if offset % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _dni_ok(number: str, letter: str) -> bool:
    return _DNI_LETTERS[int(number) % 23] == letter


def _valid_dni(match: re.Match[str], _text: str) -> Verdict:
    value = match.group(0)
    return _dni_ok(value[:8], value[8])


def _valid_nie(match: re.Match[str], _text: str) -> Verdict:
    value = match.group(0)
    return _dni_ok(str("XYZ".index(value[0])) + value[1:8], value[8])


def _valid_cif(match: re.Match[str], _text: str) -> Verdict:
    value = match.group(0)
    digits = value[1:8]
    total = sum(int(d) for d in digits[1::2])
    for digit in digits[0::2]:
        total += sum(int(part) for part in str(int(digit) * 2))
    units = total % 10
    letter = "JABCDEFGHI"[units]
    control = value[8]
    if value[0] in "PQSNWR":
        return control == letter
    if value[0] in "ABEH":
        return control == str(units)
    return control == str(units) or control == letter


def _valid_iban(match: re.Match[str], _text: str) -> Verdict:
    compact = match.group(0).replace(" ", "")
    if not compact.isascii() or not compact.isalnum():
        return None
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(char, 36)) for char in rearranged)) % 97 == 1


def _valid_card(match: re.Match[str], _text: str) -> Verdict:
    digits = [int(char) for char in match.group(0) if char.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return None
    return _luhn_ok(digits)


_IPV6_DOC = ipaddress.IPv6Network("2001:db8::/32")


def _valid_es_nss(match: re.Match[str], _text: str) -> Verdict:
    digits = re.sub(r"\D", "", match.group(_group_of(match)))
    if len(digits) != 12:
        return None
    province, subscriber, control = int(digits[:2]), int(digits[2:10]), int(digits[10:12])
    if not (1 <= province <= 53 or province == 66):
        return None
    base = province * 10_000_000 + subscriber if subscriber < 10_000_000 else int(digits[:10])
    return base % 97 == control


def _valid_us_ssn(match: re.Match[str], _text: str) -> Verdict:
    digits = re.sub(r"\D", "", match.group(_group_of(match)))
    if len(digits) != 9:
        return None
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:9])
    if area in (0, 666) or area >= 900 or group == 0 or serial == 0:
        return None
    return True


def _valid_ar_cuit(match: re.Match[str], _text: str) -> Verdict:
    digits = re.sub(r"\D", "", match.group(_group_of(match)))
    if len(digits) != 11:
        return None
    weights = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    rem = 11 - (sum(int(digit) * weight for digit, weight in zip(digits[:10], weights)) % 11)
    expected = 0 if rem == 11 else 9 if rem == 10 else rem
    return int(digits[10]) == expected


def _valid_br_cpf(match: re.Match[str], _text: str) -> Verdict:
    digits = re.sub(r"\D", "", match.group(_group_of(match)))
    if len(digits) != 11 or len(set(digits)) == 1:
        return None
    first = (sum(int(digits[i]) * (10 - i) for i in range(9)) * 10) % 11
    first = 0 if first == 10 else first
    second = (sum(int(digits[i]) * (11 - i) for i in range(10)) * 10) % 11
    second = 0 if second == 10 else second
    return int(digits[9]) == first and int(digits[10]) == second


def _valid_cl_rut(match: re.Match[str], _text: str) -> Verdict:
    compact = re.sub(r"[.\-]", "", match.group(_group_of(match))).upper()
    if len(compact) < 8 or not compact[:-1].isdigit():
        return None
    body, dv = compact[:-1], compact[-1]
    total = 0
    for idx, ch in enumerate(reversed(body)):
        total += int(ch) * (2 + (idx % 6))
    rem = 11 - (total % 11)
    expected = "0" if rem == 11 else "K" if rem == 10 else str(rem)
    return dv == expected


def _valid_eth_checksum(match: re.Match[str], _text: str) -> Verdict:
    value = match.group(_group_of(match))
    hex_body = value[2:]
    return any("A" <= ch <= "F" for ch in hex_body) and any("a" <= ch <= "f" for ch in hex_body)


def _valid_ipv4(match: re.Match[str], _text: str) -> Verdict:
    first, second, third, fourth = (int(part) for part in match.group(0).split("."))
    if max(first, second, third, fourth) < 100:
        return None
    if first in (0, 10, 127) or first >= 224 or (first == 100 and 64 <= second <= 127):
        return None
    if (first == 169 and second == 254) or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168):
        return None
    return True


def _valid_ipv6(match: re.Match[str], _text: str) -> Verdict:
    raw = match.group(0)
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr in _IPV6_DOC:
        return None
    return True


def _valid_mac(match: re.Match[str], _text: str) -> Verdict:
    raw = match.group(0)
    if ":" in raw and "-" in raw:
        return None
    compact = raw.replace(":", "").replace("-", "").lower()
    if compact in ("0" * 12, "f" * 12):
        return None
    return True


def _trim_end(match: re.Match[str], _text: str) -> Verdict:
    group = _group_of(match)
    value = match.group(group).rstrip(" \t.,;:)]}*•-")
    end = match.start(group) + len(value)
    return end if end - match.start(group) >= 2 else None


def _group_of(match: re.Match[str]) -> int:
    return 1 if match.lastgroup == "value" else 0


def _trim_company(match: re.Match[str], _text: str) -> Verdict:
    group = _group_of(match)
    raw = match.group(group)
    start = match.start(group)
    suffix = re.search(rf"(?:{_LEGAL})(?=[\s.,;:)|]|$)", raw)
    if suffix:
        end = start + suffix.end()
        return end if end - start >= 2 else None
    cut = re.search(r"\s[({|]\s|\s[({]|[,;|]", raw)
    end = start + (cut.start() if cut else len(raw.rstrip(" \t.,;:)]}*•-")))
    return end if end - start >= 2 else _trim_end(match, _text)


_SECRET_CODE_REF = re.compile(r"(?i)^(?:process\.env\.|os\.environ|import\.lib\.|getenv\(|config\.|settings\.|self\.|this\.)|\(\s*\)$")


def _valid_secret(match: re.Match[str], text: str) -> Verdict:
    value = match.group("value")
    bare = value.strip("\"'")
    if value[0] not in "\"'" and text[match.end():match.end() + 1] == "(":
        return None
    if bare.lower() in _SECRET_STOPWORDS or re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", bare):
        return None
    if _SECRET_CODE_REF.search(bare) or bare[0] in "<{$%&*!":
        return None
    return _trim_end(match, text)


@dataclass(frozen=True)
class _Detector:
    type: str
    pattern: re.Pattern[str]
    validate: Validator | None = None


def _detectors() -> list[_Detector]:
    return [
        # --- Credentials, keys, tokens & webhooks ---
        _Detector("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")),
        _Detector("AZURE_CONN", re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[^;\s\"']+;AccountKey=[A-Za-z0-9+/=]{20,}(?:;[^\s\"']*)?")),
        _Detector("SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
        _Detector("DISCORD_WEBHOOK", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+")),
        _Detector("ZAPIER_WEBHOOK", re.compile(r"https://hooks\.zapier\.com/hooks(?:Catch)?/[A-Za-z]+/\d+/[A-Za-z0-9]+")),
        _Detector("URL_CRED", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@?#]+:[^\s/@?#]+@[^\s<>\"']+")),
        _Detector("JWT", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")),
        _Detector("BEARER", re.compile(r"(?i:\b(?:Bearer|Basic|Token)\s+)[A-Za-z0-9\-._~+/=]{16,}(?![A-Za-z0-9\-._~+/])")),
        _Detector("SESSION_COOKIE", re.compile(r"(?<![\w-])(?:sessionid|JSESSIONID|PHPSESSID|connect\.sid|agora_session|__Secure-[\w-]+|__Host-[\w-]+)=(?P<value>[A-Za-z0-9%._~+/=-]{12,})")),
        _Detector("ANTHROPIC_KEY", re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{24,}(?![A-Za-z0-9_-])")),
        _Detector("OPENAI_KEY", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
        _Detector("GITHUB_TOKEN", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9])")),
        _Detector("GITLAB_TOKEN", re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
        _Detector("HUGGINGFACE_TOKEN", re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])")),
        _Detector("NPM_TOKEN", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])")),
        _Detector("PYPI_TOKEN", re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])")),
        _Detector("SLACK_TOKEN", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")),
        _Detector("GOOGLE_KEY", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
        _Detector("AWS_KEY", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
        _Detector("STRIPE_KEY", re.compile(r"(?<![A-Za-z0-9_])(?:[psr]k_live_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{16,})(?![A-Za-z0-9])")),
        _Detector("SENDGRID_KEY", re.compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")),
        _Detector("TELEGRAM_BOT", re.compile(r"(?<!\d)\d{8,10}:[A-Za-z0-9_-]{30,45}(?![A-Za-z0-9_-])")),
        # --- Contact, financial & crypto ---
        _Detector("EMAIL", re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w.-])")),
        _Detector("IBAN", re.compile(r"(?<![A-Z0-9])" + _iban_pattern() + r"(?![A-Z0-9])"), _valid_iban),
        _Detector("SWIFT_BIC", re.compile(r"(?<![\w-])(?i:SWIFT(?:/BIC)?|BIC(?:/SWIFT)?)[\"']?\s*[:=#]?\s*[\"']?(?P<value>[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![A-Z0-9])")),
        _Detector("CARD", re.compile(r"(?<![\w.-])\d(?:[ -]?\d){11,18}(?!\d)"), _valid_card),
        _Detector("CRYPTO_WALLET", re.compile(r"(?<![A-Za-z0-9])bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,59}(?![A-Za-z0-9])")),
        _Detector("CRYPTO_WALLET", re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![A-Za-z0-9])"), _valid_eth_checksum),
        _Detector("CRYPTO_WALLET", re.compile(r"(?<![\w-])(?i:wallet|billetera|ethereum|eth|btc|bitcoin|crypto(?:\s+address)?)[\"']?\s*[:=#]\s*[\"']?(?P<value>0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,59})(?![A-Za-z0-9])")),
        # --- Government & tax IDs (ES, EU, US, LATAM) ---
        _Detector("ES_NSS", re.compile(r"(?<!\d)\d{2}[/-]\d{8}[/-]\d{2}(?!\d)"), _valid_es_nss),
        _Detector("ES_NSS", re.compile(r"(?<![\w-])(?i:NSS|NUSS|NAF|Seguridad\s+Social)[\"']?\s*[:=#]?\s*[\"']?(?P<value>\d{2}[\s/-]?\d{8}[\s/-]?\d{2})(?!\d)"), _valid_es_nss),
        _Detector("ES_CIF", re.compile(r"(?<![A-Za-z0-9])[ABCDEFGHJNPQRSUVW]\d{7}[0-9A-J](?![A-Za-z0-9])"), _valid_cif),
        _Detector("ES_NIE", re.compile(r"(?<![A-Za-z0-9])[XYZ]\d{7}[A-Z](?![A-Za-z0-9])"), _valid_nie),
        _Detector("ES_DNI", re.compile(r"(?<!\d)\d{8}[A-Z](?![A-Za-z0-9])"), _valid_dni),
        _Detector("US_SSN", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), _valid_us_ssn),
        _Detector("US_SSN", re.compile(r"(?<![\w-])(?i:SSN|Social\s+Security(?:\s+Number)?)[\"']?\s*[:=#]?\s*[\"']?(?P<value>\d{3}[\s-]?\d{2}[\s-]?\d{4})(?!\d)"), _valid_us_ssn),
        _Detector("AR_CUIT", re.compile(r"(?<!\d)(?:20|23|24|27|30|33|34)-\d{8}-\d(?!\d)"), _valid_ar_cuit),
        _Detector("AR_CUIT", re.compile(r"(?<![\w-])(?i:CUIT|CUIL)[\"']?\s*[:=#]?\s*[\"']?(?P<value>(?:20|23|24|27|30|33|34)-?\d{8}-?\d)(?!\d)"), _valid_ar_cuit),
        _Detector("BR_CPF", re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)"), _valid_br_cpf),
        _Detector("BR_CPF", re.compile(r"(?<![\w-])(?i:CPF)[\"']?\s*[:=#]?\s*[\"']?(?P<value>\d{3}\.?\d{3}\.?\d{3}-?\d{2})(?!\d)"), _valid_br_cpf),
        _Detector("CL_RUT", re.compile(r"(?<!\d)\d{1,2}\.\d{3}\.\d{3}-[0-9Kk](?![A-Za-z0-9])"), _valid_cl_rut),
        _Detector("CL_RUT", re.compile(r"(?<![\w-])(?i:RUT|RUN)[\"']?\s*[:=#]?\s*[\"']?(?P<value>\d{1,2}\.?\d{3}\.?\d{3}-[0-9Kk])(?![A-Za-z0-9])"), _valid_cl_rut),
        _Detector("MX_CURP", re.compile(r"(?<![A-Z0-9])[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HM](?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-Z]{3}[0-9A-Z]\d(?![A-Z0-9])")),
        _Detector("MX_RFC", re.compile(r"(?<![\w-])(?i:RFC)[\"']?\s*[:=#]?\s*[\"']?(?P<value>[A-ZÑ&]{3,4}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[A-Z0-9]{3})(?![A-Z0-9])")),
        _Detector("EU_VAT", re.compile(r"(?<![\w-])(?i:NIF-IVA|VAT(?:\s+(?:ID|No\.?|Number))?|IVA\s+intracomunitario|Tax\s+ID)[\"']?\s*[:=#]?\s*[\"']?(?P<value>(?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|GB|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)[A-Z0-9]{8,12})(?![A-Z0-9])")),
        _Detector("PASSPORT", re.compile(r"(?<![\w-])(?i:pasaporte|passport(?:\s+(?:no\.?|number|#))?)[\"']?\s*[:=#]?\s*[\"']?(?P<value>(?=[A-Z0-9-]*\d)[A-Z0-9]{6,12})(?![A-Z0-9])")),
        # --- Network & device ---
        _Detector("MAC_ADDRESS", re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"), _valid_mac),
        _Detector("IPV6", re.compile(r"(?<![A-Fa-f0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Fa-f0-9:])"), _valid_ipv6),
        _Detector("IPV4", re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"), _valid_ipv4),
        # --- Phone & generic secrets ---
        _Detector("PHONE", re.compile(r"(?<![\w+.-])(?:\+34[ -]?)?[6789]\d{2}[ -]?\d{3}[ -]?\d{3}(?![\w-])|(?<![\w+.-])\+(?:\d[ -]?){6,14}\d(?![\d])")),
        _Detector("SECRET", re.compile(
            rf"(?<![\w-])[\"']?{_SECRET_KEY}[\"']?\s*[:=]\s*(?P<value>[\"'][^\"'\n]{{6,}}?[\"']|[^\s\"',;<>()\[\]{{}}]{{6,}})",
            re.IGNORECASE,
        ), _valid_secret),
        # --- Personal, health, vehicle, location & organizations ---
        _Detector("BIRTH_DATE", re.compile(r"(?<![\w-])(?i:fecha\s+de\s+nacimiento|f\.\s*nac\.?|nacid[oa]\s+el|date\s+of\s+birth|dob|birthdate)[\"']?\s*[:=]?\s*[\"']?(?P<value>\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{1,2}\s+de\s+[a-záéíóú]+\s+de\s+\d{4})")),
        _Detector("HEALTH_ID", re.compile(r"(?<![\w-])(?i:historia\s+cl[íi]nica|nhc|tarjeta\s+sanitaria|cip\s+sanitario|mrn|medical\s+record(?:\s+(?:no\.?|number|#))?|n[º°]?\s*afiliad[oa]|p[óo]liza\s+m[ée]dica|patient\s+id)[\"']?\s*[:=#]?\s*[\"']?(?P<value>[A-Z0-9][A-Z0-9/-]{4,24})(?![A-Z0-9])")),
        _Detector("MEDICAL_NOTE", re.compile(r"(?<![\w-])(?i:diagn[óo]stico|diagnosis|alergias?|allerg(?:y|ies)|medicaci[óo]n|medication|patolog[íi]a|grupo\s+sangu[íi]neo|blood\s+type)[\"']?\s*[:=]\s*[\"']?(?P<value>[^\n\"'{}<>|]{2,140})"), _trim_end),
        _Detector("LICENSE_PLATE", re.compile(r"(?<![\w-])(?i:matr[íi]cula|patente|placa(?:\s+vehicular)?|license\s+plate)[\"']?\s*[:=#]?\s*[\"']?(?P<value>(?=[A-Z0-9 -]*\d)[A-Z0-9]{2,4}[\s-]?[A-Z0-9]{2,4}(?:[\s-]?[A-Z]{1,3})?)(?![A-Z0-9])")),
        _Detector("GEO_COORD", re.compile(r"(?<![\w-])(?i:coordenadas|ubicaci[óo]n|gps|coordinates|lat/lng)[\"']?\s*[:=]\s*[\"']?(?P<value>-?(?:[1-8]?\d(?:\.\d{4,8})|90(?:\.0{4,8}))\s*,\s*-?(?:1[0-7]\d(?:\.\d{4,8})|[1-9]?\d(?:\.\d{4,8})|180(?:\.0{4,8})))")),
        _Detector("COMPANY", re.compile(rf"(?<![\w.@/])(?P<value>{_NAME_WORD}(?:[ ,&]+{_NAME_WORD}){{0,4}}\s+(?:{_LEGAL}))(?![\w])")),
        _Detector("COMPANY", re.compile(rf"(?<![\w-])(?:{_COMPANY_CUE})[\"']?\s*[:=]\s*[\"']?(?P<value>[^\n\"'{{}}<>|]{{2,120}})"), _trim_company),
        _Detector("ADDRESS", re.compile(rf"(?<![\w-])(?:{_STREET})\s+(?:(?i:de|del|la|las|los)\s+)?[{_UPPER}][^\n,;]{{2,70}}?\s+(?:n[º°]\.?\s*)?\d{{1,4}}(?:\s*[{_UPPER}][a-z]?\s*\d{{1,3}}\w?)?")),
        _Detector("ADDRESS", re.compile(rf"(?<![\w-])C/\s*[{_UPPER}][^\n,;]{{2,70}}?\s+\d{{1,4}}")),
        _Detector("ADDRESS", re.compile(rf"(?<![\w-])(?:{_ADDRESS_CUE})[\"']?\s*:\s*[\"']?(?P<value>[^\n\"'{{}}<>|]{{6,140}})"), _trim_end),
        _Detector("PERSON", re.compile(rf"(?<![\w@.])(?:{_PERSON_CUE})\s*:?\s+[\"']?(?P<value>{_NAME})")),
    ]


def _terms_detector(extra_terms: Sequence[str]) -> _Detector | None:
    terms = sorted({term.strip() for term in extra_terms if term and term.strip()}, key=len, reverse=True)
    if not terms:
        return None
    body = "|".join(re.escape(term) for term in terms)
    return _Detector("TERM", re.compile(rf"(?<!\w)(?:{body})(?!\w)", re.IGNORECASE))


def sensitive_types() -> list[str]:
    """Every sensitive data type the detectors can recognize."""

    return sorted({detector.type for detector in _detectors()} | {"TERM"})


def _resolve_overlaps(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    chosen: list[tuple[int, int, str]] = []
    occupied: list[tuple[int, int]] = []
    for start, end, entity_type in sorted(spans, key=lambda span: (-(span[1] - span[0]), span[2] != "TERM", span[0], span[2])):
        if all(end <= taken_start or start >= taken_end for taken_start, taken_end in occupied):
            chosen.append((start, end, entity_type))
            occupied.append((start, end))
    return sorted(chosen)


def detect(text: str, *, scope: str = "", types: Sequence[str] | None = None, extra_terms: Sequence[str] = ()) -> list[Entity]:
    """Find sensitive spans in ``text`` and return them with reversible tokens."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text:
        return []
    wanted = set(types) if types else None
    unknown = sorted(wanted - set(sensitive_types())) if wanted else []
    if unknown:
        raise ValueError(f"Unknown sensitive types: {', '.join(unknown)}")
    spans: list[tuple[int, int, str]] = []
    protected = [token.span() for token in TOKEN_RE.finditer(text)]
    detectors = _detectors()
    terms = _terms_detector(extra_terms)
    if terms:
        detectors.append(terms)
    for detector in detectors:
        if wanted is not None and detector.type not in wanted and detector.type != "TERM":
            continue
        for match in detector.pattern.finditer(text):
            verdict = detector.validate(match, text) if detector.validate else True
            group = _group_of(match)
            start = match.start(group)
            end = match.end(group) if verdict is True else verdict if isinstance(verdict, int) else start
            if end > start and not any(start < token_end and end > token_start for token_start, token_end in protected):
                spans.append((start, end, detector.type))
    return [Entity(entity_type, start, end, make_token(entity_type, text[start:end], scope=scope)) for start, end, entity_type in _resolve_overlaps(spans)]


def anonymize(text: str, *, scope: str = "", types: Sequence[str] | None = None, extra_terms: Sequence[str] = ()) -> AnonymizeResult:
    """Replace every sensitive span in ``text`` with its reversible token."""

    entities = detect(text, scope=scope, types=types, extra_terms=extra_terms)
    parts: list[str] = []
    cursor = 0
    for entity in entities:
        parts.append(text[cursor:entity.start])
        parts.append(entity.token)
        cursor = entity.end
    parts.append(text[cursor:])
    return AnonymizeResult("".join(parts), entities)


def reveal(text: str, *, scope: str = "") -> tuple[str, int, int]:
    """Restore the originals of every token that verifies under ``scope``.

    Returns the restored text, how many tokens were restored and how many
    were left untouched because they did not verify.
    """

    counts = [0, 0]

    def restore(match: re.Match[str]) -> str:
        value = open_token(match.group(1), match.group(2), match.group(3), match.group(4), scope=scope)
        if value is None:
            counts[1] += 1
            return match.group(0)
        counts[0] += 1
        return value

    restored = TOKEN_RE.sub(restore, text)
    return restored, counts[0], counts[1]
