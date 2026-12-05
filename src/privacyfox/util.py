"""Small helpers shared by the rest of the package."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import sys
from collections.abc import Iterable
from pathlib import Path

from privacyfox.constants import FIREFOX_BINARY_CANDIDATES, SESSION_ID_LENGTH

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def new_session_id() -> str:
    """Return a short, unguessable identifier used in interface names."""

    return secrets.token_hex(SESSION_ID_LENGTH // 2)


def is_valid_slug(value: str) -> bool:
    return bool(_SLUG_RE.match(value))


def is_valid_hostname(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    return bool(_HOSTNAME_RE.match(value))


def parse_ipv4(value: str) -> str:
    """Return the canonical form of an IPv4 address or raise ``ValueError``."""

    address = ipaddress.ip_address(value)
    if address.version != 4:
        raise ValueError(f"only IPv4 is supported, got {value!r}")
    return str(address)


def is_ipv4(value: str) -> bool:
    try:
        parse_ipv4(value)
    except ValueError:
        return False
    return True


def sha256_file(path: Path, *, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _windows_firefox_candidates() -> list[Path]:
    candidates: list[Path] = []
    for env_name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        root = os.environ.get(env_name)
        if not root:
            continue
        candidates.append(Path(root) / "Mozilla Firefox" / "firefox.exe")
    candidates.extend([
        Path(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
        Path(r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe"),
    ])
    which = shutil.which("firefox") or shutil.which("firefox.exe")
    if which:
        candidates.append(Path(which))
    seen: set[str] = set()
    unique: list[Path] = []
    for c in candidates:
        key = str(c).lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(c)
    return unique


def find_first_executable(candidates: Iterable[str | Path]) -> Path | None:
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_file():
            continue
        if os.name == "nt" or os.access(path, os.X_OK):
            return path
    return None


def find_firefox() -> Path | None:
    override = os.environ.get("PRIVACYFOX_FIREFOX")
    if override:
        path = Path(override)
        return path if path.is_file() else None
    candidates: list[str | Path] = list(FIREFOX_BINARY_CANDIDATES)
    if sys.platform == "win32":
        candidates = [*candidates, *_windows_firefox_candidates()]
    return find_first_executable(candidates)


def truncate(text: str, limit: int = 120) -> str:
    text = text.strip().replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"
