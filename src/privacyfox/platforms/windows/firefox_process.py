from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_POWERSHELL_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
CREATE_BREAKAWAY_FROM_JOB = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)


def firefox_launch_args(
    firefox: Path | str,
    profile: Path | str,
    *extra: str,
) -> list[str]:
    """Build Firefox args for a dedicated Windows session.

    ``-wait-for-browser`` keeps the Windows launcher process alive until the
    real browser process exits.  Without it the launcher exits immediately and
    callers may clean the profile or remove the WFP filters while Firefox is
    still running.
    """

    return [
        str(firefox),
        "-wait-for-browser",
        "--profile",
        str(profile),
        "--no-remote",
        "--new-instance",
        *extra,
    ]


def wait_for_firefox_exit(proc: subprocess.Popen[Any], profile: Path | str) -> int:
    """Wait for ``proc`` and, on Windows, for any Firefox using ``profile``."""

    code = proc.wait()
    if sys.platform != "win32":
        return code
    try:
        while _firefox_using_profile(profile):
            time.sleep(1.0)
    except Exception:
        # Best effort: never block shutdown forever because process inspection
        # failed.
        pass
    return code


def firefox_pids_using_profile(profile: Path | str) -> list[int]:
    """Return PIDs of ``firefox.exe`` processes launched with ``profile``."""

    if sys.platform != "win32":
        return []
    target = _normalise(profile)
    if not target:
        return []
    script = (
        "Get-CimInstance Win32_Process -Filter \"Name='firefox.exe'\" "
        "| Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=15,
        creationflags=_POWERSHELL_FLAGS,
    )
    raw = (result.stdout or "").strip()
    if not raw:
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return []
    records = payload if isinstance(payload, list) else [payload]
    pids: list[int] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        command_line = record.get("CommandLine") or ""
        if target not in _normalise(command_line):
            continue
        pid = record.get("ProcessId")
        if isinstance(pid, int):
            pids.append(pid)
    return pids


def terminate_firefox_for_profile(profile: Path | str, timeout: float = 10.0) -> bool:
    """Terminate every Firefox process using ``profile``.

    Returns ``True`` once no matching process remains.  Fail-closed callers use
    this before removing WFP filters so a stopped session does not leave an
    unprotected browser running.
    """

    if sys.platform != "win32":
        return True
    deadline = time.time() + timeout
    while time.time() < deadline:
        pids = firefox_pids_using_profile(profile)
        if not pids:
            return True
        for pid in pids:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=_POWERSHELL_FLAGS,
            )
        time.sleep(0.2)
    return not firefox_pids_using_profile(profile)


def _firefox_using_profile(profile: Path | str) -> bool:
    return bool(firefox_pids_using_profile(profile))


def _normalise(value: Path | str) -> str:
    return os.path.normcase(str(value)).replace("/", "\\").strip()
