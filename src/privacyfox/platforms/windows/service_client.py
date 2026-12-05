from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

from privacyfox.errors import PrivacyFoxError

PIPE_NAME = r"\\.\pipe\privacyfox-v1"
PROTOCOL_VERSION = 1


class WindowsServiceError(PrivacyFoxError):
    pass


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    service: str
    version: str
    protocol_version: int
    wfp_ready: bool
    enforcement: str
    message: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceStatus:
        return cls(
            service=str(data.get("service", "")),
            version=str(data.get("version", "")),
            protocol_version=int(data.get("protocol_version", 0)),
            wfp_ready=bool(data.get("wfp_ready", False)),
            enforcement=str(data.get("enforcement", "")),
            message=str(data.get("message", "")),
        )


def _ensure_windows() -> None:
    if sys.platform != "win32":
        raise WindowsServiceError("Windows service client is only available on Windows")


def _read_exact(handle: int, n: int) -> bytes:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    ReadFile = kernel32.ReadFile
    ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    ReadFile.restype = wintypes.BOOL
    chunks = bytearray()
    while len(chunks) < n:
        buf = ctypes.create_string_buffer(n - len(chunks))
        read = wintypes.DWORD(0)
        ok = ReadFile(wintypes.HANDLE(handle), buf, n - len(chunks), ctypes.byref(read), None)
        if not ok:
            err = ctypes.get_last_error()
            raise WindowsServiceError(f"pipe read failed (WinError {err})")
        if read.value == 0:
            raise WindowsServiceError("pipe closed")
        chunks.extend(buf.raw[: read.value])
    return bytes(chunks)


def _write_all(handle: int, data: bytes) -> None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    WriteFile = kernel32.WriteFile
    WriteFile.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    WriteFile.restype = wintypes.BOOL
    total = 0
    while total < len(data):
        written = wintypes.DWORD(0)
        chunk = data[total:]
        ok = WriteFile(wintypes.HANDLE(handle), chunk, len(chunk), ctypes.byref(written), None)
        if not ok:
            err = ctypes.get_last_error()
            raise WindowsServiceError(f"pipe write failed (WinError {err})")
        if written.value == 0:
            raise WindowsServiceError("pipe write returned 0")
        total += written.value


def _pipe_call(payload: dict[str, Any], *, timeout_ms: int = 2000) -> dict[str, Any]:
    _ensure_windows()
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80

    CreateFileW = kernel32.CreateFileW
    CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    CreateFileW.restype = wintypes.HANDLE
    CloseHandle = kernel32.CloseHandle
    CloseHandle.argtypes = [wintypes.HANDLE]
    CloseHandle.restype = wintypes.BOOL
    SetNamedPipeHandleState = kernel32.SetNamedPipeHandleState
    SetNamedPipeHandleState.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    SetNamedPipeHandleState.restype = wintypes.BOOL

    # wait briefly for pipe
    WaitNamedPipeW = kernel32.WaitNamedPipeW
    WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    WaitNamedPipeW.restype = wintypes.BOOL
    WaitNamedPipeW(PIPE_NAME, timeout_ms)

    handle = CreateFileW(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    if handle == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise WindowsServiceError(f"cannot connect to privacyfox service pipe (WinError {err})")
    try:
        mode = wintypes.DWORD(0)  # byte mode
        SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None)
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        _write_all(handle, len(body).to_bytes(4, "big") + body)
        size = int.from_bytes(_read_exact(handle, 4), "big")
        if size <= 0 or size > 1024 * 1024:
            raise WindowsServiceError("invalid response size from service")
        resp = json.loads(_read_exact(handle, size).decode("utf-8"))
        if not isinstance(resp, dict):
            raise WindowsServiceError("invalid service response")
        return resp
    finally:
        CloseHandle(handle)


def get_status(*, timeout_ms: int = 2000) -> ServiceStatus:
    resp = _pipe_call(
        {"version": PROTOCOL_VERSION, "id": "status-1", "command": "get_status", "params": {}},
        timeout_ms=timeout_ms,
    )
    if not resp.get("ok"):
        raise WindowsServiceError(str(resp.get("error") or "service returned error"))
    result = resp.get("result")
    if not isinstance(result, dict):
        raise WindowsServiceError("service status missing result")
    return ServiceStatus.from_dict(result)


def ping(*, timeout_ms: int = 2000) -> bool:
    resp = _pipe_call(
        {"version": PROTOCOL_VERSION, "id": "ping-1", "command": "ping", "params": {}},
        timeout_ms=timeout_ms,
    )
    return bool(resp.get("ok")) and bool((resp.get("result") or {}).get("pong"))
