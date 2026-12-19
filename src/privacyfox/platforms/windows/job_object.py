from __future__ import annotations

import contextlib
import sys
from dataclasses import dataclass

# Best-effort Windows Job Object wrapper. Used to ensure the Firefox process
# tree is terminated when privacyFox stops a session (fail-closed cleanup).
# This is not a sandbox and not equivalent to Linux namespaces.

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    HANDLE = wintypes.HANDLE
    DWORD = wintypes.DWORD
    BOOL = wintypes.BOOL
    LPVOID = wintypes.LPVOID

    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", DWORD),
            ("SchedulingClass", DWORD),
        ]

    class IO_COUNTERS(ctypes.Structure):  # noqa: N801
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32.CreateJobObjectW.argtypes = [LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = HANDLE
    kernel32.SetInformationJobObject.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD]
    kernel32.SetInformationJobObject.restype = BOOL
    kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
    kernel32.AssignProcessToJobObject.restype = BOOL
    kernel32.TerminateJobObject.argtypes = [HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = BOOL
    kernel32.CloseHandle.argtypes = [HANDLE]
    kernel32.CloseHandle.restype = BOOL
    kernel32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
    kernel32.OpenProcess.restype = HANDLE

    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


@dataclass
class JobObject:
    handle: int | None = None
    name: str = ""

    def close(self) -> None:
        if sys.platform != "win32" or not self.handle:
            self.handle = None
            return
        with contextlib.suppress(Exception):
            kernel32.CloseHandle(self.handle)  # type: ignore[name-defined]
        self.handle = None

    def terminate(self, exit_code: int = 1) -> bool:
        if sys.platform != "win32" or not self.handle:
            return False
        try:
            return bool(kernel32.TerminateJobObject(self.handle, exit_code))  # type: ignore[name-defined]
        except Exception:
            return False


def create_kill_on_close_job(name: str = "") -> JobObject | None:
    if sys.platform != "win32":
        return None
    try:
        handle = kernel32.CreateJobObjectW(None, name or None)  # type: ignore[name-defined]
        if not handle:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()  # type: ignore[name-defined]
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE  # type: ignore[name-defined]
        ok = kernel32.SetInformationJobObject(  # type: ignore[name-defined]
            handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,  # type: ignore[name-defined]
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(handle)  # type: ignore[name-defined]
            return None
        return JobObject(handle=int(handle), name=name)
    except Exception:
        return None


def assign_pid(job: JobObject | None, pid: int) -> bool:
    if sys.platform != "win32" or job is None or not job.handle or pid <= 0:
        return False
    access = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION  # type: ignore[name-defined]
    proc = kernel32.OpenProcess(access, False, int(pid))  # type: ignore[name-defined]
    if not proc:
        return False
    try:
        return bool(kernel32.AssignProcessToJobObject(job.handle, proc))  # type: ignore[name-defined]
    except Exception:
        return False
    finally:
        with contextlib.suppress(Exception):
            kernel32.CloseHandle(proc)  # type: ignore[name-defined]
