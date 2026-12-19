from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from privacyfox.config import Settings, resolve_profile
from privacyfox.core.profile import SessionProfile, select_persona
from privacyfox.errors import ConfigError, ProfileError
from privacyfox.models import ExtensionProfile, SessionPaths
from privacyfox.platforms.windows.firefox_process import (
    firefox_launch_args,
    terminate_firefox_for_profile,
    wait_for_firefox_exit,
)
from privacyfox.util import find_firefox, new_session_id


@dataclass
class WfpSessionResult:
    exit_code: int


def _is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


_ENFORCER_NAME = "PrivacyFoxWfpEnforcer.exe"


def _enforcer_exe(repo_root: Path) -> Path:
    return repo_root / "windows" / "service-cs" / _ENFORCER_NAME


def find_wfp_enforcer(repo_root: Path | None = None) -> Path:
    """Locate the WFP enforcer across source checkouts and frozen bundles.

    A PyInstaller one-file GUI extracts its payload to ``sys._MEIPASS``; the
    enforcer is bundled there and may also be placed beside the executable.
    An explicit ``PRIVACYFOX_WFP_ENFORCER`` override always wins.
    """
    candidates: list[Path] = []
    override = os.environ.get("PRIVACYFOX_WFP_ENFORCER")
    if override:
        candidates.append(Path(override).expanduser())
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        candidates.append(Path(bundle) / _ENFORCER_NAME)
        candidates.append(Path(bundle) / "windows" / "service-cs" / _ENFORCER_NAME)
    exe_dir = Path(sys.executable).resolve().parent
    candidates.append(exe_dir / _ENFORCER_NAME)
    candidates.append(exe_dir / "windows" / "service-cs" / _ENFORCER_NAME)
    candidates.append(_enforcer_exe(repo_root or Path(__file__).resolve().parents[4]))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[-1]


def _collect_allowlist(profile: ExtensionProfile) -> list[str]:
    # IP:port allowlist. DNS is intentionally NOT allowed.
    items: list[str] = []
    seen: set[str] = set()
    for ep in profile.endpoints:
        for ip in ep.ips:
            for port in ep.ports:
                key = f"{ip}:{port}"
                if key in seen:
                    continue
                seen.add(key)
                items.append(key)
    return items


def _session_lock_path(settings: Settings) -> Path:
    return settings.runtime_dir / "windows-session.lock"


def _acquire_session_lock(settings: Settings) -> int:
    lock_path = _session_lock_path(settings)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    # Best-effort stale lock cleanup.
    if lock_path.exists():
        try:
            old_pid = int(lock_path.read_text(encoding="utf-8").strip() or "0")
        except Exception:
            old_pid = 0
        if old_pid > 0:
            try:
                r = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {old_pid}", "/NH"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if str(old_pid) not in (r.stdout or ""):
                    lock_path.unlink(missing_ok=True)
            except Exception:
                # If we cannot prove it is stale, keep fail-closed.
                pass
        elif lock_path.exists():
            # Corrupt/empty lock: fail closed.
            pass
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(lock_path), flags)
    except FileExistsError as exc:
        raise ProfileError(
            f"Another privacyFox Windows session lock exists ({lock_path}). Refusing to start overlapping session."
        ) from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
    return 0


def _release_session_lock(settings: Settings) -> None:
    with contextlib.suppress(Exception):
        _session_lock_path(settings).unlink(missing_ok=True)


def run_windows_wfp_session(settings: Settings, profile: ExtensionProfile) -> int:
    if os.name != "nt":
        raise ProfileError("Windows WFP session is only supported on Windows")
    if not _is_admin():
        raise ProfileError(
            "Real WFP enforcement requires an elevated Administrator PowerShell/process. "
            "Current process is not admin. Refusing to run an unprotected session."
        )

    firefox = settings.firefox_path or find_firefox()
    if firefox is None:
        raise ProfileError(
            "Firefox was not found. Install Mozilla Firefox or set PRIVACYFOX_FIREFOX to firefox.exe."
        )

    enforcer = find_wfp_enforcer()
    if not enforcer.exists():
        raise ProfileError(
            f"WFP enforcer not found: {enforcer}. Build it with csc.exe (see windows/service-cs)."
        )

    resolved = resolve_profile(profile, _resolve_host_windows)
    allow = _collect_allowlist(resolved)
    if not allow:
        raise ConfigError("No pinned endpoint IPs/ports available for WFP allowlist; refusing to start.")

    _acquire_session_lock(settings)
    enforcer_proc: subprocess.Popen[str] | None = None
    session: SessionProfile | None = None
    try:
        session_id = new_session_id()
        paths = SessionPaths.from_root(settings.runtime_dir / session_id)
        persona = select_persona("random")
        session = SessionProfile(
            paths=paths,
            profile=resolved,
            runner=_NoopRunner(),
            uid=0,
            gid=0,
            verifier_xpi=settings.verifier_xpi if settings.verifier_xpi.exists() else None,
            verifier_sha256=None,
            require_verifier=False,
            require_signature=False,
            native_host_path=settings.native_host_path,
            fingerprint_persona="random",
            persona=persona,
        )
        session.prepare(mount=False)
        _write_windows_homepage(paths)
        homepage = paths.profile / "homepage.html"
        if not homepage.is_file():
            raise ProfileError("session homepage is missing; refusing to launch Firefox")

        allow_arg = ",".join(allow)
        hosts_map = resolved.dns_map()
        hosts_arg = ",".join(f"{host}={ip}" for host, ip in hosts_map.items())
        policies_path = paths.policies / "policies.json"
        status_path = paths.runtime / "wfp-status.txt"
        cmd = [str(enforcer), "--app", str(firefox), "--allow", allow_arg]
        if hosts_arg:
            cmd.extend(["--hosts", hosts_arg])
        if policies_path.is_file():
            cmd.extend(["--policies", str(policies_path)])
        else:
            print("WARNING: policies.json missing; Firefox extensions may not load.", flush=True)
        cmd.extend(["--status", str(status_path)])
        print("Starting Windows WFP enforcer (fail-closed for Firefox app).", flush=True)
        print(f"Allowlist entries: {len(allow)} (DNS/IPv6 blocked by default)", flush=True)
        print(f"Pinned hosts entries: {len(hosts_map)} (temporary Windows hosts block)", flush=True)
        print(f"Policies: {policies_path}", flush=True)
        enforcer_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        _wait_for_ready(enforcer_proc, timeout=15.0)
        _wait_for_status_ready(status_path, timeout=5.0)
        print("WFP enforcement ACTIVE for Firefox executable.", flush=True)
        env = os.environ.copy()
        env.update({
            "HOME": str(paths.home),
            "XDG_CACHE_HOME": str(paths.cache),
            "XDG_CONFIG_HOME": str(paths.home / ".config"),
            "XDG_DATA_HOME": str(paths.home / ".local" / "share"),
            "TMPDIR": str(paths.tmp),
            "MOZ_CRASHREPORTER_DISABLE": "1",
        })
        args = firefox_launch_args(firefox, paths.profile, homepage.as_uri())
        print(f"Starting Firefox profile (WFP-enforced): {paths.profile}", flush=True)
        job = None
        try:
            from privacyfox.platforms.windows.job_object import (
                assign_pid,
                create_kill_on_close_job,
            )
            job = create_kill_on_close_job("PrivacyFoxFirefoxSession")
        except Exception:
            job = None
            assign_pid = None  # type: ignore[assignment]
        ff = subprocess.Popen(args, env=env)
        try:
            if job is not None and assign_pid is not None:
                with contextlib.suppress(Exception):
                    assign_pid(job, ff.pid)
            return _wait_firefox_with_enforcer_guard(ff, enforcer_proc, paths.profile, job=job)
        except KeyboardInterrupt:
            ff.terminate()
            try:
                ff.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ff.kill()
            # Remove the browser before the WFP filters are torn down; never
            # leave an unprotected Firefox running.
            terminate_firefox_for_profile(paths.profile)
            return 130
        finally:
            if job is not None:
                with contextlib.suppress(Exception):
                    job.close()
    finally:
        if enforcer_proc is not None:
            _stop_enforcer(enforcer_proc)
        if session is not None:
            with contextlib.suppress(Exception):
                session.cleanup()
        _release_session_lock(settings)


def _read_text_file(path: Path) -> str:
    try:
        if path.exists():
            return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    return ""


def _wait_for_status_ready(status_path: Path, timeout: float) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        last = _read_text_file(status_path).lower()
        if "state=ready" in last:
            return
        if "state=error" in last:
            raise ProfileError("WFP enforcer reported error status: " + last[-1200:])
        time.sleep(0.2)
    # Non-fatal: READY line was already observed; status file is supplemental evidence.
    if last:
        print("WARNING: enforcer status file not ready: " + last[-400:], flush=True)


def _wait_for_ready(proc: subprocess.Popen[str], timeout: float) -> None:
    deadline = time.time() + timeout
    output: list[str] = []
    while time.time() < deadline:
        if proc.poll() is not None:
            rest = proc.stdout.read() if proc.stdout else ""
            if rest:
                output.append(rest)
            raise ProfileError("WFP enforcer exited before ready: " + "".join(output).strip())
        line = proc.stdout.readline() if proc.stdout else ""
        if line:
            output.append(line)
            if "READY" in line:
                # drain in background
                t = threading.Thread(target=_drain, args=(proc,), daemon=True)
                t.start()
                return
            if "failed" in line.lower() or "error" in line.lower():
                # keep reading briefly
                pass
        else:
            time.sleep(0.1)
    raise ProfileError("Timed out waiting for WFP enforcer READY. Output: " + "".join(output)[-1000:])


def _drain(proc: subprocess.Popen[str]) -> None:
    try:
        if proc.stdout:
            for _ in proc.stdout:
                pass
    except Exception:
        pass


def _wait_firefox_with_enforcer_guard(
    ff: subprocess.Popen[str],
    enforcer: subprocess.Popen[str],
    profile: Path,
    *,
    job: object | None = None,
) -> int:
    """Wait for Firefox, but fail closed if the enforcer dies first.

    The enforcer uses a dynamic WFP session: if it exits/crashes, filters are
    removed by BFE. In that case we terminate Firefox and return non-zero so the
    caller never reports a normal protected session end.
    """
    while True:
        ff_code = ff.poll()
        if ff_code is not None:
            # Browser exited; wait for profile-tree cleanup semantics.
            try:
                return wait_for_firefox_exit(ff, profile)
            except Exception:
                return int(ff_code)
        if enforcer.poll() is not None:
            print(
                "ERROR: WFP enforcer exited unexpectedly while Firefox was running; terminating Firefox (fail closed).",
                flush=True,
            )
            with contextlib.suppress(Exception):
                if job is not None and hasattr(job, "terminate"):
                    job.terminate(1)  # type: ignore[attr-defined]
            with contextlib.suppress(Exception):
                terminate_firefox_for_profile(profile)
            with contextlib.suppress(Exception):
                if ff.poll() is None:
                    ff.terminate()
                    ff.wait(timeout=5)
            with contextlib.suppress(Exception):
                if ff.poll() is None:
                    ff.kill()
            return 1
        time.sleep(0.5)


def _stop_enforcer(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            with contextlib.suppress(Exception):
                proc.kill()
    with contextlib.suppress(Exception):
        proc.wait(timeout=2)


def _write_windows_homepage(paths: SessionPaths) -> None:
    try:
        page = paths.profile / "homepage.html"
        if not page.exists():
            source = Path(__file__).resolve().parents[2] / "data" / "homepage.html"
            if source.is_file():
                page.write_bytes(source.read_bytes())
            else:
                page.write_text(
                    "<!doctype html><html><head><meta charset='utf-8'>"
                    "<title>privacyFox</title></head><body></body></html>",
                    encoding="utf-8",
                )
        html = page.read_text(encoding="utf-8", errors="replace")
        banner = (
            "<div style='margin:16px;padding:12px 14px;border:1px solid #b45309;"
            "background:#3a2a00;color:#fde68a;font:14px sans-serif;border-radius:8px'>"
            "<strong>Windows WFP mode:</strong> Firefox app traffic is default-blocked by WFP; "
            "only pinned profile endpoints are allowed. DNS/IPv6 blocked for Firefox. "
            "This is still under development and not equivalent to Linux namespace "
            "isolation.</div>"
        )
        if "<body>" in html:
            page.write_text(
                html.replace("<body>", "<body>" + banner, 1),
                encoding="utf-8",
            )
    except Exception:
        # Homepage is non-security-critical; session launch has its own hard check.
        pass


def _resolve_host_windows(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProfileError(f"cannot resolve {host!r}: {exc}") from exc
    return [str(info[4][0]) for info in infos]


class _NoopRunner:
    def run(self, argv, *, check=True, input_text=None, timeout=None):
        raise ConfigError(f"command execution is not available in Windows WFP mode: {argv}")


