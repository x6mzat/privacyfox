"""Qt bridge to the privileged helper.

Helper callbacks arrive on reader threads.  They are re-emitted as Qt signals,
which Qt delivers to the GUI thread through a queued connection.  Long-running
operations (starting ``pkexec``, stopping the session, leak tests) run on short
worker threads so the window never freezes.
"""

from __future__ import annotations

import contextlib
import logging
import os
import subprocess
import sys
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from PyQt6.QtCore import QObject, pyqtSignal

from privacyfox.config import Settings
from privacyfox.errors import PrivacyFoxError
from privacyfox.helper.client import HelperClient
from privacyfox.models import SessionState, StatusSnapshot, VerificationResult
from privacyfox.platforms.windows.firefox_process import (
    firefox_launch_args,
    terminate_firefox_for_profile,
    wait_for_firefox_exit,
)

_LOG = logging.getLogger(__name__)


class HelperBridge(QObject):
    # ``arguments`` is required by PyQt6's type stubs even though it is
    # optional at runtime; an empty sequence keeps the runtime behaviour of
    # positional signal arguments unchanged.
    status_changed = pyqtSignal(object, arguments=())
    verification_ready = pyqtSignal(object, arguments=())
    log_message = pyqtSignal(str, str, arguments=())
    helper_ready = pyqtSignal(arguments=())
    helper_failed = pyqtSignal(str, arguments=())
    helper_exited = pyqtSignal(str, arguments=())
    error = pyqtSignal(str, arguments=())

    def __init__(
        self,
        settings: Settings,
        *,
        use_pkexec: bool = True,
        python_module: bool = False,
    ) -> None:
        super().__init__()
        self.settings = settings
        self._is_windows_preview = sys.platform == "win32"
        self._client = HelperClient(
            settings.helper_path,
            use_pkexec=use_pkexec,
            python_module=python_module,
            on_status=self._on_status,
            on_verification=self._on_verification,
            on_log=self._on_log,
            on_exit=self._on_exit,
        )
        self._state_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._starting = False
        self._ready = False
        self._closing = False
        self._preview_proc: subprocess.Popen[str] | None = None
        self._preview_profile = None
        self._preview_profile_path: Path | None = None
        self._preview_started_at: datetime | None = None
        self._preview_enforcer: _WindowsProcessHandle | None = None
        self._preview_session = None
        self._preview_job = None
        self._windows_lock_held = False

    # ------------------------------------------------------------------
    # Callbacks from the client's reader thread
    # ------------------------------------------------------------------

    def _on_status(self, snapshot: StatusSnapshot) -> None:
        self.status_changed.emit(snapshot)

    def _on_verification(self, result: VerificationResult) -> None:
        self.verification_ready.emit(result)

    def _on_log(self, message: str, level: str) -> None:
        self.log_message.emit(message, level)

    def _on_exit(self, detail: str) -> None:
        with self._state_lock:
            self._ready = False
        self.helper_exited.emit(detail)

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    @property
    def ready(self) -> bool:
        with self._state_lock:
            return self._ready

    def ensure_started(self) -> None:
        self._spawn(self._ensure_started_sync, "pf-helper-start")

    def _ensure_started_sync(self) -> bool:
        with self._start_lock:
            if self._closing:
                return False
            if self._is_windows_preview:
                with self._state_lock:
                    self._ready = True
                self.helper_ready.emit()
                return True
            if self._client.alive:
                with self._state_lock:
                    self._ready = True
                return True
            with self._state_lock:
                self._starting = True
            try:
                self._client.start()
            except (PrivacyFoxError, OSError) as exc:
                with self._state_lock:
                    self._starting = False
                    self._ready = False
                self.helper_failed.emit(str(exc))
                return False
            except Exception as exc:  # pragma: no cover - unexpected
                with self._state_lock:
                    self._starting = False
                    self._ready = False
                self.helper_failed.emit(f"unexpected error: {exc}")
                return False
            with self._state_lock:
                self._starting = False
                self._ready = True
            self.helper_ready.emit()
            return True

    def start_session(
        self,
        profile: str,
        environment: Mapping[str, str],
        *,
        require_verification: bool | None = None,
        fingerprint_persona: str | None = None,
    ) -> None:
        def worker() -> None:
            if not self._ensure_started_sync():
                return
            try:
                if self._is_windows_preview:
                    self._start_windows_wfp(profile)
                else:
                    self._client.start_session(
                        profile,
                        environment,
                        require_verification=require_verification,
                        fingerprint_persona=fingerprint_persona,
                    )
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))
            except Exception as exc:  # pragma: no cover - unexpected
                self.error.emit(f"unexpected error: {exc}")

        self._spawn(worker, "pf-start-session")

    def stop_session(self) -> None:
        def worker() -> None:
            try:
                if self._is_windows_preview:
                    self._stop_windows_preview()
                    return
                if not self._client.alive:
                    return
                self._client.stop_session()
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))

        self._spawn(worker, "pf-stop-session")

    def leak_test(self) -> None:
        def worker() -> None:
            if not self._client.alive:
                return
            try:
                self._client.leak_test()
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))

        self._spawn(worker, "pf-leak-test")

    def request_status(self) -> None:
        if not self.ready:
            return

        def worker() -> None:
            try:
                if self._is_windows_preview:
                    snap = self._windows_preview_status()
                    if snap is not None:
                        self.status_changed.emit(snap)
                    return
                snapshot = self._client.status()
            except (PrivacyFoxError, OSError):
                return
            self.status_changed.emit(snapshot)

        self._spawn(worker, "pf-status")

    def shutdown(self) -> None:
        with self._state_lock:
            if self._closing:
                return
            self._closing = True
            was_ready = self._ready
            self._ready = False
        if self._is_windows_preview:
            with contextlib.suppress(Exception):
                self._stop_windows_preview()
            return
        if was_ready:
            try:
                self._client.close()
            except Exception:  # pragma: no cover - best effort on exit
                _LOG.debug("helper close failed", exc_info=True)

    # ------------------------------------------------------------------
    # Windows preview (no WFP enforcement)
    # ------------------------------------------------------------------

    def _windows_preview_status(self) -> StatusSnapshot | None:
        proc = self._preview_proc
        profile = self._preview_profile
        if proc is None:
            return StatusSnapshot(state=SessionState.IDLE, message="Ready (Windows preview mode; no network enforcement)")
        code = proc.poll()
        if code is None:
            return StatusSnapshot(
                state=SessionState.CONNECTING,
                message="Windows preview running (NO WFP kill switch / DNS / IPv6 enforcement). Not protected.",
                profile_slug=getattr(profile, "slug", None),
                profile_name=getattr(profile, "name", None),
                started_at=self._preview_started_at,
            )
        return StatusSnapshot(state=SessionState.IDLE, message="Preview session closed")

    def _start_windows_wfp(self, profile_slug: str) -> None:
        import socket
        import time

        from privacyfox.config import ProfileCatalog, resolve_profile
        from privacyfox.core.profile import SessionProfile, select_persona
        from privacyfox.models import SessionPaths
        from privacyfox.platforms.windows.wfp_session import find_wfp_enforcer
        from privacyfox.util import find_firefox, new_session_id

        if self._preview_proc is not None and self._preview_proc.poll() is None:
            raise PrivacyFoxError("A session is already running")

        from privacyfox.platforms.windows.wfp_session import (
            _acquire_session_lock,
            _release_session_lock,
        )
        _acquire_session_lock(self.settings)
        self._windows_lock_held = True
        monitor_started = False
        enforcer_handle = None
        proc = None
        job = None
        session = None

        try:
            self.status_changed.emit(StatusSnapshot(state=SessionState.PREPARING, message="Preparing Windows WFP-enforced session..."))
            self.log_message.emit("Windows WFP mode: applying app-scoped default-block filters for Firefox. DNS/IPv6 blocked for Firefox; only pinned profile endpoints allowed.", "warning")

            catalog = ProfileCatalog.load(self.settings.profile_dirs)
            profile = catalog.get(profile_slug)
            firefox = self.settings.firefox_path or find_firefox()
            if firefox is None:
                raise PrivacyFoxError("Firefox was not found. Install Mozilla Firefox or set PRIVACYFOX_FIREFOX to firefox.exe.")

            def _resolve_host(host: str) -> list[str]:
                infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
                return [str(info[4][0]) for info in infos]

            resolved = resolve_profile(profile, _resolve_host)
            allow = []
            seen = set()
            for ep in resolved.endpoints:
                for ip in ep.ips:
                    for port in ep.ports:
                        key = f"{ip}:{port}"
                        if key in seen:
                            continue
                        seen.add(key)
                        allow.append(key)
            if not allow:
                raise PrivacyFoxError("No pinned endpoint allowlist entries; refusing to start (fail closed).")

            session_id = new_session_id()
            paths = SessionPaths.from_root(self.settings.runtime_dir / session_id)
            persona = select_persona("random")
            session = SessionProfile(
                paths=paths,
                profile=resolved,
                runner=_NoopRunner(),
                uid=0,
                gid=0,
                verifier_xpi=self.settings.verifier_xpi if self.settings.verifier_xpi.exists() else None,
                verifier_sha256=None,
                require_verifier=False,
                require_signature=False,
                native_host_path=self.settings.native_host_path,
                fingerprint_persona="random",
                persona=persona,
            )
            session.prepare(mount=False)
            self._write_windows_homepage(paths)
            homepage = paths.profile / "homepage.html"
            if not homepage.is_file():
                session.cleanup()
                raise PrivacyFoxError(
                    "session homepage is missing; refusing to launch Firefox"
                )

            enforcer = find_wfp_enforcer(Path(__file__).resolve().parents[3])
            if not enforcer.exists():
                raise PrivacyFoxError(f"WFP enforcer missing: {enforcer}. Build windows/service-cs/PrivacyFoxWfpEnforcer.cs with csc.exe.")

            enforcer_log = paths.runtime / "wfp-enforcer.log"
            enforcer_status = paths.runtime / "wfp-status.txt"
            hosts_map = resolved.dns_map()
            hosts_arg = ",".join(f"{host}={ip}" for host, ip in hosts_map.items())
            policies_path = paths.policies / "policies.json"
            # Launch elevated enforcer (UAC prompt if needed). GUI process stays non-elevated.
            arg_parts = ["--app", str(firefox), "--allow", ",".join(allow)]
            if hosts_arg:
                arg_parts.extend(["--hosts", hosts_arg])
            if policies_path.is_file():
                arg_parts.extend(["--policies", str(policies_path)])
            arg_parts.extend(["--log", str(enforcer_log), "--status", str(enforcer_status)])
            # Pass a single argument string. Start-Process -ArgumentList string[]
            # has quoting bugs on PS 5.1 when values contain spaces.
            arg_str = subprocess.list2cmdline(arg_parts)
            ps_arg_literal = "'" + arg_str.replace("'", "''") + "'"
            enforcer_path = str(enforcer).replace("'", "''")
            ps = subprocess.run(
                [
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                    (
                        f"$p=Start-Process -FilePath '{enforcer_path}' "
                        f"-ArgumentList {ps_arg_literal} "
                        f"-Verb RunAs -PassThru -WindowStyle Hidden; "
                        "$p.Id"
                    ),
                ],
                capture_output=True,
                text=True,
            )
            if ps.returncode != 0:
                out = (ps.stdout or "") + (ps.stderr or "")
                raise PrivacyFoxError("Failed to launch elevated WFP enforcer (UAC denied or error): " + out.strip())
            pid_txt = (ps.stdout or "").strip().splitlines()[-1].strip() if (ps.stdout or "").strip() else ""
            if not pid_txt.isdigit():
                out = (ps.stdout or "") + (ps.stderr or "")
                raise PrivacyFoxError("Could not get WFP enforcer PID: " + out.strip())
            enforcer_pid = int(pid_txt)
            self._preview_enforcer = _WindowsProcessHandle(enforcer_pid)
            enforcer_handle = self._preview_enforcer
            self.log_message.emit(f"WFP enforcer started elevated (pid {enforcer_pid}). Waiting for READY...", "info")

            ready = False
            deadline = time.time() + 20
            log_text = ""
            while time.time() < deadline:
                if self._preview_enforcer.poll() is not None:
                    log_text = self._read_log(enforcer_log)
                    raise PrivacyFoxError("WFP enforcer exited before READY: " + log_text[-1200:])
                log_text = self._read_log(enforcer_log)
                if "READY" in log_text:
                    ready = True
                    break
                low = log_text.lower()
                if "failed" in low or "0x00000005" in low or "usage:" in low:
                    raise PrivacyFoxError("WFP enforcer failed: " + log_text[-1200:])
                time.sleep(0.2)
            if not ready:
                raise PrivacyFoxError("Timed out waiting for WFP enforcer READY: " + log_text[-1200:])
            # Evidence: status file is written by the enforcer after successful filter install.
            status_ok = False
            status_text = ""
            status_deadline = time.time() + 5
            while time.time() < status_deadline:
                status_text = self._read_log(enforcer_status)
                if "state=ready" in status_text.lower():
                    status_ok = True
                    break
                if "state=error" in status_text.lower():
                    raise PrivacyFoxError("WFP enforcer reported error status: " + status_text[-1200:])
                time.sleep(0.2)
            if not status_ok:
                self.log_message.emit("WFP enforcer READY observed, but status file was not confirmed ready; continuing with caution.", "warning")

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
            job = None
            try:
                from privacyfox.platforms.windows.job_object import (
                    create_kill_on_close_job,
                )
                job = create_kill_on_close_job("PrivacyFoxFirefoxSessionGUI")
            except Exception:
                job = None
            proc = subprocess.Popen(args, env=env)
            if job is not None:
                with contextlib.suppress(Exception):
                    from privacyfox.platforms.windows.job_object import assign_pid as _assign_pid
                    _assign_pid(job, proc.pid)
            self._preview_proc = proc
            self._preview_profile = resolved
            self._preview_profile_path = paths.profile
            self._preview_started_at = datetime.now(UTC)
            self._preview_session = session
            self._preview_job = job
            self.status_changed.emit(
                StatusSnapshot(
                    state=SessionState.CONNECTING,
                    message="Windows WFP enforcement ACTIVE (Firefox app default-block; DNS/IPv6 blocked; pinned allowlist only). Not exit-IP verified.",
                    profile_slug=resolved.slug,
                    profile_name=resolved.name,
                    started_at=self._preview_started_at,
                )
            )
            self._spawn(
                lambda: self._monitor_windows_preview(
                    proc, session, self._preview_enforcer, paths.profile, job
                ),
                "pf-win-wfp-monitor",
            )
            monitor_started = True
        finally:
            if not monitor_started:
                # Fail closed: never leave enforcer/lock behind on partial start.
                with contextlib.suppress(Exception):
                    if proc is not None and proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)
                with contextlib.suppress(Exception):
                    if job is not None and hasattr(job, "terminate"):
                        job.terminate(1)  # type: ignore[attr-defined]
                with contextlib.suppress(Exception):
                    if enforcer_handle is not None and enforcer_handle.poll() is None:
                        enforcer_handle.terminate()
                with contextlib.suppress(Exception):
                    if session is not None:
                        session.cleanup()
                with contextlib.suppress(Exception):
                    if job is not None and hasattr(job, "close"):
                        job.close()  # type: ignore[attr-defined]
                if getattr(self, "_windows_lock_held", False):
                    with contextlib.suppress(Exception):
                        _release_session_lock(self.settings)
                    self._windows_lock_held = False

    def _read_log(self, path) -> str:
        try:
            p = Path(path)
            if p.exists():
                return p.read_text(encoding='utf-8', errors='replace')
            p2 = Path(str(path) + '.err')
            if p2.exists():
                return p2.read_text(encoding='utf-8', errors='replace')
        except Exception:
            return ''
        return ''

    def _write_windows_homepage(self, paths) -> None:
        try:
            page = paths.profile / "homepage.html"
            if not page.exists():
                return
            html = page.read_text(encoding="utf-8", errors="replace")
            banner = (
                "<div style='margin:16px;padding:12px 14px;border:1px solid #f59e0b;"
                "background:#3a2a00;color:#fde68a;font:14px sans-serif;border-radius:8px'>"
                "<strong>Windows WFP mode:</strong> Firefox app traffic is default-blocked by WFP; "
                "only pinned profile endpoints are allowed. DNS/IPv6 blocked for Firefox. "
                "Not equivalent to Linux namespace isolation.</div>"
            )
            if "<body>" in html:
                page.write_text(html.replace("<body>", "<body>" + banner, 1), encoding="utf-8")
        except Exception:
            pass

    def _monitor_windows_preview(self, proc, session, enforcer=None, profile_dir=None, job=None) -> None:
        # Fail closed: if the enforcer exits while Firefox is still running,
        # WFP filters are gone (dynamic session). Terminate Firefox and report
        # ERROR instead of leaving an unprotected browser running.
        enforcer_dead = False
        while True:
            if proc.poll() is not None:
                break
            if enforcer is not None and enforcer.poll() is not None:
                enforcer_dead = True
                self.log_message.emit(
                    "WFP enforcer exited unexpectedly; terminating Firefox (fail closed).",
                    "error",
                )
                with contextlib.suppress(Exception):
                    if job is not None and hasattr(job, "terminate"):
                        job.terminate(1)  # type: ignore[attr-defined]
                try:
                    if profile_dir is not None:
                        terminate_firefox_for_profile(profile_dir)
                    else:
                        proc.terminate()
                        proc.wait(timeout=5)
                except Exception:
                    with contextlib.suppress(Exception):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=2)
                break
            import time as _time
            _time.sleep(0.5)

        # Ensure the launcher/profile process tree has fully exited before cleanup.
        with contextlib.suppress(Exception):
            wait_for_firefox_exit(proc, profile_dir or "")

        with self._state_lock:
            if self._preview_proc is proc:
                self._preview_proc = None
            self._preview_profile_path = None
        if job is not None:
            with contextlib.suppress(Exception):
                if hasattr(job, "terminate"):
                    job.terminate(1)  # type: ignore[attr-defined]
        if enforcer is not None and enforcer.poll() is None:
            try:
                enforcer.terminate()
                enforcer.wait(timeout=5)
            except Exception:
                with contextlib.suppress(Exception):
                    enforcer.kill()
        try:
            session.cleanup()
        except Exception as exc:
            self.log_message.emit(f"Cleanup warning: {exc}", "warning")
        with contextlib.suppress(Exception):
            if job is not None and hasattr(job, "close"):
                job.close()  # type: ignore[attr-defined]
        if getattr(self, "_windows_lock_held", False):
            with contextlib.suppress(Exception):
                from privacyfox.platforms.windows.wfp_session import _release_session_lock
                _release_session_lock(self.settings)
            self._windows_lock_held = False

        if enforcer_dead:
            self.status_changed.emit(
                StatusSnapshot(
                    state=SessionState.ERROR,
                    message=(
                        "Windows WFP enforcer exited unexpectedly. Firefox was terminated "
                        "to avoid unprotected browsing. Protection is NOT active."
                    ),
                )
            )
        else:
            self.status_changed.emit(
                StatusSnapshot(
                    state=SessionState.IDLE,
                    message="Windows session closed; WFP filters removed (if active).",
                )
            )

    def _stop_windows_preview(self) -> None:
        proc = self._preview_proc
        enforcer = getattr(self, "_preview_enforcer", None)
        profile_path = getattr(self, "_preview_profile_path", None)
        session = getattr(self, "_preview_session", None)
        job = getattr(self, "_preview_job", None)
        if proc is None and enforcer is None:
            self.status_changed.emit(StatusSnapshot(state=SessionState.IDLE, message="Ready"))
            return
        self.status_changed.emit(
            StatusSnapshot(
                state=SessionState.STOPPING,
                message="Stopping Windows session and removing WFP filters...",
            )
        )
        # Terminate the launcher/browser first. The monitor thread owns enforcer
        # teardown + profile cleanup so filters stay active until Firefox is gone.
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                with contextlib.suppress(Exception):
                    proc.kill()
        if profile_path is not None:
            terminate_firefox_for_profile(profile_path)
        # If there is no monitor-owned process (edge case), tear down locally.
        if proc is None:
            if enforcer is not None and enforcer.poll() is None:
                try:
                    enforcer.terminate()
                    enforcer.wait(timeout=5)
                except Exception:
                    with contextlib.suppress(Exception):
                        enforcer.kill()
            with contextlib.suppress(Exception):
                if job is not None and hasattr(job, "terminate"):
                    job.terminate(1)  # type: ignore[attr-defined]
            with contextlib.suppress(Exception):
                if session is not None:
                    session.cleanup()
            with contextlib.suppress(Exception):
                if job is not None and hasattr(job, "close"):
                    job.close()  # type: ignore[attr-defined]
            with contextlib.suppress(Exception):
                if getattr(self, "_windows_lock_held", False):
                    from privacyfox.platforms.windows.wfp_session import _release_session_lock
                    _release_session_lock(self.settings)
                    self._windows_lock_held = False
            self._preview_proc = None
            self._preview_profile = None
            self._preview_profile_path = None
            self._preview_started_at = None
            self._preview_enforcer = None
            self._preview_session = None
            self._preview_job = None
            self.status_changed.emit(
                StatusSnapshot(
                    state=SessionState.IDLE,
                    message="Windows session closed; WFP filters removed (if active).",
                )
            )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _spawn(self, target: object, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)  # type: ignore[arg-type]
        thread.start()


class _NoopRunner:
    def run(self, argv, *, check=True, input_text=None, timeout=None):
        raise PrivacyFoxError(f"command execution is not available in Windows preview mode: {argv}")


class _WindowsProcessHandle:
    def __init__(self, pid: int) -> None:
        self.pid = pid

    def poll(self):
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {self.pid}", "/NH"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return None if str(self.pid) in (r.stdout or "") else 0
        except Exception:
            return None

    def terminate(self):
        subprocess.run(["taskkill", "/PID", str(self.pid), "/T", "/F"], capture_output=True)

    def kill(self):
        self.terminate()

    def wait(self, timeout=None):
        deadline = (datetime.now().timestamp() + timeout) if timeout else None
        while self.poll() is None:
            if deadline and datetime.now().timestamp() > deadline:
                break
            import time as _time
            _time.sleep(0.2)
