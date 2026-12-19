"""Pre-flight checks for dependencies, kernel features and paths.

The doctor is deliberately read-only.  It never creates a namespace, never
touches nftables and never asks for privileges, so it is safe to run from the
unprivileged GUI before the user presses Start.  A failing check explains
what is missing and how to fix it.
"""

from __future__ import annotations

import enum
import os
import platform
import shutil
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from privacyfox.config import ProfileCatalog, Settings
from privacyfox.constants import (
    FIREFOX_BINARY_CANDIDATES,
    IPV4_FORWARD_SYSCTL,
    VERIFIER_ADDON_ID,
)
from privacyfox.errors import PrivacyFoxError
from privacyfox.extensions.loader import verify_xpi
from privacyfox.util import find_firefox

#: Programs that must exist for a session to start.  ``pkexec`` is only
#: required when the helper is launched through PolicyKit; a developer build
#: can use ``--no-pkexec`` instead, so its absence is a warning.
_REQUIRED_PROGRAMS = ("ip", "nft", "sysctl", "mount", "umount", "setpriv")
_POLKIT_PROGRAM = "pkexec"

#: ``tmpfs noswap`` was added in Linux 6.5.  Older kernels cannot guarantee
#: that the ephemeral profile is never written to swap.
_NOSWAP_MIN_VERSION = (6, 5)

_POLICY_DIR = Path("/etc/firefox/policies")
_NETNS_DIR = Path("/run/netns")


class CheckStatus(enum.Enum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"

    @property
    def symbol(self) -> str:
        return {"ok": "✓", "warn": "!", "fail": "✗"}[self.value]


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str
    remedy: str = ""


@dataclass(frozen=True, slots=True)
class DoctorReport:
    checks: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        return all(check.status is not CheckStatus.FAIL for check in self.checks)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        return tuple(check for check in self.checks if check.status is CheckStatus.FAIL)

    @property
    def warnings(self) -> tuple[CheckResult, ...]:
        return tuple(check for check in self.checks if check.status is CheckStatus.WARN)

    def render(self) -> str:
        lines: list[str] = []
        for check in self.checks:
            lines.append(f"{check.status.symbol} {check.name}: {check.detail}")
            if check.remedy and check.status is not CheckStatus.OK:
                lines.append(f"    → {check.remedy}")
        return "\n".join(lines)


def _check_privileges(euid: int | None) -> CheckResult:
    if euid is None:
        if os.name == "nt":
            is_admin = False
            try:
                import ctypes  # local import: Windows-only

                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                return CheckResult(
                    "privileges",
                    CheckStatus.WARN,
                    "could not determine Windows privilege level",
                    "run the GUI as a normal desktop user; privileged operations should use a dedicated service",
                )
            if is_admin:
                return CheckResult(
                    "privileges",
                    CheckStatus.WARN,
                    "running as Administrator",
                    "run the GUI as a normal desktop user; use the Windows service for privileged operations",
                )
            return CheckResult("privileges", CheckStatus.OK, "unprivileged desktop user")
        return CheckResult(
            "privileges",
            CheckStatus.WARN,
            "could not determine privilege level",
            "run as a normal desktop user",
        )
    if euid == 0:
        return CheckResult(
            "privileges",
            CheckStatus.WARN,
            "running as root",
            "run the GUI as your desktop user; the helper escalates only for "
            "namespace and firewall setup",
        )
    return CheckResult("privileges", CheckStatus.OK, f"unprivileged user (uid {euid})")


def _check_programs() -> list[CheckResult]:
    results: list[CheckResult] = []
    missing = [name for name in _REQUIRED_PROGRAMS if shutil.which(name) is None]
    if missing:
        results.append(
            CheckResult(
                "programs",
                CheckStatus.FAIL,
                "missing: " + ", ".join(missing),
                "install iproute2, nftables and util-linux",
            )
        )
    else:
        results.append(
            CheckResult("programs", CheckStatus.OK, ", ".join(_REQUIRED_PROGRAMS))
        )

    if shutil.which(_POLKIT_PROGRAM) is None:
        results.append(
            CheckResult(
                "polkit",
                CheckStatus.WARN,
                "pkexec is not installed",
                "install polkit, or run a development build with --no-pkexec",
            )
        )
    else:
        results.append(CheckResult("polkit", CheckStatus.OK, "pkexec available"))
    return results


def _check_sandbox(settings: Settings) -> CheckResult:
    if settings.sandbox == "none":
        return CheckResult(
            "browser sandbox",
            CheckStatus.WARN,
            "bubblewrap filesystem sandbox is disabled",
            "remove PRIVACYFOX_SANDBOX=none for real use; the real home directory "
            "is then hidden from Firefox",
        )
    binary = shutil.which("bwrap")
    if binary is None:
        return CheckResult(
            "browser sandbox",
            CheckStatus.FAIL,
            "bwrap was not found",
            "install bubblewrap, or set PRIVACYFOX_SANDBOX=none explicitly if you "
            "accept an unsandboxed browser",
        )
    return CheckResult("browser sandbox", CheckStatus.OK, f"bubblewrap: {binary}")


def _check_display(environ: Mapping[str, str]) -> CheckResult:
    """Warn when the only available display protocol is X11.

    The launcher passes exactly one local display socket into the filesystem
    sandbox.  Wayland gives better isolation between clients; classic X11 does
    not, regardless of the browser sandbox.
    """


    wayland = environ.get("WAYLAND_DISPLAY", "").strip()
    x11 = environ.get("DISPLAY", "").strip()
    if wayland:
        return CheckResult(
            "display",
            CheckStatus.OK,
            f"Wayland ({wayland}); only the compositor socket is passed",
        )
    if x11:
        return CheckResult(
            "display",
            CheckStatus.WARN,
            f"X11 ({x11}) detected; other X clients can inspect windows, "
            "clipboard and input",
            "use a Wayland session for stronger client isolation, or a dedicated "
            "X server if Wayland is unavailable",
        )
    return CheckResult(
        "display",
        CheckStatus.WARN,
        "no DISPLAY or WAYLAND_DISPLAY detected",
        "start the GUI from a desktop session; the browser needs a local display socket",
    )


def _kernel_version(release: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in release.split("-")[0].split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _check_windows_preview(settings: Settings) -> list[CheckResult]:
    results: list[CheckResult] = []
    # Windows 11 target; report actual MVP state honestly.
    release = platform.release()
    version = platform.version()
    enforcer = None
    try:
        from privacyfox.platforms.windows.wfp_session import find_wfp_enforcer

        enforcer = find_wfp_enforcer()
    except Exception:
        enforcer = None

    if enforcer is not None and enforcer.is_file():
        results.append(
            CheckResult(
                "windows backend",
                CheckStatus.WARN,
                f"Windows app-scoped WFP enforcer found (MVP): {enforcer}",
                "enforcement is per-Firefox-app and dynamic (filters removed when enforcer exits). "
                "No service-managed persistence, no exit-IP verification, not equivalent to Linux netns isolation. "
                "Use only after validating on a Windows 11 VM/Admin session.",
            )
        )
    else:
        results.append(
            CheckResult(
                "windows backend",
                CheckStatus.FAIL,
                "Windows WFP enforcer not found",
                "build windows/service-cs/PrivacyFoxWfpEnforcer.cs with csc.exe or place PrivacyFoxWfpEnforcer.exe next to the app; "
                "without it, protected Windows sessions cannot start",
            )
        )

    results.append(
        CheckResult(
            "windows version",
            CheckStatus.OK if release in {"10", "11"} or version.startswith("10.") else CheckStatus.WARN,
            f"Windows release={release} version={version}",
            "privacyFox Windows target is Windows 11 x64 only" if not version.startswith("10.") else "",
        )
    )
    return results


def _check_kernel(release: str) -> list[CheckResult]:
    results: list[CheckResult] = []
    version = _kernel_version(release)

    if not _NETNS_DIR.is_dir():
        results.append(
            CheckResult(
                "network namespaces",
                CheckStatus.FAIL,
                "/run/netns is missing",
                "mount -t tmpfs tmpfs /run/netns (the privacyfox package does this "
                "through tmpfiles.d)",
            )
        )
    else:
        results.append(
            CheckResult("network namespaces", CheckStatus.OK, "/run/netns is present")
        )

    if version and version < _NOSWAP_MIN_VERSION:
        results.append(
            CheckResult(
                "tmpfs noswap",
                CheckStatus.FAIL,
                f"kernel {release} is older than 6.5",
                "upgrade to a kernel that supports tmpfs noswap so the profile "
                "cannot be written to swap",
            )
        )
    else:
        results.append(
            CheckResult(
                "tmpfs noswap", CheckStatus.OK, f"kernel {release} supports noswap"
            )
        )

    if not IPV4_FORWARD_SYSCTL.is_file():
        results.append(
            CheckResult(
                "ip_forward",
                CheckStatus.FAIL,
                f"{IPV4_FORWARD_SYSCTL} is missing",
                "the kernel was built without IPv4 forwarding support",
            )
        )
    elif not os.access(IPV4_FORWARD_SYSCTL, os.W_OK):
        results.append(
            CheckResult(
                "ip_forward",
                CheckStatus.OK,
                "present; the helper will enable it when a session starts",
            )
        )
    else:
        results.append(CheckResult("ip_forward", CheckStatus.OK, "present and writable"))
    return results


def _check_firefox(settings: Settings) -> CheckResult:
    firefox = settings.firefox_path or find_firefox()
    if firefox is None:
        remedy = (
            "install Mozilla Firefox or set PRIVACYFOX_FIREFOX to firefox.exe"
            if os.name == "nt"
            else "install firefox or set PRIVACYFOX_FIREFOX to the binary path "
            f"(tried: {', '.join(FIREFOX_BINARY_CANDIDATES)})"
        )
        return CheckResult(
            "firefox",
            CheckStatus.FAIL,
            "no Firefox executable found",
            remedy,
        )
    if os.name != "nt" and not os.access(firefox, os.X_OK):
        return CheckResult(
            "firefox",
            CheckStatus.FAIL,
            f"{firefox} is not executable",
            "check the file permissions",
        )
    return CheckResult("firefox", CheckStatus.OK, str(firefox))


def _check_policy_dir() -> CheckResult:
    if os.name == "nt":
        return CheckResult(
            "policies directory",
            CheckStatus.WARN,
            "Linux /etc/firefox/policies bind-mount is not used on Windows",
            "Windows build will need a Windows-specific Firefox policy deployment strategy; preview mode uses profile prefs only",
        )
    if not _POLICY_DIR.is_dir():
        return CheckResult(
            "policies directory",
            CheckStatus.FAIL,
            f"{_POLICY_DIR} does not exist",
            "install the privacyfox package, which creates this directory so the "
            "session can bind-mount its policy file",
        )
    return CheckResult("policies directory", CheckStatus.OK, str(_POLICY_DIR))


def _sidecar_digest(path: Path) -> str | None:
    sidecar = Path(str(path) + ".sha256")
    try:
        token = sidecar.read_text(encoding="utf-8").split()[0].lower()
    except (OSError, IndexError):
        return None
    return token if len(token) == 64 and all(c in "0123456789abcdef" for c in token) else None


def _check_verifier(settings: Settings) -> list[CheckResult]:
    results: list[CheckResult] = []

    if settings.require_verification:
        if not settings.verifier_xpi.is_file():
            results.append(
                CheckResult(
                    "verifier extension",
                    CheckStatus.FAIL,
                    f"{settings.verifier_xpi} is missing",
                    "install the signed verifier XPI (see scripts/build-verifier.sh) "
                    "or set PRIVACYFOX_REQUIRE_VERIFICATION=0 for a lab/preview session",
                )
            )
        else:
            expected = _sidecar_digest(settings.verifier_xpi)
            try:
                info = verify_xpi(
                    settings.verifier_xpi,
                    expected_sha256=expected,
                    expected_addon_id=VERIFIER_ADDON_ID,
                    require_signature=False,
                )
            except PrivacyFoxError as exc:
                results.append(
                    CheckResult(
                        "verifier extension",
                        CheckStatus.FAIL,
                        str(exc),
                        "rebuild the verifier with scripts/build-verifier.sh",
                    )
                )
            else:
                if not info.signed:
                    results.append(
                        CheckResult(
                            "verifier extension",
                            CheckStatus.FAIL,
                            f"{settings.verifier_xpi} is not signed",
                            "sign the verifier through addons.mozilla.org",
                        )
                    )
                elif expected is None:
                    results.append(
                        CheckResult(
                            "verifier extension",
                            CheckStatus.WARN,
                            f"{settings.verifier_xpi} has no .sha256 sidecar",
                            "install verifier.xpi.sha256 so the digest is pinned",
                        )
                    )
                else:
                    results.append(
                        CheckResult(
                            "verifier extension",
                            CheckStatus.OK,
                            f"{settings.verifier_xpi} (digest pinned)",
                        )
                    )

        host = settings.native_host_path
        if not host.is_file():
            results.append(
                CheckResult(
                    "verifier native host",
                    CheckStatus.FAIL,
                    f"{host} is missing",
                    "install the native-messaging host shipped with the package",
                )
            )
        elif not os.access(host, os.X_OK):
            results.append(
                CheckResult(
                    "verifier native host",
                    CheckStatus.FAIL,
                    f"{host} is not executable",
                    "chmod 0755 the native host",
                )
            )
        else:
            results.append(
                CheckResult("verifier native host", CheckStatus.OK, str(host))
            )
    else:
        results.append(
            CheckResult(
                "verification",
                CheckStatus.WARN,
                "disabled by configuration",
                "exit-address verification is the only proof that the tunnel works; "
                "enable it for real use",
            )
        )
    return results


def _check_profiles(settings: Settings) -> CheckResult:
    catalog = ProfileCatalog.load(settings.profile_dirs)
    if len(catalog) == 0:
        return CheckResult(
            "extension profiles",
            CheckStatus.FAIL,
            "no valid profiles found",
            "add a profile YAML to /etc/privacyfox/extensions or set "
            "PRIVACYFOX_PROFILE_DIR",
        )

    problems: list[str] = []
    for profile in catalog.all():
        if profile.xpi is None or not profile.xpi.is_file():
            problems.append(f"{profile.slug}: XPI not found at {profile.xpi}")
            continue
        try:
            info = verify_xpi(
                profile.xpi,
                expected_sha256=profile.xpi_sha256,
                expected_addon_id=profile.addon_id,
                require_signature=False,
            )
        except PrivacyFoxError as exc:
            problems.append(f"{profile.slug}: {exc}")
            continue
        if not info.signed:
            problems.append(f"{profile.slug}: XPI is not signed")

    if problems:
        return CheckResult(
            "extension profiles",
            CheckStatus.FAIL,
            "; ".join(problems),
            "re-download the pinned XPI, update the digest deliberately, or remove "
            "the broken profile",
        )
    names = ", ".join(catalog.slugs())
    return CheckResult("extension profiles", CheckStatus.OK, names)


def _check_runtime(settings: Settings) -> CheckResult:
    runtime = settings.runtime_dir
    if runtime.is_dir():
        return CheckResult("runtime directory", CheckStatus.OK, str(runtime))
    if os.name == 'nt':
        return CheckResult(
            "runtime directory",
            CheckStatus.WARN,
            f"{runtime} does not exist yet",
            "it will be created automatically for preview sessions; Windows service/runtime hardening is not implemented yet",
        )
    parent = runtime.parent
    if parent.is_dir() and os.access(parent, os.W_OK):
        return CheckResult(
            "runtime directory",
            CheckStatus.OK,
            f"{runtime} will be created by the helper",
        )
    return CheckResult(
        "runtime directory",
        CheckStatus.FAIL,
        f"{runtime} cannot be created",
        "install the privacyfox package so /run/privacyfox exists with mode 0700",
    )


def _check_windows_service() -> CheckResult:
    try:
        from privacyfox.platforms.windows.service_client import get_status
    except Exception as exc:
        return CheckResult(
            "windows service",
            CheckStatus.WARN,
            f"service client unavailable: {exc}",
            "Windows service/WFP backend is under development; preview mode has no network enforcement",
        )
    try:
        status = get_status(timeout_ms=1000)
    except Exception as exc:
        return CheckResult(
            "windows service",
            CheckStatus.WARN,
            f"service not reachable ({exc})",
            "native Windows service/WFP-manager is not implemented in this repo build; current GUI uses an elevated per-session enforcer process",
        )
    if status.wfp_ready:
        return CheckResult(
            "windows service",
            CheckStatus.OK,
            f"{status.service} v{status.version} (protocol {status.protocol_version}, enforcement={status.enforcement})",
        )
    return CheckResult(
        "windows service",
        CheckStatus.WARN,
        f"{status.service} v{status.version} reachable but not enforcing (enforcement={status.enforcement})",
        status.message or "service is reachable but reports no active WFP enforcement; do not treat sessions as protected",
    )


def _check_helper(settings: Settings) -> CheckResult:
    helper = settings.helper_path
    if os.name == 'nt':
        return _check_windows_service()
    if not helper.is_file():
        return CheckResult(
            "privileged helper",
            CheckStatus.WARN,
            f"{helper} is not installed",
            "a source checkout can run the helper as a Python module with "
            "--no-pkexec",
        )
    if not os.access(helper, os.X_OK):
        return CheckResult(
            "privileged helper",
            CheckStatus.FAIL,
            f"{helper} is not executable",
            "chmod 0755 the helper",
        )
    return CheckResult("privileged helper", CheckStatus.OK, str(helper))


def run_checks(
    settings: Settings,
    *,
    euid: int | None = None,
    kernel_release: str | None = None,
    environment: Mapping[str, str] | None = None,
    extra_checks: Iterable[CheckResult] = (),
) -> DoctorReport:
    """Collect every check into one report.

    ``euid``, ``kernel_release`` and ``environment`` are injectable so the
    doctor can be unit tested on any machine.
    """

    checks: list[CheckResult] = []
    resolved_euid = euid
    if resolved_euid is None:
        geteuid = getattr(os, "geteuid", None)
        resolved_euid = int(geteuid()) if geteuid is not None else None
    checks.append(_check_privileges(resolved_euid))
    if os.name == 'nt':
        checks.extend(_check_windows_preview(settings))
        checks.append(_check_display(os.environ if environment is None else environment))
        checks.append(_check_firefox(settings))
        checks.extend(_check_verifier(settings))
        checks.append(_check_profiles(settings))
        checks.append(_check_runtime(settings))
        checks.append(_check_helper(settings))
    else:
        checks.extend(_check_programs())
        checks.append(_check_sandbox(settings))
        checks.append(_check_display(os.environ if environment is None else environment))
        checks.extend(
            _check_kernel(platform.release() if kernel_release is None else kernel_release)
        )
        checks.append(_check_firefox(settings))
        checks.append(_check_policy_dir())
        checks.extend(_check_verifier(settings))
        checks.append(_check_profiles(settings))
        checks.append(_check_runtime(settings))
        checks.append(_check_helper(settings))
    checks.extend(extra_checks)
    return DoctorReport(tuple(checks))
