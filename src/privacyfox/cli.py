"""Command-line interface.

The GUI is the primary front end, but a small CLI is useful for diagnostics,
scripted leak tests and headless machines.  Every command that changes state
goes through the same privileged helper as the GUI; nothing here re-implements
namespace or firewall setup.

``start`` runs in the foreground: the helper is a child of this process and
the session lives as long as the command does.  Closing Firefox or pressing
Ctrl+C stops the browser and removes the sandbox.
"""

from __future__ import annotations

import argparse
import contextlib
import sys
import time
from collections.abc import Sequence

from privacyfox import VERSION
from privacyfox.config import ProfileCatalog, Settings
from privacyfox.core.doctor import run_checks
from privacyfox.errors import PrivacyFoxError
from privacyfox.helper.client import HelperClient, display_environment
from privacyfox.models import SessionState, StatusSnapshot


def _settings(_args: argparse.Namespace) -> Settings:
    return Settings.from_environment()


def _client(args: argparse.Namespace) -> HelperClient:
    settings = _settings(args)
    return HelperClient(
        settings.helper_path,
        use_pkexec=not args.no_pkexec,
        python_module=args.python_helper,
        on_status=_print_status_event,
        on_verification=_print_verification_event,
        on_log=_print_log_event,
    )


def _print_status_event(snapshot: StatusSnapshot) -> None:
    print(f"[{snapshot.state.value}] {snapshot.message}", flush=True)


def _print_verification_event(result: object) -> None:
    tunneled = getattr(result, "tunneled", False)
    real = getattr(result, "real_ip", None)
    exit_ip = getattr(result, "exit_ip", None)
    detail = getattr(result, "detail", "")
    label = "PROTECTED" if tunneled else "LEAK / UNVERIFIED"
    print(f"[verify] {label}: real={real} exit={exit_ip} {detail}", flush=True)


def _print_log_event(message: str, level: str) -> None:
    print(f"[{level}] {message}", flush=True)


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_checks(_settings(args))
    print(report.render())
    if report.failures:
        print(f"\n{len(report.failures)} check(s) failed.", file=sys.stderr)
        return 1
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    settings = _settings(args)
    catalog = ProfileCatalog.load(settings.profile_dirs)
    if len(catalog) == 0:
        print("No extension profiles found.", file=sys.stderr)
        print("Searched: " + ", ".join(str(path) for path in settings.profile_dirs))
        return 1
    for profile in catalog.all():
        source = f" ({profile.source})" if profile.source else ""
        print(f"{profile.slug}\t{profile.name}{source}")
    return 0


def _cmd_start(args: argparse.Namespace) -> int:
    settings = _settings(args)
    catalog = ProfileCatalog.load(settings.profile_dirs)
    profile = catalog.get(args.profile)

    if sys.platform == "win32":
        from privacyfox.platforms.windows.wfp_session import run_windows_wfp_session

        return run_windows_wfp_session(settings, profile)

    environment = display_environment()
    if not environment.get("DISPLAY") and not environment.get("WAYLAND_DISPLAY"):
        print(
            "No display server detected. Firefox needs DISPLAY or WAYLAND_DISPLAY.",
            file=sys.stderr,
        )
        return 1

    client = _client(args)
    interrupted = False
    try:
        client.start()
        client.start_session(
            profile.slug, environment, require_verification=settings.require_verification
        )
        deadline = (
            None if args.timeout <= 0 else time.monotonic() + args.timeout
        )
        while deadline is None or time.monotonic() < deadline:
            snapshot = client.status()
            if snapshot.state in (SessionState.IDLE, SessionState.ERROR):
                print(f"{snapshot.state.value}: {snapshot.message}", file=sys.stderr)
                return 0 if snapshot.state is SessionState.IDLE else 1
            time.sleep(0.5)
        print("timed out waiting for the session", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        interrupted = True
        print("\ninterrupted; closing the session", file=sys.stderr)
        return 130
    finally:
        try:
            if client.alive:
                client.stop_session()
        except PrivacyFoxError:
            pass
        client.close()
        if interrupted:
            print("session closed", file=sys.stderr)


def _cmd_gui(args: argparse.Namespace) -> int:
    try:
        from privacyfox.gui.app import main as gui_main
    except ImportError as exc:
        print(
            f"Cannot start the GUI: {exc}\n"
            "Install PyQt6 (python-pyqt6) or use the command-line subcommands.",
            file=sys.stderr,
        )
        return 1
    return gui_main(
        [
            *(["--no-pkexec"] if args.no_pkexec else []),
            *(["--python-helper"] if args.python_helper else []),
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privacyfox",
        description="Privacy-focused Firefox launcher with a fail-closed kill switch.",
    )
    parser.add_argument("--version", action="version", version=f"privacyFox {VERSION}")
    parser.add_argument(
        "--no-pkexec",
        action="store_true",
        help="start the helper directly (development only; run this command as root)",
    )
    parser.add_argument(
        "--python-helper",
        action="store_true",
        help="run the helper as a Python module instead of the installed script",
    )
    sub = parser.add_subparsers(dest="command")

    doctor = sub.add_parser("doctor", help="check dependencies and kernel features")
    doctor.set_defaults(func=_cmd_doctor)

    listing = sub.add_parser("list", help="list available extension profiles")
    listing.set_defaults(func=_cmd_list)

    start = sub.add_parser(
        "start", help="start a session and stay in the foreground until it ends"
    )
    start.add_argument("profile", help="profile slug (see 'privacyfox list')")
    start.add_argument(
        "--timeout",
        type=float,
        default=0.0,
        help="stop waiting after this many seconds (0 means wait forever)",
    )
    start.set_defaults(func=_cmd_start)

    gui = sub.add_parser("gui", help="start the graphical interface")
    gui.set_defaults(func=_cmd_gui)

    return parser


def _configure_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(Exception):
            reconfigure(errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    _configure_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args.func = _cmd_gui
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except PrivacyFoxError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
