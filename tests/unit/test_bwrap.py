from __future__ import annotations

import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="bubblewrap sandbox is Linux-specific")

from privacyfox.browsers import bwrap
from privacyfox.errors import ConfigError

_BASE_ENV = {"DISPLAY": ":0", "XDG_RUNTIME_DIR": "/run/user/1000"}


def _argv(**overrides: object) -> list[str]:
    arguments: dict[str, object] = {
        "bwrap": "/usr/bin/bwrap",
        "host_home": "/home/alice",
        "profile": "/run/privacyfox/1234abcd/profile",
        "session_root": "/run/privacyfox/1234abcd",
        "environment": _BASE_ENV,
        "command": ("/usr/bin/firefox", "--profile", "/run/privacyfox/1234abcd/profile"),
    }
    arguments.update(overrides)
    return bwrap.build_bwrap_argv(**arguments)  # type: ignore[arg-type]


def test_argv_contains_required_isolation_flags() -> None:
    argv = _argv()

    assert argv[0] == "/usr/bin/bwrap"
    for flag in (
        "--unshare-user",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--disable-userns",
        "--ro-bind",
        "/usr",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        "/run",
    ):
        assert flag in argv
    assert argv[-3:] == [
        "/usr/bin/firefox",
        "--profile",
        "/run/privacyfox/1234abcd/profile",
    ]


def test_real_home_is_masked_and_session_tmpfs_is_restored() -> None:
    argv = _argv()

    assert ["--tmpfs", "/home"] in [argv[i : i + 2] for i in range(len(argv) - 1)]
    assert ["--bind", "/run/privacyfox/1234abcd", "/run/privacyfox/1234abcd"] in [
        argv[i : i + 3] for i in range(len(argv) - 2)
    ]
    assert ["--ro-bind-try", "/run", "/run"] in [
        argv[i : i + 3] for i in range(len(argv) - 2)
    ]
    assert ["--bind", "/run/privacyfox/1234abcd/profile", "/run/privacyfox/1234abcd/profile"] in [
        argv[i : i + 3] for i in range(len(argv) - 2)
    ]


def test_profile_is_remounted_after_home_is_masked() -> None:
    argv = _argv()

    mask_index = argv.index("/home")
    remount_index = argv.index("/run/privacyfox/1234abcd/profile", mask_index)
    assert remount_index > mask_index
    pairs = [argv[i : i + 3] for i in range(len(argv) - 2)]
    assert pairs.count(
        [
            "--bind",
            "/run/privacyfox/1234abcd/profile",
            "/run/privacyfox/1234abcd/profile",
        ]
    ) == 1


def test_x11_socket_is_staged_and_rebound_without_exposing_x11_directory() -> None:
    argv = _argv()

    assert argv.count("/tmp/.X11-unix/X0") == 2
    assert ["--dir", "/tmp/.X11-unix"] in [argv[i : i + 2] for i in range(len(argv) - 1)]
    pairs = [argv[i : i + 2] for i in range(len(argv) - 1)]
    assert ["--bind", "/tmp/.X11-unix"] not in pairs


def test_wayland_socket_wins_and_no_runtime_directory_is_exposed() -> None:
    env = {
        "WAYLAND_DISPLAY": "wayland-0",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "MOZ_ENABLE_WAYLAND": "1",
        "DISPLAY": ":0",
    }
    argv = _argv(environment=env)

    assert "/tmp/.X11-unix/X0" not in argv
    assert argv.count("/run/user/1000/wayland-0") == 2
    assert ["--dir", "/run/user/1000"] in [argv[i : i + 2] for i in range(len(argv) - 1)]
    assert ["--tmpfs", "/run/user"] in [argv[i : i + 2] for i in range(len(argv) - 1)]


def test_xauthority_is_staged_into_a_sandbox_path() -> None:
    argv = _argv(xauthority="/home/alice/.Xauthority")

    assert argv.count("/home/alice/.Xauthority") == 1
    assert argv.count(bwrap.XAUTHORITY_IN_SANDBOX) == 1


def test_remote_display_is_rejected() -> None:
    with pytest.raises(ConfigError, match="local display"):
        _argv(environment={"DISPLAY": "evil.example:0"})


def test_empty_command_is_rejected() -> None:
    with pytest.raises(ConfigError, match="requires a command"):
        _argv(command=())
