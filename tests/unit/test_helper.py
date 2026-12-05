from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Linux helper daemon tests (POSIX fcntl/pwd/getuid semantics)",
)

import yaml

from helpers import FakeRunner, make_xpi
from privacyfox.config import Settings
from privacyfox.errors import HelperError
from privacyfox.helper.daemon import (
    HelperServer,
    _remove_stale_session_dirs,
    _restore_stale_ip_forward,
    _sidecar_sha256,
    _validate_environment,
)
from privacyfox.util import sha256_file


def settings_for(tmp_path: Path, *, firefox: Path | None = None) -> Settings:
    return Settings(
        profile_dirs=(tmp_path / "profiles",),
        helper_path=tmp_path / "helper",
        firefox_path=firefox,
        runtime_dir=tmp_path / "run",
        verifier_xpi=tmp_path / "verifier.xpi",
        native_host_path=tmp_path / "native-host",
        require_verification=False,
    )


def test_validate_environment_filters_unknown_keys() -> None:
    runtime = str(Path('/run/user/1000')) if sys.platform != 'win32' else str(Path('C:/run/user/1000'))
    xauth = str(Path('/home/user/.Xauthority')) if sys.platform != 'win32' else str(Path('C:/home/user/.Xauthority'))
    result = _validate_environment(
        {
            "DISPLAY": ":0",
            "WAYLAND_DISPLAY": "wayland-0",
            "XDG_RUNTIME_DIR": runtime,
            "XAUTHORITY": xauth,
            "LD_PRELOAD": "/tmp/evil.so",
        }
    )
    assert "LD_PRELOAD" not in result
    assert result["DISPLAY"] == ":0"


def test_validate_environment_rejects_relative_paths() -> None:
    with pytest.raises(HelperError):
        _validate_environment({"XDG_RUNTIME_DIR": "relative"})


def test_validate_environment_rejects_newlines() -> None:
    with pytest.raises(HelperError):
        _validate_environment({"DISPLAY": ":0\nEVIL=1"})


def test_validate_environment_rejects_non_mapping() -> None:
    with pytest.raises(HelperError):
        _validate_environment(["DISPLAY"])


def test_sidecar_digest(tmp_path: Path) -> None:
    xpi = tmp_path / "verifier.xpi"
    xpi.write_bytes(b"x")
    digest = sha256_file(xpi)
    sidecar = Path(str(xpi) + ".sha256")
    sidecar.write_text(f"{digest}  verifier.xpi\n")
    assert _sidecar_sha256(xpi) == digest


def test_sidecar_digest_rejects_garbage(tmp_path: Path) -> None:
    xpi = tmp_path / "verifier.xpi"
    xpi.write_bytes(b"x")
    Path(str(xpi) + ".sha256").write_text("not-a-digest\n")
    with pytest.raises(HelperError):
        _sidecar_sha256(xpi)


def test_restore_stale_ip_forward(tmp_path: Path) -> None:
    runner = FakeRunner()
    state = tmp_path / "ip_forward.previous"
    state.write_text("0\n")
    _restore_stale_ip_forward(tmp_path, runner)
    assert ("sysctl", "-q", "-w", "net.ipv4.ip_forward=0") in runner.commands
    assert not state.exists()


def test_remove_stale_session_dirs(tmp_path: Path) -> None:
    runner = FakeRunner()
    (tmp_path / "0123abcd").mkdir()
    (tmp_path / "keep").mkdir()
    _remove_stale_session_dirs(tmp_path, runner)
    assert not (tmp_path / "0123abcd").exists()
    assert (tmp_path / "keep").exists()
    assert ("umount", "-l", str(tmp_path / "0123abcd")) in runner.commands


@pytest.mark.skipif(sys.platform == 'win32', reason='Linux helper daemon uses POSIX uid/fcntl semantics')
def test_helper_ping_and_status(tmp_path: Path) -> None:
    stdout = io.StringIO()
    server = HelperServer(
        settings_for(tmp_path),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        stdin=io.StringIO(),
        stdout=stdout,
    )
    server._handle_line('{"id":1,"command":"ping"}')
    server._handle_line('{"id":2,"command":"status"}')
    lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert lines[0]["ok"] is True
    assert lines[0]["result"]["pong"] is True
    assert lines[1]["result"]["state"] == "idle"


@pytest.mark.skipif(sys.platform == 'win32', reason='Linux helper daemon uses POSIX uid/fcntl semantics')
def test_helper_unknown_command(tmp_path: Path) -> None:
    stdout = io.StringIO()
    server = HelperServer(
        settings_for(tmp_path),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        stdin=io.StringIO(),
        stdout=stdout,
    )
    server._handle_line('{"id":1,"command":"nonsense"}')
    response = json.loads(stdout.getvalue())
    assert response["ok"] is False
    assert "unknown command" in response["error"]


@pytest.mark.skipif(sys.platform == 'win32', reason='Linux helper daemon uses POSIX uid/fcntl semantics')
def test_helper_start_without_firefox_fails(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    xpi = make_xpi(tmp_path / "vpn.xpi", addon_id="test@example.invalid")
    payload = {
        "slug": "test",
        "name": "Test VPN",
        "addon_id": "test@example.invalid",
        "description": "",
        "homepage": "",
        "xpi": str(xpi),
        "xpi_sha256": sha256_file(xpi),
        "requires_account": False,
        "auto_start": True,
        "endpoints": [{"host": "proxy.example.invalid", "ips": ["203.0.113.10"]}],
    }
    (profiles / "test.yaml").write_text(yaml.safe_dump(payload), encoding="utf-8")

    stdout = io.StringIO()
    server = HelperServer(
        settings_for(tmp_path),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        stdin=io.StringIO(),
        stdout=stdout,
    )
    server._handle_line('{"id":1,"command":"start","profile":"test"}')
    response = json.loads(stdout.getvalue())
    assert response["ok"] is False
    assert "Firefox" in response["error"]
