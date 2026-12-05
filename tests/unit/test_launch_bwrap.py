from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="bubblewrap sandbox is Linux-specific")

from privacyfox.browsers import firefox as firefox_launch
from privacyfox.core.profile import select_persona
from privacyfox.errors import DependencyError
from privacyfox.models import NetworkLayout, SessionPaths


def _paths(tmp_path: Path) -> SessionPaths:
    return SessionPaths.from_root(tmp_path / "run" / "privacyfox" / "1234abcd")


def _firefox(tmp_path: Path) -> Path:
    binary = tmp_path / "firefox"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    return binary


def _layout() -> NetworkLayout:
    return NetworkLayout.for_session("1234abcd", "eth0")


@pytest.fixture(autouse=True)
def _policy_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    policy = tmp_path / "policies"
    policy.mkdir()
    monkeypatch.setattr(firefox_launch, "_POLICY_TARGET", policy)


def test_build_spec_wraps_firefox_in_bwrap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(firefox_launch.shutil, "which", lambda _name: "/usr/bin/bwrap")
    home = tmp_path / "home" / "alice"
    home.mkdir(parents=True)
    xauth = home / ".Xauthority"
    xauth.write_text("auth", encoding="utf-8")
    paths = _paths(tmp_path)

    spec = firefox_launch.build_spec(
        layout=_layout(),
        paths=paths,
        firefox=_firefox(tmp_path),
        uid=1000,
        gid=1000,
        host_environment={"DISPLAY": ":0", "XAUTHORITY": str(xauth)},
        host_home=home,
        sandbox="bwrap",
    )

    assert spec.argv[0] == "/usr/bin/bwrap"
    assert str(home) in spec.argv
    assert str(paths.profile) in spec.argv
    assert spec.environment["XAUTHORITY"] != str(home / ".Xauthority")


def test_build_spec_honours_explicit_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(firefox_launch.shutil, "which", lambda _name: None)
    firefox = _firefox(tmp_path)
    caplog.set_level(logging.WARNING)

    spec = firefox_launch.build_spec(
        layout=_layout(),
        paths=_paths(tmp_path),
        firefox=firefox,
        uid=1000,
        gid=1000,
        host_environment={"DISPLAY": ":0"},
        sandbox="none",
    )

    assert spec.argv[0] == str(firefox)
    assert any("filesystem sandbox disabled" in record.message for record in caplog.records)


def test_build_spec_fails_closed_when_bwrap_is_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(firefox_launch.shutil, "which", lambda _name: None)

    with pytest.raises(DependencyError, match="bubblewrap"):
        firefox_launch.build_spec(
            layout=_layout(),
            paths=_paths(tmp_path),
            firefox=_firefox(tmp_path),
            uid=1000,
            gid=1000,
            host_environment={"DISPLAY": ":0"},
            sandbox="bwrap",
        )


def test_build_environment_uses_persona_timezone_and_locale(tmp_path: Path) -> None:
    persona = select_persona("firefox-windows")
    environment = firefox_launch.build_environment(
        {}, _paths(tmp_path), persona=persona
    )
    assert environment["TZ"] == "America/New_York"
    assert environment["LANG"] == persona.environment_locale
    assert environment["LC_ALL"] == persona.environment_locale
    assert environment["LANGUAGE"] == "en_US:en"


def test_build_spec_propagates_persona_to_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(firefox_launch.shutil, "which", lambda _name: "/usr/bin/bwrap")
    persona = select_persona("firefox-macos")
    spec = firefox_launch.build_spec(
        layout=_layout(),
        paths=_paths(tmp_path),
        firefox=_firefox(tmp_path),
        uid=1000,
        gid=1000,
        host_environment={"WAYLAND_DISPLAY": "wayland-0"},
        sandbox="bwrap",
        persona=persona,
    )
    assert spec.environment["TZ"] == "America/Los_Angeles"
    assert spec.environment["MOZ_ENABLE_WAYLAND"] == "1"
