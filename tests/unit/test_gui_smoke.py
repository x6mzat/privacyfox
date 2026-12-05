"""Offscreen smoke test for the PyQt6 window.

This test constructs the real :class:`MainWindow` and drives the signal
handlers that normally fire from the privileged helper.  It catches PyQt6 API
mistakes without needing a display server.  It is skipped when PyQt6 is not
installed.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    pytest.importorskip("PyQt6.QtWidgets")
except Exception as exc:  # pragma: no cover - environment-dependent
    pytest.skip(f"PyQt6 GUI not usable in this environment: {exc}", allow_module_level=True)

from PyQt6.QtWidgets import QApplication

from privacyfox.config import ProfileCatalog, Settings
from privacyfox.gui import theme
from privacyfox.gui.bridge import HelperBridge
from privacyfox.gui.main_window import MainWindow
from privacyfox.models import (
    Endpoint,
    ExtensionProfile,
    SessionState,
    StatusSnapshot,
    VerificationResult,
)


@pytest.fixture(scope="module")
def app() -> QApplication:
    instance = QApplication.instance()
    if instance is None:
        instance = QApplication(["privacyfox-tests"])
    instance.setStyle("Fusion")
    instance.setStyleSheet(theme.stylesheet())
    return instance


def build_window(tmp_path: Path, app: QApplication) -> tuple[MainWindow, HelperBridge]:
    profile = ExtensionProfile(
        slug="demo",
        name="Demo VPN",
        addon_id="demo@example.invalid",
        description="A demo profile",
        homepage="https://example.invalid/",
        xpi=None,
        xpi_sha256=None,
        requires_account=False,
        auto_start=True,
        endpoints=(Endpoint("proxy.example.invalid", ("203.0.113.10",), (443,)),),
        notes="demo",
    )
    settings = Settings(
        profile_dirs=(tmp_path,),
        helper_path=tmp_path / "helper",
        firefox_path=None,
        runtime_dir=tmp_path / "run",
        verifier_xpi=tmp_path / "verifier.xpi",
        native_host_path=tmp_path / "native-host",
        require_verification=True,
    )
    bridge = HelperBridge(settings, use_pkexec=False)
    window = MainWindow(
        settings,
        bridge,
        ProfileCatalog({"demo": profile}),
        require_verification=True,
    )
    return window, bridge


def test_window_builds_and_reflects_status(
    tmp_path: Path, app: QApplication
) -> None:
    window, bridge = build_window(tmp_path, app)
    try:
        assert window.profile_list.count() == 1
        assert window.start_button.isEnabled()
        assert not window.stop_button.isEnabled()
        assert not window.leak_button.isEnabled()

        window._on_status(
            StatusSnapshot(
                state=SessionState.PROTECTED,
                message="Protected",
                profile_slug="demo",
                profile_name="Demo VPN",
                real_ip="198.51.100.9",
                exit_ip="203.0.113.50",
                started_at=datetime.now(UTC),
            )
        )
        assert window.stop_button.isEnabled()
        assert window.leak_button.isEnabled()
        assert window.real_field._value.text() == "••••••••••"
        window.real_field._toggle_secret()
        assert window.real_field._value.text() == "198.51.100.9"
        assert window.exit_field._value.text() == "203.0.113.50"

        window._on_verification(
            VerificationResult(
                real_ip="198.51.100.9",
                exit_ip="203.0.113.50",
                tunneled=True,
                checked_at=datetime.now(UTC),
                detail="ok",
            )
        )
        assert "Verified" in window.verification_label.text()

        window._on_status(
            StatusSnapshot(
                state=SessionState.ERROR, message="Blocked", profile_slug="demo"
            )
        )
        assert window.start_button.isEnabled()
        assert not window.leak_button.isEnabled()

        window._update_uptime()
    finally:
        window.close()
        bridge.shutdown()
