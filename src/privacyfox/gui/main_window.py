"""The privacyFox main window."""

from __future__ import annotations

import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from privacyfox import VERSION
from privacyfox.config import ProfileCatalog, Settings
from privacyfox.core.doctor import DoctorReport, run_checks
from privacyfox.core.profile import FINGERPRINT_PERSONAS
from privacyfox.gui import theme
from privacyfox.gui.bridge import HelperBridge
from privacyfox.gui.widgets import Card, Field, LogView, ProfileRow, StatusPill
from privacyfox.helper.client import display_environment
from privacyfox.models import (
    ExtensionProfile,
    SessionState,
    StatusSnapshot,
    Tone,
    VerificationResult,
)

_STATE_LABELS: dict[SessionState, str] = {
    SessionState.IDLE: "Idle",
    SessionState.PREPARING: "Preparing",
    SessionState.CONNECTING: "Connecting",
    SessionState.VERIFYING: "Verifying",
    SessionState.PROTECTED: "Protected",
    SessionState.STOPPING: "Stopping",
    SessionState.ERROR: "Blocked",
}

_BUSY_STATES = {
    SessionState.PREPARING,
    SessionState.CONNECTING,
    SessionState.VERIFYING,
    SessionState.STOPPING,
}


def _logo_path() -> Path | None:
    candidates: list[Path] = []
    override = os.environ.get("PRIVACYFOX_LOGO")
    if override:
        candidates.append(Path(override).expanduser())
    here = Path(__file__).resolve()
    candidates.append(here.parent.parent / "data" / "logo.svg")
    candidates.append(here.parents[3] / "logo.svg")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


class MainWindow(QMainWindow):
    def __init__(
        self,
        settings: Settings,
        bridge: HelperBridge,
        catalog: ProfileCatalog,
        *,
        require_verification: bool = True,
    ) -> None:
        super().__init__()
        self.settings = settings
        self.bridge = bridge
        self.catalog = catalog
        self._require_verification = require_verification
        self._profiles: dict[str, ExtensionProfile] = {
            profile.slug: profile for profile in catalog.all()
        }
        self._last_status: StatusSnapshot | None = None
        self._last_verification: VerificationResult | None = None
        self._pending_fingerprint_restart = False

        self.setWindowTitle("privacyFox")
        self.resize(920, 620)
        self.setMinimumSize(760, 520)

        self._build_ui()
        self._populate_profiles()
        self._connect_bridge()

        self._uptime_timer = QTimer(self)
        self._uptime_timer.setInterval(1000)
        self._uptime_timer.timeout.connect(self._update_uptime)
        self._uptime_timer.start()

        self._log("privacyFox is ready. The kill switch closes before Firefox starts.")
        if os.name == "nt":
            self._log(
                "Windows mode: app-scoped WFP enforcer (MVP). While the enforcer is active, Firefox app traffic is default-blocked "
                "except pinned endpoints; DNS/IPv6 are blocked for that app. This is NOT Linux netns isolation and there is no "
                "exit-IP leak verification yet. If the enforcer exits unexpectedly, Firefox is terminated (fail-closed).",
                "warning",
            )
        elif self.settings.sandbox == "none":
            self._log(
                "WARNING: bubblewrap filesystem sandbox is disabled; the real home "
                "directory is not hidden from Firefox.",
                "warning",
            )
        elif shutil.which("bwrap") is None:
            self._log(
                "WARNING: bwrap was not found; sessions will fail closed until it "
                "is installed.",
                "warning",
            )
        if not require_verification:
            self._log("Verification is disabled; this session is not leak-tested.", "warning")

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        central = QWidget(self)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_header())

        body = QWidget(central)
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(12, 10, 12, 10)
        body_layout.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Horizontal, body)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_left_column())
        splitter.addWidget(self._build_right_column())
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([290, 600])
        body_layout.addWidget(splitter, 1)
        root.addWidget(body, 1)
        root.addWidget(self._build_footer())

        self.setCentralWidget(central)

    def _build_header(self) -> QWidget:
        header = QWidget(self)
        header.setObjectName("Header")
        header.setFixedHeight(56)
        layout = QHBoxLayout(header)
        layout.setContentsMargins(14, 8, 14, 8)
        layout.setSpacing(10)

        logo_path = _logo_path()
        if logo_path is not None:
            pixmap = QPixmap(str(logo_path))
            if not pixmap.isNull():
                mark = QLabel(header)
                mark.setPixmap(
                    pixmap.scaled(
                        32,
                        32,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
                layout.addWidget(mark)

        titles = QVBoxLayout()
        titles.setSpacing(0)
        title = QLabel("privacyFox", header)
        title.setObjectName("Title")
        subtitle = QLabel(
            "Firefox in a fail-closed network namespace", header
        )
        subtitle.setObjectName("Subtitle")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        layout.addLayout(titles)
        layout.addStretch(1)

        self.status_pill = StatusPill(header)
        layout.addWidget(self.status_pill)
        return header

    def _build_left_column(self) -> QWidget:
        column = QWidget(self)
        layout = QVBoxLayout(column)
        layout.setContentsMargins(0, 0, 8, 0)
        layout.setSpacing(8)

        profile_card = Card("Extension profile", column)
        self.profile_list = QListWidget(profile_card)
        self.profile_list.setSpacing(0)
        self.profile_list.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        profile_card.add(self.profile_list)
        layout.addWidget(profile_card, 1)

        controls = QWidget(column)
        controls_layout = QVBoxLayout(controls)
        controls_layout.setContentsMargins(0, 0, 0, 0)
        controls_layout.setSpacing(6)

        persona_label = QLabel("Fingerprint persona", controls)
        persona_label.setStyleSheet(f"color: {theme.TEXT_MUTED}; font-size: 11px;")
        controls_layout.addWidget(persona_label)
        self.persona_combo = QComboBox(controls)
        self.persona_combo.addItem("Random (Firefox)", "random")
        for key, persona in FINGERPRINT_PERSONAS.items():
            self.persona_combo.addItem(persona.label, key)
        self.persona_combo.setToolTip(
            "Choose a spoofed browser/OS persona. Firefox personas are most coherent; "
            "other browser UAs may have detectable engine mismatches."
        )
        controls_layout.addWidget(self.persona_combo)

        self.start_button = QPushButton("Start protected session", controls)
        self.start_button.setObjectName("Primary")
        self.start_button.setMinimumHeight(36)
        self.start_button.clicked.connect(self._on_start)

        row = QHBoxLayout()
        row.setSpacing(6)
        self.stop_button = QPushButton("Stop", controls)
        self.stop_button.setMinimumHeight(32)
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self._on_stop)
        self.leak_button = QPushButton("Leak test", controls)
        self.leak_button.setMinimumHeight(32)
        self.leak_button.setEnabled(False)
        self.leak_button.clicked.connect(self._on_leak_test)
        self.fingerprint_button = QPushButton("New fingerprint", controls)
        self.fingerprint_button.setMinimumHeight(32)
        self.fingerprint_button.setEnabled(False)
        self.fingerprint_button.setToolTip("Restart session with a fresh spoofed fingerprint identity.")
        self.fingerprint_button.clicked.connect(self._on_new_fingerprint)
        row.addWidget(self.stop_button, 1)
        row.addWidget(self.leak_button, 1)
        row.addWidget(self.fingerprint_button, 1)

        controls_layout.addWidget(self.start_button)
        controls_layout.addLayout(row)
        layout.addWidget(controls)
        return column

    def _build_right_column(self) -> QWidget:
        column = QWidget(self)
        layout = QVBoxLayout(column)
        layout.setContentsMargins(8, 0, 0, 0)
        layout.setSpacing(8)

        status_card = Card("Session", column)
        self.message_label = QLabel("Ready to start.", status_card)
        self.message_label.setWordWrap(True)
        self.message_label.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px;")
        status_card.add(self.message_label)

        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        self.real_field = Field("Origin IP", "—", status_card, secret=True)
        self.exit_field = Field("Exit IP", "—", status_card)
        self.profile_field = Field("Profile", "—", status_card)
        self.uptime_field = Field("Uptime", "—", status_card)
        grid.addWidget(self.real_field, 0, 0)
        grid.addWidget(self.exit_field, 0, 1)
        grid.addWidget(self.profile_field, 1, 0)
        grid.addWidget(self.uptime_field, 1, 1)
        status_card.add_layout(grid)

        self.verification_label = QLabel("No verification yet.", status_card)
        self.verification_label.setWordWrap(True)
        self.verification_label.setStyleSheet(
            f"color: {theme.TEXT_MUTED}; font-size: 12px;"
        )
        status_card.add(self.verification_label)
        layout.addWidget(status_card)

        diagnostics = Card("Diagnostics", column)
        self.log_view = LogView(diagnostics)
        self.log_view.setMinimumHeight(120)
        diagnostics.add(self.log_view)

        buttons = QWidget(diagnostics)
        buttons_layout = QHBoxLayout(buttons)
        buttons_layout.setContentsMargins(0, 0, 0, 0)
        buttons_layout.setSpacing(8)
        self.doctor_button = QPushButton("Run doctor", buttons)
        self.doctor_button.clicked.connect(self._on_doctor)
        self.copy_button = QPushButton("Copy diagnostics", buttons)
        self.copy_button.clicked.connect(self._on_copy)
        buttons_layout.addWidget(self.doctor_button)
        buttons_layout.addWidget(self.copy_button)
        buttons_layout.addStretch(1)
        diagnostics.add(buttons)
        layout.addWidget(diagnostics, 1)
        return column

    def _build_footer(self) -> QWidget:
        footer = QWidget(self)
        footer.setFixedHeight(28)
        layout = QHBoxLayout(footer)
        layout.setContentsMargins(14, 0, 14, 6)
        version = QLabel(f"privacyFox {VERSION}", footer)
        version.setStyleSheet(f"color: {theme.TEXT_FAINT}; font-size: 11px;")
        repo = QLabel('<a href="https://github.com/nxaxa/privacyfox" style="color:#7aa2f7;">GitHub</a>', footer)
        repo.setOpenExternalLinks(True)
        repo.setStyleSheet(f"color: {theme.TEXT_FAINT}; font-size: 11px;")
        disk = QLabel("No disk traces · tmpfs session", footer)
        disk.setStyleSheet(f"color: {theme.TEXT_FAINT}; font-size: 11px;")
        layout.addWidget(version)
        layout.addSpacing(10)
        layout.addWidget(repo)
        layout.addStretch(1)
        layout.addWidget(disk)
        return footer

    def _populate_profiles(self) -> None:
        self.profile_list.clear()
        for profile in self.catalog.all():
            item = QListWidgetItem(self.profile_list)
            item.setData(Qt.ItemDataRole.UserRole, profile.slug)
            item.setSizeHint(QSize(0, 52))
            row = ProfileRow(profile.name, profile.description, self.profile_list)
            self.profile_list.setItemWidget(item, row)
            item.setToolTip(
                f"{profile.name}\n{profile.addon_id}\n"
                + (profile.homepage or "")
                + ("\n" + profile.notes if profile.notes else "")
            )
        if self.profile_list.count() > 0:
            self.profile_list.setCurrentRow(0)
        else:
            self._log(
                "No extension profiles found. Add a YAML profile to "
                "/etc/privacyfox/extensions.",
                "warning",
            )
            self.start_button.setEnabled(False)

    def _connect_bridge(self) -> None:
        self.bridge.status_changed.connect(self._on_status)
        self.bridge.verification_ready.connect(self._on_verification)
        self.bridge.log_message.connect(self._log)
        self.bridge.helper_failed.connect(self._on_helper_failed)
        self.bridge.helper_exited.connect(self._on_helper_exited)
        self.bridge.error.connect(self._on_error)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _selected_profile(self) -> ExtensionProfile | None:
        item = self.profile_list.currentItem()
        if item is None:
            return None
        slug = item.data(Qt.ItemDataRole.UserRole)
        return self._profiles.get(slug) if isinstance(slug, str) else None

    def _on_start(self) -> None:
        profile = self._selected_profile()
        if profile is None:
            QMessageBox.warning(self, "No profile", "Select an extension profile first.")
            return
        if os.name == "nt":
            self._log(f"Requesting Windows session for {profile.name} (NOT network-enforced until WFP service is active).")
        else:
            self._log(f"Requesting a protected session for {profile.name}.")
        self.start_button.setEnabled(False)
        self._set_local_status(
            SessionState.PREPARING, "Waiting for the privileged helper…"
        )
        persona = self.persona_combo.currentData()
        self.bridge.start_session(
            profile.slug,
            display_environment(),
            require_verification=self._require_verification,
            fingerprint_persona=str(persona) if persona else "random",
        )

    def _on_stop(self) -> None:
        self._log("Stopping the session and closing the kill switch.")
        self.stop_button.setEnabled(False)
        self.bridge.stop_session()

    def _on_leak_test(self) -> None:
        self._log("Comparing the host address with the tunneled exit address.")
        self.leak_button.setEnabled(False)
        self.bridge.leak_test()

    def _on_new_fingerprint(self) -> None:
        if self._last_status is None or self._last_status.state is not SessionState.PROTECTED:
            return
        self._pending_fingerprint_restart = True
        self._log("Restarting session for a new fingerprint identity.")
        self.fingerprint_button.setEnabled(False)
        self.stop_button.setEnabled(False)
        self.bridge.stop_session()

    def _on_doctor(self) -> None:
        report = run_checks(self.settings)
        self._show_doctor(report)

    def _on_copy(self) -> None:
        report = run_checks(self.settings)
        text = (
            f"privacyFox {VERSION}\n"
            f"settings: {self.settings}\n\n"
            f"{report.render()}\n\n--- diagnostics ---\n{self.log_view.toPlainText()}\n"
        )
        clipboard = QApplication.clipboard()
        if clipboard is None:
            self._log("Clipboard is unavailable; diagnostics were not copied.", "warning")
            return
        clipboard.setText(text)
        self._log("Diagnostics copied to the clipboard.")

    # ------------------------------------------------------------------
    # Bridge events
    # ------------------------------------------------------------------

    def _on_status(self, snapshot: StatusSnapshot) -> None:
        self._last_status = snapshot
        self.status_pill.set_status(_STATE_LABELS[snapshot.state], snapshot.tone)
        self.message_label.setText(snapshot.message)
        self.real_field.set_value(snapshot.real_ip or "—", mono=True)
        self.exit_field.set_value(snapshot.exit_ip or "—", mono=True)
        if snapshot.profile_name:
            self.profile_field.set_value(snapshot.profile_name)
        if snapshot.verification is not None:
            self._apply_verification(snapshot.verification)

        busy = snapshot.state in _BUSY_STATES
        can_start = snapshot.state in (SessionState.IDLE, SessionState.ERROR)
        if self._pending_fingerprint_restart and snapshot.state in (SessionState.IDLE, SessionState.ERROR):
            self._pending_fingerprint_restart = False
            profile = self._selected_profile()
            if profile is not None:
                self._log(f"Starting fresh session for {profile.name} with a new fingerprint.")
                self._set_local_status(SessionState.PREPARING, "Restarting for new fingerprint…")
                persona = self.persona_combo.currentData()
                self.bridge.start_session(
                    profile.slug,
                    display_environment(),
                    require_verification=self._require_verification,
                    fingerprint_persona=str(persona) if persona else "random",
                )
                return
        self.start_button.setEnabled(can_start and self.profile_list.count() > 0)
        self.stop_button.setEnabled(busy or snapshot.state is SessionState.PROTECTED)
        self.fingerprint_button.setEnabled(snapshot.state is SessionState.PROTECTED)
        verifier_ready = self._require_verification or self.settings.verifier_xpi.is_file()
        inspector_available = bool(
            snapshot.profile_slug and self._profiles.get(snapshot.profile_slug)
        )
        can_leak_test = snapshot.state is SessionState.PROTECTED and (
            verifier_ready or inspector_available
        )
        self.leak_button.setEnabled(can_leak_test)
        if snapshot.state is SessionState.PROTECTED and not can_leak_test:
            self.leak_button.setToolTip(
                "Install/build the verifier XPI to run leak tests (see scripts/build-verifier.sh)."
            )
        else:
            self.leak_button.setToolTip("")
        self.profile_list.setEnabled(can_start)
        self.persona_combo.setEnabled(can_start)
        if snapshot.state is SessionState.PROTECTED:
            self._log(f"Session protected via {snapshot.exit_ip or 'unknown exit'}.")
        elif snapshot.state is SessionState.ERROR:
            self._log(f"Session blocked: {snapshot.message}", "error")

    def _on_verification(self, result: VerificationResult) -> None:
        self._apply_verification(result)
        if result.tunneled:
            self._log(
                f"Leak test passed: {result.real_ip} → {result.exit_ip}.", "info"
            )
        else:
            if self._require_verification:
                self._log(f"Leak test failed: {result.detail}", "error")
            else:
                self._log(f"Leak test unavailable (dev): {result.detail}", "warning")

    def _apply_verification(self, result: VerificationResult) -> None:
        self._last_verification = result
        if result.tunneled:
            self.verification_label.setStyleSheet(
                f"color: {theme.TONE_COLORS[Tone.SUCCESS]}; font-size: 12px;"
            )
            self.verification_label.setText(
                f"Verified: real {result.real_ip} differs from exit {result.exit_ip}."
            )
        else:
            if result.detail == "verification disabled by configuration":
                self.verification_label.setStyleSheet(
                    f"color: {theme.TEXT_MUTED}; font-size: 12px;"
                )
                self.verification_label.setText(
                    "Leak verification disabled (dev mode)."
                )
            else:
                if self._require_verification:
                    self.verification_label.setStyleSheet(
                        f"color: {theme.TONE_COLORS[Tone.DANGER]}; font-size: 12px;"
                    )
                    self.verification_label.setText(
                        f"Not verified: {result.detail or 'no tunnel detected'}."
                    )
                else:
                    self.verification_label.setStyleSheet(
                        f"color: {theme.TEXT_MUTED}; font-size: 12px;"
                    )
                    self.verification_label.setText(
                        f"Leak test unavailable (dev): {result.detail or 'no response'}."
                    )

    def _on_helper_failed(self, detail: str) -> None:
        self._log(f"Helper failed to start: {detail}", "error")
        self._set_local_status(SessionState.ERROR, "The privileged helper is unavailable.")
        QMessageBox.critical(
            self,
            "Helper unavailable",
            "privacyFox could not start its privileged helper.\n\n" + detail,
        )

    def _on_helper_exited(self, detail: str) -> None:
        self._log(f"Helper exited: {detail}", "warning")
        if self._last_status is not None and self._last_status.state is not SessionState.IDLE:
            self._set_local_status(
                SessionState.ERROR, "The privileged helper exited unexpectedly."
            )
            self.stop_button.setEnabled(False)
            self.leak_button.setEnabled(False)
            self.start_button.setEnabled(self.profile_list.count() > 0)

    def _on_error(self, message: str) -> None:
        self._log(f"Error: {message}", "error")
        QMessageBox.critical(self, "privacyFox", message)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_local_status(self, state: SessionState, message: str) -> None:
        tone = Tone.DANGER if state is SessionState.ERROR else Tone.WARNING
        self.status_pill.set_status(_STATE_LABELS[state], tone)
        self.message_label.setText(message)

    def _update_uptime(self) -> None:
        status = self._last_status
        if status is None or status.started_at is None or status.state is SessionState.IDLE:
            self.uptime_field.set_value("—")
            return
        started = status.started_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        elapsed = max(0, int((datetime.now(UTC) - started).total_seconds()))
        hours, remainder = divmod(elapsed, 3600)
        minutes, seconds = divmod(remainder, 60)
        self.uptime_field.set_value(f"{hours:02d}:{minutes:02d}:{seconds:02d}")

    def _log(self, message: str, level: str = "info") -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        prefix = {"error": "ERR", "warning": "WRN", "info": "INF"}.get(level, "LOG")
        self.log_view.append_line(f"{stamp} {prefix} {message}")

    def _show_doctor(self, report: DoctorReport) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("privacyFox doctor")
        dialog.resize(680, 520)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        summary = QLabel(
            "All checks passed."
            if report.ok
            else f"{len(report.failures)} check(s) failed, "
            f"{len(report.warnings)} warning(s).",
            dialog,
        )
        summary.setStyleSheet(
            f"color: {theme.TONE_COLORS[Tone.SUCCESS] if report.ok else theme.TONE_COLORS[Tone.DANGER]};"
            " font-size: 14px; font-weight: 600;"
        )
        layout.addWidget(summary)

        text = QPlainTextEdit(dialog)
        text.setReadOnly(True)
        text.setPlainText(report.render())
        layout.addWidget(text, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, dialog)
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()

    def closeEvent(self, event: object) -> None:  # noqa: N802 - Qt override
        self.bridge.shutdown()
        super().closeEvent(event)  # type: ignore[arg-type]
