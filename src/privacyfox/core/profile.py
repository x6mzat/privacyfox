"""The ephemeral Firefox profile on a private tmpfs.

Every session gets a fresh mount of ``tmpfs`` with ``noswap``.  The mount is
the only place Firefox can write: home, profile, cache, runtime, tmp and
downloads all live below it.  The helper writes the pinned configuration,
verifies both XPI archives, and then hands the directory to the unprivileged
user.  Teardown unmounts the tmpfs, which discards every byte.

The source files that must not be modified by the browser (``user.js``,
``policies.json``, the pinned hosts file and the XPI archives) are kept
root-owned and read-only.  The bind mounts in the browser's mount namespace
therefore present immutable inputs to a process that only has user
privileges.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import random
import shutil
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from privacyfox.constants import (
    INSPECTOR_ADDON_ID,
    INSPECTOR_XPI_FILENAME,
    NATIVE_HOST_NAME,
    SYSTEM_VERIFIER_HOST,
    TMPFS_OPTIONS,
    TMPFS_SIZE,
    UBLOCK_ADDON_ID,
    UBLOCK_XPI_FILENAME,
    VERIFIER_ADDON_ID,
    VERIFIER_XPI_FILENAME,
    VPN_XPI_FILENAME,
)
from privacyfox.core.command import CommandRunner
from privacyfox.core.dns import write_dns_files
from privacyfox.core.policies import build_policies, write_policies, write_user_js
from privacyfox.errors import ConfigError, ExtensionError, ProfileError
from privacyfox.extensions.loader import copy_verified_xpi
from privacyfox.models import ExtensionProfile, SessionPaths

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class FingerprintPersona:
    """One internally consistent set of browser-visible identity signals.

    These values are preferences and environment variables, not a new host
    identity.  See ``README.md`` for the limitations.
    """

    key: str
    label: str
    ua: str
    platform: str
    oscpu: str
    appversion: str
    timezone: str
    locale: str
    languages: str
    environment_locale: str
    environment_languages: str
    screen_width: int
    screen_height: int
    fonts: str


FINGERPRINT_PERSONAS: dict[str, FingerprintPersona] = {
    "firefox-linux": FingerprintPersona(
        key="firefox-linux",
        label="Firefox / Linux",
        ua="Mozilla/5.0 (X11; Linux x86_64; rv:160.0) Gecko/20100101 Firefox/160.0",
        platform="Linux x86_64",
        oscpu="Linux x86_64",
        appversion="5.0 (X11)",
        timezone="UTC",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="DejaVu Sans,DejaVu Serif,DejaVu Sans Mono,Liberation Sans,"
        "Liberation Serif,Liberation Mono,Noto Sans,Noto Serif,Noto Sans Mono",
    ),
    "firefox-windows": FingerprintPersona(
        key="firefox-windows",
        label="Firefox / Windows",
        ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
        platform="Win32",
        oscpu="Windows NT 10.0; Win64; x64",
        appversion="5.0 (Windows)",
        timezone="America/New_York",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="Arial,Times New Roman,Courier New,Segoe UI,Calibri,Cambria,Consolas",
    ),
    "firefox-macos": FingerprintPersona(
        key="firefox-macos",
        label="Firefox / macOS",
        ua="Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0",
        platform="MacIntel",
        oscpu="Intel Mac OS X 10.15",
        appversion="5.0 (Macintosh)",
        timezone="America/Los_Angeles",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1440,
        screen_height=900,
        fonts="Helvetica,Times,Courier,Menlo,Arial",
    ),
    "chrome-windows": FingerprintPersona(
        key="chrome-windows",
        label="Chrome / Windows",
        ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform="Win32",
        oscpu="Windows NT 10.0; Win64; x64",
        appversion="5.0 (Windows)",
        timezone="America/New_York",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="Arial,Times New Roman,Courier New,Segoe UI,Calibri,Cambria,Consolas",
    ),
    "chrome-macos": FingerprintPersona(
        key="chrome-macos",
        label="Chrome / macOS",
        ua="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform="MacIntel",
        oscpu="Intel Mac OS X 10.15",
        appversion="5.0 (Macintosh)",
        timezone="America/Los_Angeles",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1440,
        screen_height=900,
        fonts="Helvetica,Times,Courier,Menlo,Arial",
    ),
    "chrome-linux": FingerprintPersona(
        key="chrome-linux",
        label="Chrome / Linux",
        ua="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform="Linux x86_64",
        oscpu="Linux x86_64",
        appversion="5.0 (X11)",
        timezone="UTC",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="DejaVu Sans,DejaVu Serif,DejaVu Sans Mono,Liberation Sans,"
        "Liberation Serif,Liberation Mono,Noto Sans,Noto Serif,Noto Sans Mono",
    ),
    "edge-windows": FingerprintPersona(
        key="edge-windows",
        label="Edge / Windows",
        ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        platform="Win32",
        oscpu="Windows NT 10.0; Win64; x64",
        appversion="5.0 (Windows)",
        timezone="America/New_York",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="Arial,Times New Roman,Courier New,Segoe UI,Calibri,Cambria,Consolas",
    ),
    "safari-macos": FingerprintPersona(
        key="safari-macos",
        label="Safari / macOS",
        ua="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
        platform="MacIntel",
        oscpu="Intel Mac OS X 10.15",
        appversion="5.0 (Macintosh)",
        timezone="America/Los_Angeles",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1440,
        screen_height=900,
        fonts="Helvetica,Times,Courier,Menlo,Arial",
    ),
    "zen-linux": FingerprintPersona(
        key="zen-linux",
        label="Zen / Linux",
        ua="Mozilla/5.0 (X11; Linux x86_64; rv:160.0) Gecko/20100101 Firefox/160.0 Zen/1.0",
        platform="Linux x86_64",
        oscpu="Linux x86_64",
        appversion="5.0 (X11)",
        timezone="UTC",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="DejaVu Sans,DejaVu Serif,DejaVu Sans Mono,Liberation Sans,"
        "Liberation Serif,Liberation Mono,Noto Sans,Noto Serif,Noto Sans Mono",
    ),
    "zen-windows": FingerprintPersona(
        key="zen-windows",
        label="Zen / Windows",
        ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0 Zen/1.0",
        platform="Win32",
        oscpu="Windows NT 10.0; Win64; x64",
        appversion="5.0 (Windows)",
        timezone="America/New_York",
        locale="en-US",
        languages="en-US, en",
        environment_locale="en_US.UTF-8",
        environment_languages="en_US:en",
        screen_width=1920,
        screen_height=1080,
        fonts="Arial,Times New Roman,Courier New,Segoe UI,Calibri,Cambria,Consolas",
    ),
}

#: ``Random (Firefox)`` selects from real Firefox engines only.  Non-Firefox
#: personas are available explicitly because their engine mismatch is visible.
_RANDOM_PERSONA_KEYS: tuple[str, ...] = (
    "firefox-linux",
    "firefox-windows",
    "firefox-macos",
)


def select_persona(key: str, *, rng: random.Random | None = None) -> FingerprintPersona:
    """Return one persona.  ``random`` picks a Firefox persona deterministically
    from the supplied RNG so the caller can reuse the same object everywhere.
    """

    normalized = (key or "random").strip().lower()
    if normalized == "random":
        if rng is None:
            normalized = random.choice(_RANDOM_PERSONA_KEYS)
        else:
            normalized = rng.choice(_RANDOM_PERSONA_KEYS)
    try:
        return FINGERPRINT_PERSONAS[normalized]
    except KeyError as exc:
        valid = ", ".join(FINGERPRINT_PERSONAS)
        raise ConfigError(
            f"unknown fingerprint persona {key!r}; choose one of: random, {valid}"
        ) from exc


def persona_preferences(persona: FingerprintPersona) -> dict[str, Any]:
    """Return the ``user.js`` overrides that make a persona internally coherent."""

    return {
        "privacy.resistFingerprinting": False,
        "privacy.resistFingerprinting.letterboxing": False,
        "privacy.fingerprintingProtection": True,
        "privacy.fingerprintingProtection.pbmode": True,
        "webgl.disabled": True,
        "dom.webaudio.enabled": False,
        "network.http.referer.XOriginPolicy": 2,
        "network.http.referer.XOriginTrimmingPolicy": 2,
        "device.sensors.enabled": False,
        "general.useragent.override": persona.ua,
        "general.platform.override": persona.platform,
        "general.oscpu.override": persona.oscpu,
        "general.appversion.override": persona.appversion,
        "general.useragent.locale": persona.locale,
        "intl.accept_languages": persona.languages,
        "privacy.window.maxInnerWidth": persona.screen_width,
        "privacy.window.maxInnerHeight": persona.screen_height,
        "font.system.whitelist": persona.fonts,
    }


_PROTECTED_FILES = ("user.js", "policies.json")


@dataclass(slots=True)
class SessionProfile:
    """Prepare and destroy one ephemeral browser profile."""

    paths: SessionPaths
    profile: ExtensionProfile
    runner: CommandRunner
    uid: int
    gid: int
    verifier_xpi: Path | None = None
    verifier_sha256: str | None = None
    require_verifier: bool = True
    require_signature: bool = True
    native_host_path: Path = SYSTEM_VERIFIER_HOST
    fingerprint_persona: str = "random"
    persona: FingerprintPersona | None = None
    mounts_path: Path = Path("/proc/self/mountinfo")
    _mounted: bool = field(default=False, init=False)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def prepare(self, *, mount: bool = True) -> None:
        try:
            self.persona = self.persona or select_persona(self.fingerprint_persona)
            self._prepare_root(mount=mount)
            self._create_directories()
            self._install_extensions()
            self._write_configuration()
            self._set_ownership()
            self._verify()
        except Exception:
            try:
                self.cleanup()
            except Exception as cleanup_error:  # pragma: no cover - best effort
                _LOG.error("cleanup after profile failure also failed: %s", cleanup_error)
            raise

    def cleanup(self) -> None:
        if self._mounted or self.is_mounted(self.paths.root):
            self.unmount()
        if not self.paths.root.exists():
            return
        last_exc: OSError | None = None
        for attempt in range(3):
            try:
                _rmtree_force(self.paths.root)
                return
            except OSError as exc:
                last_exc = exc
                # Windows can keep profile files briefly locked after Firefox exits.
                if os.name == "nt" and attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                break
        if os.name == "nt" and self.paths.root.exists():
            # Best-effort cleanup on Windows preview; do not crash the session stop path.
            _LOG.warning("could not fully remove session directory %s: %s", self.paths.root, last_exc)
            return
        if last_exc is not None:
            raise ProfileError(f"cannot remove session directory: {last_exc}") from last_exc

    # ------------------------------------------------------------------
    # tmpfs
    # ------------------------------------------------------------------

    def _prepare_root(self, *, mount: bool) -> None:
        try:
            self.paths.root.mkdir(parents=True, exist_ok=True)
            os.chmod(self.paths.root, 0o700)
        except OSError as exc:
            raise ProfileError(f"cannot create session directory: {exc}") from exc
        if not mount:
            return
        result = self.runner.run(
            (
                "mount",
                "-t",
                "tmpfs",
                "-o",
                f"{TMPFS_OPTIONS},size={TMPFS_SIZE},mode=0700",
                "tmpfs",
                str(self.paths.root),
            ),
            check=False,
        )
        if not result.ok:
            raise ProfileError(f"cannot mount session tmpfs: {result.stderr.strip()}")
        self._mounted = True
        if not self.mount_has_noswap(self.paths.root):
            self.unmount()
            raise ProfileError(
                "session tmpfs is not mounted with noswap; refusing to run with "
                "swap enabled (kernel 6.5 or newer is required)"
            )

    def is_mounted(self, path: Path) -> bool:
        return any(mountpoint == path.resolve() for mountpoint, _ in self._mounts())

    def mount_has_noswap(self, path: Path) -> bool:
        target = path.resolve()
        for mountpoint, options in self._mounts():
            if mountpoint == target:
                return "noswap" in options.split(",")
        return False

    def _mounts(self) -> list[tuple[Path, str]]:
        try:
            lines = self.mounts_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        result: list[tuple[Path, str]] = []
        for line in lines:
            parts = line.split()
            if len(parts) < 6:
                continue
            mountpoint = _unescape_mount(parts[4])
            options = parts[5]
            if "-" in parts:
                sep = parts.index("-")
                if len(parts) > sep + 3:
                    super_options = parts[sep + 3]
                    if super_options:
                        options = f"{options},{super_options}"
            result.append((Path(mountpoint).resolve(), options))
        return result

    def unmount(self) -> None:
        result = self.runner.run(("umount", str(self.paths.root)), check=False)
        if not result.ok:
            result = self.runner.run(("umount", "-l", str(self.paths.root)), check=False)
        if not result.ok and self.is_mounted(self.paths.root):
            raise ProfileError(f"cannot unmount session tmpfs: {result.stderr.strip()}")
        self._mounted = False

    # ------------------------------------------------------------------
    # Files
    # ------------------------------------------------------------------

    def _create_directories(self) -> None:
        try:
            for directory in self.paths.directories():
                directory.mkdir(parents=True, exist_ok=True)
                os.chmod(directory, 0o700)
            (self.paths.root / "xpi").mkdir(parents=True, exist_ok=True)
            os.chmod(self.paths.root / "xpi", 0o755)
        except OSError as exc:
            raise ProfileError(f"cannot create profile directories: {exc}") from exc

    def _find_inspector_xpi(self) -> Path | None:
        if self.profile.xpi is None:
            return None
        parent = self.profile.xpi.parent
        candidates = sorted(parent.glob("privacyfox-inspector-*.xpi"), reverse=True)
        candidates.extend([parent / INSPECTOR_XPI_FILENAME])
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _find_ublock_xpi(self) -> Path | None:
        if self.profile.xpi is None:
            return None
        parent = self.profile.xpi.parent
        candidates = sorted(parent.glob("ublock-origin-*.xpi"), reverse=True)
        candidates.extend([parent / UBLOCK_XPI_FILENAME])
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _install_extensions(self) -> None:
        if self.profile.xpi is None:
            raise ExtensionError("profile does not name an XPI archive")
        copy_verified_xpi(
            self.profile.xpi,
            self.paths.root / "xpi" / VPN_XPI_FILENAME,
            expected_sha256=self.profile.xpi_sha256,
            expected_addon_id=self.profile.addon_id,
            require_signature=self.require_signature,
        )

        inspector_xpi = self._find_inspector_xpi()
        if inspector_xpi is not None:
            copy_verified_xpi(
                inspector_xpi,
                self.paths.root / "xpi" / INSPECTOR_XPI_FILENAME,
                expected_sha256=None,
                expected_addon_id=INSPECTOR_ADDON_ID,
                require_signature=False,
            )

        ublock_xpi = self._find_ublock_xpi()
        if ublock_xpi is not None:
            copy_verified_xpi(
                ublock_xpi,
                self.paths.root / "xpi" / UBLOCK_XPI_FILENAME,
                expected_sha256="c9186bcbb5ef542465187ce52aa7d76b5315e8a020c360e3e701f678ad47d776",
                expected_addon_id=UBLOCK_ADDON_ID,
                require_signature=False,
            )

        if self.verifier_xpi is None:
            if self.require_verifier:
                raise ExtensionError(
                    "verification is required but no verifier XPI is installed; "
                    "install /usr/share/privacyfox/xpi/verifier.xpi or run with "
                    "PRIVACYFOX_REQUIRE_VERIFICATION=0"
                )
            return
        if not self.verifier_xpi.is_file():
            raise ExtensionError(f"verifier XPI not found: {self.verifier_xpi}")
        copy_verified_xpi(
            self.verifier_xpi,
            self.paths.root / "xpi" / VERIFIER_XPI_FILENAME,
            expected_sha256=self.verifier_sha256,
            expected_addon_id=VERIFIER_ADDON_ID,
            require_signature=self.require_signature,
        )

    def _write_configuration(self) -> None:
        write_user_js(self.paths.profile / "user.js", self.profile)
        self._install_homepage()
        self._randomize_fingerprint()
        inspector_path = self.paths.root / "xpi" / INSPECTOR_XPI_FILENAME
        ublock_path = self.paths.root / "xpi" / UBLOCK_XPI_FILENAME
        payload = build_policies(
            self.profile,
            vpn_xpi_url=(self.paths.root / "xpi" / VPN_XPI_FILENAME).as_uri(),
            verifier_xpi_url=(
                (self.paths.root / "xpi" / VERIFIER_XPI_FILENAME).as_uri()
                if (self.paths.root / "xpi" / VERIFIER_XPI_FILENAME).exists()
                else None
            ),
            inspector_xpi_url=inspector_path.as_uri() if inspector_path.exists() else None,
            ublock_xpi_url=ublock_path.as_uri() if ublock_path.exists() else None,
        )
        write_policies(self.paths.policies / "policies.json", payload)
        write_dns_files(self.paths.hosts, self.paths.resolv_conf, self.profile.dns_map())
        has_verifier = (self.paths.root / "xpi" / VERIFIER_XPI_FILENAME).exists()
        has_inspector = (self.paths.root / "xpi" / INSPECTOR_XPI_FILENAME).exists()
        if has_verifier or has_inspector:
            self._write_native_manifest(include_inspector=has_inspector, include_verifier=has_verifier)

    def _install_homepage(self) -> None:
        data_dir = Path(__file__).resolve().parent.parent / "data"
        source = data_dir / "homepage.html"
        if not source.is_file():
            return
        destination = self.paths.profile / "homepage.html"
        destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        for logo_name in ("logo.svg", "logo.png"):
            for candidate in (
                data_dir / logo_name,
                Path(__file__).resolve().parents[3] / logo_name,
                Path("/usr/share/privacyfox") / logo_name,
            ):
                if candidate.is_file():
                    (self.paths.profile / logo_name).write_bytes(candidate.read_bytes())
                    break
        homepage_uri = destination.as_uri()
        user_js = self.paths.profile / "user.js"
        extra = (
            "\n// privacyFox homepage\n"
            f'user_pref("browser.startup.page", 1);\n'
            f'user_pref("browser.startup.homepage", "{homepage_uri}");\n'
            f'user_pref("browser.newtabpage.enabled", false);\n'
        )
        with user_js.open("a", encoding="utf-8") as fh:
            fh.write(extra)

    def _randomize_fingerprint(self) -> None:
        """Apply one persona to both ``user.js`` and the browser environment."""

        persona = self.persona or select_persona(self.fingerprint_persona)
        preferences = persona_preferences(persona)
        user_js = self.paths.profile / "user.js"
        lines = [f"\n// privacyFox fingerprint persona: {persona.label}\n"]
        for key in sorted(preferences):
            value = json.dumps(preferences[key])
            lines.append(f"user_pref({json.dumps(key)}, {value});\n")
        with user_js.open("a", encoding="utf-8") as fh:
            fh.writelines(lines)

        homepage = self.paths.profile / "homepage.html"
        if homepage.is_file():
            try:
                html = homepage.read_text(encoding="utf-8")
                note = (
                    f"Fingerprint persona: {persona.label}. Coherent UA, locale, language, "
                    "timezone, window size and font preferences are applied as best-effort "
                    "overrides. Use New fingerprint to restart with a fresh identity."
                )
                for old in [
                    "Fingerprint defense active (RFP + letterboxing + FPP). Websites see a common spoofed profile, not your real fingerprint. Use \"New fingerprint\" in the privacyFox helper to restart with a fresh session identity.",
                    "Spoofed consistent fingerprint active (RFP + letterboxing). Websites see a common fake profile, not your real fingerprint.",
                    "Coherent spoofed fingerprint active (per session). Use 'New fingerprint' in helper to restart with a new identity.",
                    f"Fingerprint persona: {persona.label}. Spoofed coherent UA/platform is active. "
                    "Use New fingerprint in helper to restart with a fresh session identity.",
                ]:
                    html = html.replace(old, note)
                if 'id="fp-reset"' not in html:
                    html = html.replace('<div class="note" id="fp-note">', '<div style="margin-top:12px"><button id="fp-reset">New fingerprint</button></div>\n      <div class="note" id="fp-note">', 1)
                homepage.write_text(html, encoding="utf-8")
            except OSError:
                pass

    def _resolve_native_host(self) -> Path | None:
        candidates = [
            self.native_host_path,
            Path(__file__).resolve().parents[3] / "verifier" / "native-host" / "privacyfox-verifier-host",
            Path("/usr/lib/privacyfox/privacyfox-verifier-host"),
        ]
        for candidate in candidates:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
        return None

    def _write_native_manifest(self, *, include_inspector: bool = False, include_verifier: bool = True) -> None:
        host = self._resolve_native_host()
        if host is None:
            return
        manifest_dir = self.paths.home / ".mozilla" / "native-messaging-hosts"
        manifest_dir.mkdir(parents=True, exist_ok=True)
        allowed: list[str] = []
        if include_verifier:
            allowed.append(VERIFIER_ADDON_ID)
        if include_inspector:
            allowed.append(INSPECTOR_ADDON_ID)
        payload = {
            "name": NATIVE_HOST_NAME,
            "description": "privacyFox verifier native host",
            "path": str(host),
            "type": "stdio",
            "allowed_extensions": allowed,
        }
        (manifest_dir / f"{NATIVE_HOST_NAME}.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _set_ownership(self) -> None:
        root = self.paths.root
        protected = {
            (self.paths.profile / "user.js").resolve(),
            (self.paths.policies / "policies.json").resolve(),
            self.paths.hosts.resolve(),
            self.paths.resolv_conf.resolve(),
        }
        xpi_dir = (root / "xpi").resolve()

        for current, directories, files in os.walk(root):
            current_path = Path(current)
            if current_path.resolve() == xpi_dir:
                directories[:] = []
                continue
            self._chown(current_path, 0o700)
            for name in files:
                path = current_path / name
                if path.resolve() in protected or path.resolve().parent == xpi_dir:
                    self._chown(path, 0o444, root_owned=True)
                else:
                    self._chown(path, 0o600)

        for path in (self.paths.profile / "user.js", self.paths.policies / "policies.json"):
            if path.exists():
                self._chown(path, 0o444, root_owned=True)
        for path in (self.paths.hosts, self.paths.resolv_conf):
            if path.exists():
                self._chown(path, 0o444, root_owned=True)
        for path in (root / "xpi" / VPN_XPI_FILENAME, root / "xpi" / VERIFIER_XPI_FILENAME):
            if path.exists():
                self._chown(path, 0o444, root_owned=True)

    def _chown(self, path: Path, mode: int, *, root_owned: bool = False) -> None:
        try:
            os.chmod(path, mode)
        except OSError as exc:
            geteuid = getattr(os, "geteuid", None)
            if geteuid is not None and geteuid() == 0:
                raise ProfileError(f"cannot chmod {path}: {exc}") from exc
        uid, gid = (0, 0) if root_owned else (self.uid, self.gid)
        geteuid = getattr(os, "geteuid", None)
        chown = getattr(os, "chown", None)
        if geteuid is None or chown is None:
            # Windows: ownership/ACL hardening is handled by the Windows backend.
            return
        if root_owned and geteuid() != 0:
            return
        try:
            chown(path, uid, gid)
        except PermissionError as exc:
            if geteuid() == 0:
                raise ProfileError(f"cannot chown {path}: {exc}") from exc

    def _verify(self) -> None:
        required = (
            self.paths.profile / "user.js",
            self.paths.policies / "policies.json",
            self.paths.hosts,
            self.paths.resolv_conf,
            self.paths.root / "xpi" / VPN_XPI_FILENAME,
        )
        for path in required:
            if not path.is_file():
                raise ProfileError(f"session profile is missing {path}")
        if (self.paths.root / "xpi" / VERIFIER_XPI_FILENAME).exists():
            if not self.native_host_path.is_file():
                raise ProfileError(f"verifier native host is missing: {self.native_host_path}")
            if not os.access(self.native_host_path, os.X_OK):
                raise ProfileError(
                    f"verifier native host is not executable: {self.native_host_path}"
                )
        if self._mounted and not self.mount_has_noswap(self.paths.root):
            raise ProfileError("session tmpfs lost its noswap option")


def _rmtree_force(path: Path) -> None:
    def onexc(func: Any, target: str, _exc: Exception) -> None:
        with contextlib.suppress(OSError):
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=onexc)
    else:
        shutil.rmtree(path, onerror=onexc)


def _unescape_mount(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )

