"""Build the branded Windows release executables.

Run from anywhere with Python 3.11+ (PyQt6 and PyInstaller installed)::

    python windows/scripts/build_release_exes.py

Outputs:
    logo.ico                              multi-resolution icon from logo.svg
    windows/service-cs/PrivacyFoxWfpEnforcer.exe   C# WFP enforcer (with icon)
    dist/windows/privacyfox-gui.exe       PyInstaller one-file PyQt6 GUI
"""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[2]
LOGO_SVG = ROOT / "logo.svg"
LOGO_ICO = ROOT / "logo.ico"
ENFORCER_SRC = ROOT / "windows" / "service-cs" / "PrivacyFoxWfpEnforcer.cs"
ENFORCER_EXE = ENFORCER_SRC.with_suffix(".exe")
DIST_DIR = ROOT / "dist" / "windows"
GUI_EXE = DIST_DIR / "privacyfox-gui.exe"
CSC = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)


def make_icon() -> Path:
    """Rasterize logo.svg into a multi-resolution Windows ICO."""
    from PyQt6.QtCore import QBuffer, QByteArray, QIODevice
    from PyQt6.QtGui import QColor, QImage, QPainter
    from PyQt6.QtSvg import QSvgRenderer
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    del app  # keep the instance alive for Qt's image plugins
    renderer = QSvgRenderer(str(LOGO_SVG))
    if not renderer.isValid():
        raise RuntimeError(f"could not render {LOGO_SVG}")

    pngs: list[tuple[int, bytes]] = []
    for size in ICON_SIZES:
        image = QImage(size, size, QImage.Format.Format_ARGB32)
        image.fill(QColor(0, 0, 0, 0))
        painter = QPainter(image)
        renderer.render(painter)
        painter.end()
        payload = QByteArray()
        buffer = QBuffer(payload)
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        if not image.save(buffer, "PNG"):
            raise RuntimeError(f"could not encode {size}x{size} PNG")
        buffer.close()
        pngs.append((size, bytes(payload)))

    ico = bytearray(struct.pack("<HHH", 0, 1, len(pngs)))
    offset = 6 + 16 * len(pngs)
    for size, payload in pngs:
        dimension = 0 if size == 256 else size
        ico += struct.pack(
            "<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(payload), offset
        )
        offset += len(payload)
    for _, payload in pngs:
        ico += payload
    LOGO_ICO.write_bytes(ico)
    print(f"icon: {LOGO_ICO} ({len(ico)} bytes)")
    return LOGO_ICO


def build_enforcer() -> Path:
    """Compile the C# WFP enforcer with the branded icon embedded."""
    if not CSC.is_file():
        raise RuntimeError(f"csc.exe not found at {CSC}")
    if not LOGO_ICO.is_file():
        make_icon()
    subprocess.run(
        [
            str(CSC),
            "/nologo",
            "/target:exe",
            f"/win32icon:{LOGO_ICO}",
            f"/out:{ENFORCER_EXE}",
            str(ENFORCER_SRC),
        ],
        cwd=ROOT,
        check=True,
    )
    print(f"enforcer: {ENFORCER_EXE} ({ENFORCER_EXE.stat().st_size} bytes)")
    return ENFORCER_EXE


def build_gui() -> Path:
    """Freeze the PyQt6 GUI (plus data and enforcer) into one executable."""
    if not ENFORCER_EXE.is_file():
        build_enforcer()
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="privacyfox-pyinstaller-") as work:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "PyInstaller",
                "--noconfirm",
                "--clean",
                "--onefile",
                "--windowed",
                "--name",
                "privacyfox-gui",
                "--icon",
                str(LOGO_ICO),
                "--paths",
                str(ROOT / "src"),
                "--add-data",
                f"{ROOT / 'src' / 'privacyfox' / 'data'};privacyfox/data",
                "--add-binary",
                f"{ENFORCER_EXE};.",
                "--hidden-import",
                "PyQt6.QtSvg",
                "--collect-submodules",
                "privacyfox",
                "--distpath",
                str(DIST_DIR),
                "--workpath",
                str(Path(work) / "build"),
                "--specpath",
                str(Path(work) / "spec"),
                str(ROOT / "src" / "privacyfox" / "gui" / "app.py"),
            ],
            cwd=ROOT,
            check=True,
        )
    print(f"gui: {GUI_EXE} ({GUI_EXE.stat().st_size} bytes)")
    return GUI_EXE


def main() -> int:
    make_icon()
    build_enforcer()
    build_gui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
