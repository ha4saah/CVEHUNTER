"""Application entry point for CVEHUNTER desktop GUI."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure package imports resolve even when launched directly as python app/main.py
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def launch_gui() -> int:
    """Initialize engine and launch the PySide6 desktop application."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

    from app.config import load_config
    from app.core.engine import CVEHunterEngine
    from app.logging_config import setup_logging
    from app.ui.main_window import MainWindow
    from app.ui.styles.theme import build_stylesheet

    cfg = load_config()
    cfg.ensure_directories()
    setup_logging(
        log_file=cfg.log_file,
        level=cfg.log_level,
        max_bytes=cfg.log_max_bytes,
        backup_count=cfg.log_backup_count,
        console=False,
    )

    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName("CVEHUNTER")
    app.setApplicationVersion(cfg.version)
    app.setOrganizationName("CVEHUNTER")

    font = QFont("Inter")
    if not font.exactMatch():
        font = QFont("Segoe UI" if os.name == "nt" else "DejaVu Sans")
    font.setPointSize(10)
    app.setFont(font)

    engine = CVEHunterEngine(cfg)
    theme_name = engine.get_setting("theme", cfg.theme) or cfg.theme
    app.setStyleSheet(build_stylesheet(theme_name))

    window = MainWindow(engine)
    window.show()

    exit_code = app.exec()
    engine.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(launch_gui())
