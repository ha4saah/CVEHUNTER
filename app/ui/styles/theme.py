"""CVEHUNTER design system palettes and QSS stylesheet generator."""

from __future__ import annotations

PALETTES: dict[str, dict[str, str]] = {
    "dark_navy": {
        "bg": "#0B0F17",
        "sidebar": "#0E131D",
        "topbar": "#0F1522",
        "surface": "#141B27",
        "surface_alt": "#1A2332",
        "surface_hover": "#1F2A3C",
        "border": "#243044",
        "border_strong": "#334155",
        "text": "#E5E9F0",
        "text_secondary": "#94A3B8",
        "text_muted": "#64748B",
        "accent": "#9F1239",
        "accent_hover": "#BE123C",
        "accent_soft": "#32101C",
        "accent_text": "#FB7185",
        "critical": "#EF4444",
        "critical_bg": "#2B1116",
        "high": "#F97316",
        "high_bg": "#2B1A10",
        "medium": "#EAB308",
        "medium_bg": "#28220D",
        "low": "#22C55E",
        "low_bg": "#0E2518",
        "safe": "#10B981",
        "info": "#64748B",
        "info_bg": "#1B2433",
        "selection": "#3A1322",
    },
    "slate_contrast": {
        "bg": "#090C12",
        "sidebar": "#0D111A",
        "topbar": "#111622",
        "surface": "#161C28",
        "surface_alt": "#1E2636",
        "surface_hover": "#252F42",
        "border": "#2E3B52",
        "border_strong": "#475569",
        "text": "#F1F5F9",
        "text_secondary": "#CBD5E1",
        "text_muted": "#7C8BA1",
        "accent": "#B91C1C",
        "accent_hover": "#DC2626",
        "accent_soft": "#361217",
        "accent_text": "#FCA5A5",
        "critical": "#F87171",
        "critical_bg": "#331215",
        "high": "#FB923C",
        "high_bg": "#331E10",
        "medium": "#FACC15",
        "medium_bg": "#2E270E",
        "low": "#4ADE80",
        "low_bg": "#0E2B19",
        "safe": "#34D399",
        "info": "#94A3B8",
        "info_bg": "#1E2636",
        "selection": "#3E151B",
    },
}


def get_palette(theme_name: str = "dark_navy") -> dict[str, str]:
    return PALETTES.get(theme_name, PALETTES["dark_navy"])


def severity_color(severity: str, theme_name: str = "dark_navy") -> tuple[str, str]:
    p = get_palette(theme_name)
    s = (severity or "UNKNOWN").upper()
    if s == "CRITICAL":
        return p["critical"], p["critical_bg"]
    if s == "HIGH":
        return p["high"], p["high_bg"]
    if s == "MEDIUM":
        return p["medium"], p["medium_bg"]
    if s == "LOW":
        return p["low"], p["low_bg"]
    if s in {"VERIFIED_SAFE", "NOT_VULNERABLE", "SAFE"}:
        return p["safe"], p["low_bg"]
    return p["info"], p["info_bg"]


def build_stylesheet(theme_name: str = "dark_navy") -> str:
    p = get_palette(theme_name)
    return f"""
QWidget {{
    background-color: {p['bg']};
    color: {p['text']};
    font-size: 13px;
}}

QMainWindow, QDialog {{
    background-color: {p['bg']};
}}

QLabel {{
    background: transparent;
}}

QLabel#MutedLabel {{
    color: {p['text_muted']};
    font-size: 12px;
}}

QLabel#SecondaryLabel {{
    color: {p['text_secondary']};
    font-size: 12px;
}}

QLabel#PageTitle {{
    font-size: 21px;
    font-weight: 700;
    color: {p['text']};
    letter-spacing: -0.2px;
}}

QLabel#PageSubtitle {{
    font-size: 12px;
    color: {p['text_secondary']};
}}

QLabel#CardTitle {{
    font-size: 12px;
    font-weight: 700;
    color: {p['text_secondary']};
    letter-spacing: 0.6px;
}}

/* Sidebar */
QFrame#Sidebar {{
    background-color: {p['sidebar']};
    border-right: 1px solid {p['border']};
}}

QPushButton#NavButton {{
    background-color: transparent;
    border: 1px solid transparent;
    border-left: 3px solid transparent;
    border-radius: 6px;
    color: {p['text_secondary']};
    text-align: left;
    padding: 9px 12px;
    font-size: 13px;
    font-weight: 500;
}}

QPushButton#NavButton:hover {{
    background-color: {p['surface']};
    color: {p['text']};
}}

QPushButton#NavButton:checked {{
    background-color: {p['accent_soft']};
    border-left: 3px solid {p['accent_hover']};
    color: #FFFFFF;
    font-weight: 600;
}}

/* Top Bar */
QFrame#TopBar {{
    background-color: {p['topbar']};
    border-bottom: 1px solid {p['border']};
}}

QFrame#Card {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 8px;
}}

QFrame#CardElevated {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 8px;
}}

QFrame#WarningBanner {{
    background-color: {p['accent_soft']};
    border: 1px solid {p['accent']};
    border-radius: 6px;
}}

/* Inputs */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateEdit {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    padding: 7px 10px;
    color: {p['text']};
    selection-background-color: {p['accent']};
}}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QDateEdit:focus {{
    border: 1px solid {p['accent_hover']};
}}

QLineEdit#GlobalSearch {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 16px;
    padding: 6px 14px;
    font-size: 12px;
}}

QLineEdit#GlobalSearch:focus {{
    border: 1px solid {p['accent_hover']};
}}

QComboBox::drop-down {{
    border: none;
    width: 24px;
}}

QComboBox QAbstractItemView {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border_strong']};
    color: {p['text']};
    selection-background-color: {p['accent']};
}}

/* Buttons */
QPushButton {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    color: {p['text']};
    padding: 7px 14px;
    font-weight: 500;
}}

QPushButton:hover {{
    background-color: {p['surface_hover']};
    border-color: {p['border_strong']};
}}

QPushButton:pressed {{
    background-color: {p['surface']};
}}

QPushButton:disabled {{
    color: {p['text_muted']};
    background-color: {p['surface']};
    border-color: {p['border']};
}}

QPushButton#PrimaryButton {{
    background-color: {p['accent']};
    border: 1px solid {p['accent_hover']};
    color: #FFFFFF;
    font-weight: 600;
}}

QPushButton#PrimaryButton:hover {{
    background-color: {p['accent_hover']};
}}

QPushButton#DangerButton {{
    background-color: {p['critical_bg']};
    border: 1px solid {p['critical']};
    color: #FCA5A5;
    font-weight: 600;
}}

QPushButton#DangerButton:hover {{
    background-color: #45141A;
}}

QPushButton#MetricChip {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 5px;
    color: {p['text_secondary']};
    padding: 5px 10px;
    font-size: 12px;
    font-weight: 600;
}}

QPushButton#MetricChip:hover {{
    border-color: {p['accent_text']};
    color: {p['text']};
}}

QPushButton#MetricChip:checked {{
    background-color: {p['accent']};
    border-color: {p['accent_hover']};
    color: #FFFFFF;
}}

QPushButton#TopPill {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 13px;
    padding: 4px 11px;
    font-size: 11px;
    color: {p['text_secondary']};
    font-weight: 600;
}}

QPushButton#TopPill:hover {{
    border-color: {p['border_strong']};
    color: {p['text']};
}}

/* Tables */
QTableWidget, QTableView {{
    background-color: {p['surface']};
    alternate-background-color: #111824;
    border: 1px solid {p['border']};
    border-radius: 6px;
    gridline-color: {p['border']};
    color: {p['text']};
    selection-background-color: {p['selection']};
    selection-color: #FFFFFF;
}}

QTableWidget::item {{
    padding: 5px 8px;
    border: none;
}}

QHeaderView::section {{
    background-color: {p['surface_alt']};
    color: {p['text_secondary']};
    border: none;
    border-bottom: 1px solid {p['border_strong']};
    border-right: 1px solid {p['border']};
    padding: 7px 8px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
}}

/* Tabs */
QTabWidget::pane {{
    border: 1px solid {p['border']};
    border-radius: 6px;
    background-color: {p['surface']};
    top: -1px;
}}

QTabBar::tab {{
    background-color: {p['sidebar']};
    color: {p['text_secondary']};
    border: 1px solid {p['border']};
    border-bottom: none;
    padding: 8px 16px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: 600;
    font-size: 12px;
}}

QTabBar::tab:selected {{
    background-color: {p['surface']};
    color: #FFFFFF;
    border-top: 2px solid {p['accent_hover']};
}}

/* Checkboxes */
QCheckBox {{
    background: transparent;
    spacing: 7px;
    color: {p['text']};
}}

QCheckBox::indicator {{
    width: 15px;
    height: 15px;
    border: 1px solid {p['border_strong']};
    border-radius: 3px;
    background-color: {p['surface_alt']};
}}

QCheckBox::indicator:checked {{
    background-color: {p['accent_hover']};
    border-color: {p['accent_hover']};
}}

/* Scrollbars */
QScrollArea {{
    border: none;
    background: transparent;
}}

QScrollBar:vertical {{
    background: {p['bg']};
    width: 9px;
    margin: 0;
}}

QScrollBar::handle:vertical {{
    background: {p['border_strong']};
    border-radius: 4px;
    min-height: 24px;
}}

QScrollBar::handle:vertical:hover {{
    background: #4B5E7A;
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    height: 0;
    width: 0;
}}

QScrollBar:horizontal {{
    background: {p['bg']};
    height: 9px;
}}

QScrollBar::handle:horizontal {{
    background: {p['border_strong']};
    border-radius: 4px;
    min-width: 24px;
}}

/* Progress Bar */
QProgressBar {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 4px;
    height: 8px;
    text-align: center;
    font-size: 10px;
}}

QProgressBar::chunk {{
    background-color: {p['accent_hover']};
    border-radius: 3px;
}}

/* Splitter */
QSplitter::handle {{
    background-color: {p['border']};
}}

/* GroupBox */
QGroupBox {{
    border: 1px solid {p['border']};
    border-radius: 6px;
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    font-weight: 600;
    color: {p['text_secondary']};
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    padding: 0 6px;
}}

QToolTip {{
    background-color: {p['surface_alt']};
    color: {p['text']};
    border: 1px solid {p['border_strong']};
    padding: 5px 8px;
    font-size: 12px;
}}
"""
