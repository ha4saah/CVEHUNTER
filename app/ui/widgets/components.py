"""Reusable UI components: KPI cards, severity badges, empty states, and section headers."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui.styles.theme import severity_color


class CardFrame(QFrame):
    """Consistent bordered dark surface card."""

    def __init__(self, title: str = "", elevated: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("CardElevated" if elevated else "Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(14, 12, 14, 12)
        self.body.setSpacing(8)
        if title:
            lbl = QLabel(title.upper())
            lbl.setObjectName("CardTitle")
            self.body.addWidget(lbl)


class StatCard(QFrame):
    """Compact KPI metric card driven strictly by live database values."""

    def __init__(
        self, title: str, value: str = "0", accent_color: str = "#E5E9F0", subtitle: str = "", parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(2)

        t = QLabel(title.upper())
        t.setObjectName("CardTitle")
        t.setStyleSheet("font-size: 10px; font-weight: 700; color: #94A3B8; letter-spacing: 0.4px;")
        self.val_lbl = QLabel(value)
        self.val_lbl.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {accent_color}; background: transparent;")
        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("MutedLabel")
        self.sub_lbl.setStyleSheet("font-size: 11px; color: #64748B;")

        lay.addWidget(t)
        lay.addWidget(self.val_lbl)
        if subtitle:
            lay.addWidget(self.sub_lbl)
        else:
            self.sub_lbl.hide()

        self._accent = accent_color
        self.setMinimumWidth(90)

    def set_value(self, value: str | int, subtitle: str | None = None) -> None:
        self.val_lbl.setText(str(value))
        if subtitle is not None:
            self.sub_lbl.setText(subtitle)
            self.sub_lbl.setVisible(bool(subtitle))


class SectionHeader(QWidget):
    """Top header strip inside each module view."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 4)
        col = QVBoxLayout()
        col.setSpacing(2)
        self.title_lbl = QLabel(title)
        self.title_lbl.setObjectName("PageTitle")
        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("PageSubtitle")
        col.addWidget(self.title_lbl)
        if subtitle:
            col.addWidget(self.sub_lbl)
        row.addLayout(col, stretch=1)
        self.actions_layout = QHBoxLayout()
        self.actions_layout.setSpacing(8)
        row.addLayout(self.actions_layout)


class EmptyStateWidget(QWidget):
    """Clean empty-state panel shown when real data has not been indexed yet."""

    def __init__(
        self,
        title: str,
        message: str,
        action_label: str = "",
        on_action=None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.setSpacing(8)

        t = QLabel(title)
        t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t.setStyleSheet("font-size: 14px; font-weight: 700; color: #CBD5E1;")
        m = QLabel(message)
        m.setAlignment(Qt.AlignmentFlag.AlignCenter)
        m.setWordWrap(True)
        m.setStyleSheet("font-size: 12px; color: #64748B; max-width: 420px;")
        lay.addWidget(t)
        lay.addWidget(m)

        if action_label and on_action is not None:
            btn = QPushButton(action_label)
            btn.setObjectName("PrimaryButton")
            btn.clicked.connect(on_action)
            lay.addWidget(btn, alignment=Qt.AlignmentFlag.AlignCenter)


class SeverityBadge(QLabel):
    def __init__(self, severity: str, text: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(text or severity.upper(), parent)
        self.set_severity(severity, text)

    def set_severity(self, severity: str, text: str | None = None) -> None:
        fg, bg = severity_color(severity)
        self.setText((text or severity or "UNKNOWN").upper())
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {fg}; "
            "border-radius: 4px; padding: 2px 8px; font-size: 10px; font-weight: 700;"
        )


def make_severity_table_item(severity: str, text: str | None = None) -> QTableWidgetItem:
    fg, bg = severity_color(severity)
    item = QTableWidgetItem((text or severity or "UNKNOWN").upper())
    from PySide6.QtGui import QBrush, QColor, QFont

    item.setForeground(QBrush(QColor(fg)))
    item.setBackground(QBrush(QColor(bg)))
    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
    f = QFont()
    f.setBold(True)
    f.setPointSize(9)
    item.setFont(f)
    return item


def make_mono_item(text: str) -> QTableWidgetItem:
    from PySide6.QtGui import QFont

    item = QTableWidgetItem(text)
    f = QFont("JetBrains Mono")
    if not f.exactMatch():
        f = QFont("Consolas")
    f.setPointSize(9)
    item.setFont(f)
    return item


def confirm_dialog(parent: QWidget, title: str, message: str) -> bool:
    resp = QMessageBox.question(
        parent,
        title,
        message,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    return resp == QMessageBox.StandardButton.Yes


def show_error(parent: QWidget, title: str, message: str) -> None:
    QMessageBox.critical(parent, title, message)


def show_info(parent: QWidget, title: str, message: str) -> None:
    QMessageBox.information(parent, title, message)
