"""Report Generator view exporting PDF, HTML, JSON, and CSV assessment reports."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.ui.widgets.components import CardFrame, SectionHeader, show_error, show_info


class ReportsView(QWidget):
    """Module 08: Executive security report export center."""

    def __init__(self, engine: CVEHunterEngine, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.engine = engine
        self._last_output: Path | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        hdr = SectionHeader(
            "Report Generator",
            "Generate executive-ready PDF, HTML, JSON, and CSV assessment reports strictly from stored evidence.",
        )
        btn_refresh = QPushButton("Reload Sessions")
        btn_refresh.clicked.connect(self.refresh)
        hdr.actions_layout.addWidget(btn_refresh)
        root.addWidget(hdr)

        card = CardFrame("Report Configuration")
        g = QGridLayout()
        g.setSpacing(10)

        self.cmb_session = QComboBox()
        self.cmb_format = QComboBox()
        self.cmb_format.addItems(["PDF", "HTML", "JSON", "CSV"])
        self.inp_title = QLineEdit()
        self.inp_title.setPlaceholderText("Auto-generated from assessment name if blank")
        self.inp_author = QLineEdit("Security Analyst")
        self.inp_org = QLineEdit()
        self.inp_org.setPlaceholderText("Optional organization / lab name")
        self.inp_scope = QPlainTextEdit()
        self.inp_scope.setPlaceholderText("Define targets, software components, and assessment boundaries…")
        self.inp_scope.setMaximumHeight(72)
        self.inp_methodology = QPlainTextEdit(
            "CPE 2.3 normalization, exact and range-based version comparison against NIST NVD / MITRE / CISA KEV metadata, "
            "and safe non-destructive verification checks. No exploitation payloads were executed."
        )
        self.inp_methodology.setMaximumHeight(72)
        self.inp_conclusion = QPlainTextEdit()
        self.inp_conclusion.setPlaceholderText("Optional custom assessment conclusion and remediation priority notes…")
        self.inp_conclusion.setMaximumHeight(80)

        g.addWidget(QLabel("Assessment Session"), 0, 0)
        g.addWidget(self.cmb_session, 0, 1)
        g.addWidget(QLabel("Export Format"), 0, 2)
        g.addWidget(self.cmb_format, 0, 3)
        g.addWidget(QLabel("Report Title"), 1, 0)
        g.addWidget(self.inp_title, 1, 1, 1, 3)
        g.addWidget(QLabel("Prepared By"), 2, 0)
        g.addWidget(self.inp_author, 2, 1)
        g.addWidget(QLabel("Organization"), 2, 2)
        g.addWidget(self.inp_org, 2, 3)
        g.addWidget(QLabel("Scope"), 3, 0)
        g.addWidget(self.inp_scope, 3, 1, 1, 3)
        g.addWidget(QLabel("Methodology"), 4, 0)
        g.addWidget(self.inp_methodology, 4, 1, 1, 3)
        g.addWidget(QLabel("Conclusion"), 5, 0)
        g.addWidget(self.inp_conclusion, 5, 1, 1, 3)
        card.body.addLayout(g)

        btn_row = QHBoxLayout()
        self.lbl_status = QLabel("Select a session and format to generate a report.")
        self.lbl_status.setObjectName("SecondaryLabel")
        self.btn_open = QPushButton("Open Last Report")
        self.btn_open.setEnabled(False)
        self.btn_open.clicked.connect(lambda: self._last_output and QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_output))))
        self.btn_gen = QPushButton("Generate && Export Report")
        self.btn_gen.setObjectName("PrimaryButton")
        self.btn_gen.clicked.connect(self._generate)
        btn_row.addWidget(self.lbl_status, stretch=1)
        btn_row.addWidget(self.btn_open)
        btn_row.addWidget(self.btn_gen)
        card.body.addLayout(btn_row)
        root.addWidget(card)
        root.addStretch()

        self.refresh()

    def refresh(self) -> None:
        current = self.cmb_session.currentData()
        self.cmb_session.clear()
        sessions = self.engine.history.list_sessions(limit=200)
        for s in sessions:
            self.cmb_session.addItem(
                f"#{s['id']} — {s['name']} ({s['target']}, {s['finding_count']} findings)",
                s["id"],
            )
        if current is not None:
            idx = self.cmb_session.findData(current)
            if idx >= 0:
                self.cmb_session.setCurrentIndex(idx)

    def select_session(self, session_id: int) -> None:
        self.refresh()
        idx = self.cmb_session.findData(session_id)
        if idx >= 0:
            self.cmb_session.setCurrentIndex(idx)

    def _generate(self) -> None:
        sid = self.cmb_session.currentData()
        if sid is None:
            show_error(self, "No Session", "Create and save an assessment session first.")
            return
        fmt = self.cmb_format.currentText().lower()
        default_name = f"cvehunter_report_{sid}.{fmt}"
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Save {fmt.upper()} Report",
            str(self.engine.config.exports_dir / default_name),
            f"{fmt.upper()} Files (*.{fmt})",
        )
        if not path:
            return
        metadata = {
            "title": self.inp_title.text().strip(),
            "author": self.inp_author.text().strip() or "Security Analyst",
            "organization": self.inp_org.text().strip(),
            "scope": self.inp_scope.toPlainText().strip(),
            "methodology": self.inp_methodology.toPlainText().strip(),
            "conclusion": self.inp_conclusion.toPlainText().strip(),
        }
        try:
            saved = self.engine.export_report(int(sid), path, fmt=fmt, metadata=metadata)
            self._last_output = saved
            self.btn_open.setEnabled(True)
            self.lbl_status.setText(f"Exported: {saved} ({saved.stat().st_size} bytes)")
            show_info(self, "Report Generated", f"Successfully exported {fmt.upper()} report to:\n{saved}")
        except Exception as exc:
            show_error(self, "Export Failed", str(exc))
