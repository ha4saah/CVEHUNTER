"""Assessment History view: inspect, filter, update findings, comment, delete, and export."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    confirm_dialog,
    make_mono_item,
    make_severity_table_item,
    show_info,
)


class HistoryView(QWidget):
    """Module 07: Persistent SQLite assessment session and finding lifecycle management."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        open_report_for_session: Callable[[int], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.open_report_for_session = open_report_for_session
        self.on_data_changed = on_data_changed
        self._sessions: list[dict] = []
        self._findings: list[dict] = []
        self._selected_session_id: int | None = None
        self._selected_finding_id: int | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "Assessment History",
            "Reopen past assessments, track remediation workflow, add analyst notes, and export reports.",
        )
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.refresh)
        self.btn_export = QPushButton("Export Selected Report")
        self.btn_export.setObjectName("PrimaryButton")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(lambda: self._selected_session_id and self.open_report_for_session(self._selected_session_id))
        self.btn_delete = QPushButton("Delete Session")
        self.btn_delete.setObjectName("DangerButton")
        self.btn_delete.setEnabled(False)
        self.btn_delete.clicked.connect(self._delete_session)
        hdr.actions_layout.addWidget(self.btn_refresh)
        hdr.actions_layout.addWidget(self.btn_export)
        hdr.actions_layout.addWidget(self.btn_delete)
        root.addWidget(hdr)

        fbar = QHBoxLayout()
        self.inp_q = QLineEdit()
        self.inp_q.setPlaceholderText("Filter assessments by name, target, OS, or notes…")
        self.inp_q.returnPressed.connect(self.refresh)
        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self.cmb_sev.currentTextChanged.connect(lambda _: self.refresh())
        btn_f = QPushButton("Filter")
        btn_f.clicked.connect(self.refresh)
        fbar.addWidget(self.inp_q, stretch=1)
        fbar.addWidget(self.cmb_sev)
        fbar.addWidget(btn_f)
        root.addLayout(fbar)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        sess_card = CardFrame("Saved Assessment Sessions")
        self.sess_tbl = QTableWidget(0, 5)
        self.sess_tbl.setHorizontalHeaderLabels(["ID", "Session Name", "Target", "Findings", "Created"])
        self.sess_tbl.setAlternatingRowColors(True)
        self.sess_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.sess_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.sess_tbl.verticalHeader().setVisible(False)
        self.sess_tbl.horizontalHeader().setStretchLastSection(True)
        self.sess_tbl.itemSelectionChanged.connect(self._on_session_selected)
        sess_card.body.addWidget(self.sess_tbl, stretch=1)
        splitter.addWidget(sess_card)

        right_card = CardFrame("Session Findings & Remediation Tracking")
        self.findings_tbl = QTableWidget(0, 6)
        self.findings_tbl.setHorizontalHeaderLabels(["CVE ID", "Severity", "CVSS", "Match", "Status", "Product"])
        self.findings_tbl.setAlternatingRowColors(True)
        self.findings_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.findings_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.findings_tbl.verticalHeader().setVisible(False)
        self.findings_tbl.horizontalHeader().setStretchLastSection(True)
        self.findings_tbl.itemSelectionChanged.connect(self._on_finding_selected)
        right_card.body.addWidget(self.findings_tbl, stretch=1)

        edit_row = QHBoxLayout()
        self.cmb_rem_status = QComboBox()
        self.cmb_rem_status.addItems(["open", "in_progress", "mitigated", "accepted_risk", "false_positive"])
        self.txt_fnote = QPlainTextEdit()
        self.txt_fnote.setPlaceholderText("Add or update analyst comment for selected finding…")
        self.txt_fnote.setMaximumHeight(64)
        self.btn_save_finding = QPushButton("Update Finding")
        self.btn_save_finding.setEnabled(False)
        self.btn_save_finding.clicked.connect(self._save_finding)
        edit_row.addWidget(QLabel("Remediation:"))
        edit_row.addWidget(self.cmb_rem_status)
        edit_row.addWidget(self.txt_fnote, stretch=1)
        edit_row.addWidget(self.btn_save_finding)
        right_card.body.addLayout(edit_row)

        splitter.addWidget(right_card)
        splitter.setSizes([430, 680])
        root.addWidget(splitter, stretch=1)

        self.refresh()

    def refresh(self) -> None:
        self._sessions = self.engine.history.list_sessions(
            query=self.inp_q.text().strip(),
            severity=self.cmb_sev.currentText(),
        )
        self.sess_tbl.setRowCount(len(self._sessions))
        for i, s in enumerate(self._sessions):
            id_item = QTableWidgetItem(str(s["id"]))
            id_item.setData(Qt.ItemDataRole.UserRole, s["id"])
            self.sess_tbl.setItem(i, 0, id_item)
            self.sess_tbl.setItem(i, 1, QTableWidgetItem(s["name"]))
            self.sess_tbl.setItem(i, 2, make_mono_item(s["target"]))
            self.sess_tbl.setItem(i, 3, QTableWidgetItem(str(s["finding_count"])))
            self.sess_tbl.setItem(i, 4, QTableWidgetItem(s["created_at"][:16].replace("T", " ")))
        self.sess_tbl.resizeColumnsToContents()
        self.sess_tbl.horizontalHeader().setStretchLastSection(True)

    def _on_session_selected(self) -> None:
        items = self.sess_tbl.selectedItems()
        if not items:
            self._selected_session_id = None
            self.btn_export.setEnabled(False)
            self.btn_delete.setEnabled(False)
            return
        sid = self.sess_tbl.item(items[0].row(), 0).data(Qt.ItemDataRole.UserRole)
        self._selected_session_id = int(sid)
        self.btn_export.setEnabled(True)
        self.btn_delete.setEnabled(True)
        detail = self.engine.history.get_session_detail(self._selected_session_id)
        self._findings = detail.get("findings", []) if detail else []
        self.findings_tbl.setRowCount(len(self._findings))
        for i, f in enumerate(self._findings):
            self.findings_tbl.setItem(i, 0, make_mono_item(f["cve_id"]))
            self.findings_tbl.setItem(i, 1, make_severity_table_item(f["severity"]))
            self.findings_tbl.setItem(i, 2, QTableWidgetItem(f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "—"))
            self.findings_tbl.setItem(i, 3, QTableWidgetItem(f["match_status"].replace("_", " ")))
            self.findings_tbl.setItem(i, 4, QTableWidgetItem(f["remediation_status"]))
            self.findings_tbl.setItem(i, 5, QTableWidgetItem(f"{f['product']} {f['installed_version']}"))
        self.findings_tbl.resizeColumnsToContents()
        self.findings_tbl.horizontalHeader().setStretchLastSection(True)
        self._selected_finding_id = None
        self.btn_save_finding.setEnabled(False)

    def _on_finding_selected(self) -> None:
        items = self.findings_tbl.selectedItems()
        if not items:
            return
        row = items[0].row()
        if row >= len(self._findings):
            return
        f = self._findings[row]
        self._selected_finding_id = int(f["id"])
        self.cmb_rem_status.setCurrentText(f["remediation_status"])
        self.txt_fnote.setPlainText(f.get("notes") or "")
        self.btn_save_finding.setEnabled(True)

    def _save_finding(self) -> None:
        if self._selected_finding_id is None:
            return
        self.engine.history.update_finding(
            finding_id=self._selected_finding_id,
            remediation_status=self.cmb_rem_status.currentText(),
            notes=self.txt_fnote.toPlainText().strip(),
        )
        self._on_session_selected()
        show_info(self, "Updated", "Finding remediation status and notes saved.")

    def _delete_session(self) -> None:
        if self._selected_session_id is None:
            return
        if not confirm_dialog(
            self,
            "Delete Assessment Session",
            f"Permanently delete assessment session #{self._selected_session_id} and its linked findings?",
        ):
            return
        self.engine.history.delete_session(self._selected_session_id)
        self._selected_session_id = None
        self.findings_tbl.setRowCount(0)
        self.refresh()
        self.on_data_changed()
