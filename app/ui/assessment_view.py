"""Software Version Assessment view with CPE normalization and 4-state range matching."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.core.schemas import SoftwareInventoryItem
from app.core.version_matcher import build_cpe23
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class AssessmentView(QWidget):
    """Module 03: CPE & version-range matching engine with full match explanations."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        open_report_for_session: Callable[[int], None],
        open_cve: Callable[[str], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.open_report_for_session = open_report_for_session
        self.open_cve = open_cve
        self.on_data_changed = on_data_changed
        self._inventory: list[SoftwareInventoryItem] = []
        self._last_session_id: int | None = None
        self._last_findings: list[dict] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "Software Version Assessment",
            "Normalize software inventories to CPE 2.3 and evaluate exact & range-based vulnerability exposure.",
        )
        self.btn_import = QPushButton("Import JSON/CSV")
        self.btn_import.clicked.connect(self._import_inventory)
        self.btn_report = QPushButton("Generate Report")
        self.btn_report.setEnabled(False)
        self.btn_report.clicked.connect(lambda: self._last_session_id and self.open_report_for_session(self._last_session_id))
        hdr.actions_layout.addWidget(self.btn_import)
        hdr.actions_layout.addWidget(self.btn_report)
        root.addWidget(hdr)

        # Input form
        form_card = CardFrame("Assessment Target & Software Entry")
        g = QGridLayout()
        g.setSpacing(8)
        self.inp_session = QLineEdit("Lab Assessment")
        self.inp_target = QLineEdit("localhost")
        self.inp_os = QLineEdit()
        self.inp_os.setPlaceholderText("e.g. Kali Linux 2024 / Debian 12")
        self.inp_vendor = QLineEdit()
        self.inp_vendor.setPlaceholderText("e.g. apache, openbsd, openssl")
        self.inp_product = QLineEdit()
        self.inp_product.setPlaceholderText("e.g. log4j, openssh, nginx")
        self.inp_version = QLineEdit()
        self.inp_version.setPlaceholderText("e.g. 2.14.1, 8.9p1, 1.1.1k")
        self.inp_cpe = QLineEdit()
        self.inp_cpe.setPlaceholderText("Optional explicit CPE 2.3 URI")
        self.lbl_cpe_preview = QLabel("CPE preview: —")
        self.lbl_cpe_preview.setObjectName("MutedLabel")

        for inp in (self.inp_vendor, self.inp_product, self.inp_version, self.inp_cpe):
            inp.textChanged.connect(self._update_cpe_preview)

        g.addWidget(QLabel("Session Name"), 0, 0)
        g.addWidget(self.inp_session, 0, 1)
        g.addWidget(QLabel("Target"), 0, 2)
        g.addWidget(self.inp_target, 0, 3)
        g.addWidget(QLabel("Operating System"), 0, 4)
        g.addWidget(self.inp_os, 0, 5)
        g.addWidget(QLabel("Vendor"), 1, 0)
        g.addWidget(self.inp_vendor, 1, 1)
        g.addWidget(QLabel("Product *"), 1, 2)
        g.addWidget(self.inp_product, 1, 3)
        g.addWidget(QLabel("Installed Version *"), 1, 4)
        g.addWidget(self.inp_version, 1, 5)
        g.addWidget(QLabel("Explicit CPE"), 2, 0)
        g.addWidget(self.inp_cpe, 2, 1, 1, 3)
        btn_add = QPushButton("Add to Inventory")
        btn_add.clicked.connect(self._add_item)
        btn_clear = QPushButton("Clear List")
        btn_clear.clicked.connect(self._clear_inventory)
        g.addWidget(btn_add, 2, 4)
        g.addWidget(btn_clear, 2, 5)
        form_card.body.addLayout(g)
        form_card.body.addWidget(self.lbl_cpe_preview)

        run_row = QHBoxLayout()
        self.chk_live = QCheckBox("Fetch matching CVEs from NIST NVD Live API")
        self.chk_not_aff = QCheckBox("Include 'Not Affected' evaluations")
        self.lbl_summary = QLabel("Queue items or run directly with fields above.")
        self.lbl_summary.setObjectName("SecondaryLabel")
        self.btn_run = QPushButton("Run Assessment")
        self.btn_run.setObjectName("PrimaryButton")
        self.btn_run.clicked.connect(self._run_assessment)
        run_row.addWidget(self.chk_live)
        run_row.addWidget(self.chk_not_aff)
        run_row.addStretch()
        run_row.addWidget(self.lbl_summary)
        run_row.addWidget(self.btn_run)
        form_card.body.addLayout(run_row)
        root.addWidget(form_card)

        # Inventory Queue
        self.inv_tbl = QTableWidget(0, 5)
        self.inv_tbl.setHorizontalHeaderLabels(["Vendor", "Product", "Version", "OS Context", "Normalized CPE"])
        self.inv_tbl.setMaximumHeight(110)
        self.inv_tbl.setAlternatingRowColors(True)
        self.inv_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.inv_tbl.verticalHeader().setVisible(False)
        self.inv_tbl.horizontalHeader().setStretchLastSection(True)
        root.addWidget(self.inv_tbl)

        # Results Splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.res_tbl = QTableWidget(0, 8)
        self.res_tbl.setHorizontalHeaderLabels(
            ["CVE ID", "Match Verdict", "Severity", "CVSS", "KEV", "Product", "Version", "Fixed Version"]
        )
        self.res_tbl.setAlternatingRowColors(True)
        self.res_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.res_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.res_tbl.verticalHeader().setVisible(False)
        self.res_tbl.horizontalHeader().setStretchLastSection(True)
        self.res_tbl.itemSelectionChanged.connect(self._show_finding_detail)
        self.res_tbl.cellDoubleClicked.connect(lambda r, _: self.res_tbl.item(r, 0) and self.open_cve(self.res_tbl.item(r, 0).text()))
        splitter.addWidget(self.res_tbl)

        self.explain_box = QTextBrowser()
        self.explain_box.setMaximumHeight(150)
        self.explain_box.setPlaceholderText("Select a finding row to inspect exact match rationale, CPE criteria, fixed version, and remediation guidance.")
        splitter.addWidget(self.explain_box)
        root.addWidget(splitter, stretch=1)

    def _update_cpe_preview(self) -> None:
        cpe = self.inp_cpe.text().strip()
        if cpe:
            self.lbl_cpe_preview.setText(f"CPE preview: {cpe}")
            return
        prod = self.inp_product.text().strip()
        if not prod:
            self.lbl_cpe_preview.setText("CPE preview: —")
            return
        self.lbl_cpe_preview.setText(
            "CPE preview: " + build_cpe23(self.inp_vendor.text().strip(), prod, self.inp_version.text().strip() or "*")
        )

    def _add_item(self) -> None:
        prod = self.inp_product.text().strip()
        ver = self.inp_version.text().strip()
        if not prod:
            show_error(self, "Missing Product", "Enter a software product name.")
            return
        self._inventory.append(
            SoftwareInventoryItem(
                vendor=self.inp_vendor.text().strip(),
                product=prod,
                version=ver,
                os_name=self.inp_os.text().strip(),
                cpe=self.inp_cpe.text().strip(),
            )
        )
        self.inp_vendor.clear()
        self.inp_product.clear()
        self.inp_version.clear()
        self.inp_cpe.clear()
        self._refresh_inv_table()

    def _clear_inventory(self) -> None:
        self._inventory.clear()
        self._refresh_inv_table()

    def _refresh_inv_table(self) -> None:
        self.inv_tbl.setRowCount(len(self._inventory))
        for i, item in enumerate(self._inventory):
            cpe = item.cpe or build_cpe23(item.vendor, item.product, item.version or "*")
            self.inv_tbl.setItem(i, 0, QTableWidgetItem(item.vendor or "—"))
            self.inv_tbl.setItem(i, 1, QTableWidgetItem(item.product))
            self.inv_tbl.setItem(i, 2, QTableWidgetItem(item.version or "—"))
            self.inv_tbl.setItem(i, 3, QTableWidgetItem(item.os_name or "—"))
            self.inv_tbl.setItem(i, 4, make_mono_item(cpe))
        self.inv_tbl.resizeColumnsToContents()
        self.inv_tbl.horizontalHeader().setStretchLastSection(True)

    def _import_inventory(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import Software Inventory", "", "Inventory (*.json *.csv)")
        if not path:
            return
        try:
            items = self.engine.assessment.parse_inventory_text(Path(path).read_text(encoding="utf-8"))
            self._inventory.extend(items)
            self._refresh_inv_table()
            show_info(self, "Imported", f"Added {len(items)} software item(s) to the assessment queue.")
        except Exception as exc:
            show_error(self, "Import Error", str(exc))

    def _run_assessment(self) -> None:
        items = list(self._inventory)
        if not items:
            prod = self.inp_product.text().strip()
            if not prod:
                show_error(self, "Empty Inventory", "Enter a software product/version or add items to the queue.")
                return
            items = [
                SoftwareInventoryItem(
                    vendor=self.inp_vendor.text().strip(),
                    product=prod,
                    version=self.inp_version.text().strip(),
                    os_name=self.inp_os.text().strip(),
                    cpe=self.inp_cpe.text().strip(),
                )
            ]
        sess_name = self.inp_session.text().strip() or "Software Assessment"
        target = self.inp_target.text().strip() or "local"
        os_info = self.inp_os.text().strip()
        live = self.chk_live.isChecked()
        inc_na = self.chk_not_aff.isChecked()

        self.btn_run.setEnabled(False)
        self.lbl_summary.setText("Evaluating CPE ranges…" if not live else "Querying NVD & matching versions…")

        def done(res: dict) -> None:
            self.btn_run.setEnabled(True)
            self._last_session_id = res["session_id"]
            self._last_findings = res["findings"]
            self.btn_report.setEnabled(bool(self._last_session_id))
            s = res["summary"]
            warn_txt = f" | ⚠ {len(res['warnings'])} warning(s)" if res["warnings"] else ""
            self.lbl_summary.setText(
                f"Session #{s_id_str(res['session_id'])}: {s['cves_evaluated']} evaluated | "
                f"Confirmed: {s['confirmed_affected']} | Potential: {s['potentially_affected']} | "
                f"Insufficient: {s['insufficient_information']} | KEV: {s['kev_count']}{warn_txt}"
            )
            self._render_findings(res["findings"])
            self.on_data_changed()
            if res["warnings"]:
                show_info(self, "Assessment Notice", "\n".join(res["warnings"]))

        def s_id_str(v):
            return str(v) if v is not None else "unsaved"

        def fail(err: str) -> None:
            self.btn_run.setEnabled(True)
            self.lbl_summary.setText(f"Error: {err}")
            show_error(self, "Assessment Error", err)

        run_async(
            lambda: self.engine.assessment.assess_inventory(
                items=items, session_name=sess_name, target=target, os_info=os_info,
                live=live, save=True, include_not_affected=inc_na,
            ),
            done,
            fail,
        )

    def _render_findings(self, findings: list[dict]) -> None:
        verdict_sev = {
            "confirmed_affected": "CRITICAL",
            "potentially_affected": "MEDIUM",
            "not_affected": "LOW",
            "insufficient_information": "UNKNOWN",
        }
        self.res_tbl.setRowCount(len(findings))
        for i, f in enumerate(findings):
            self.res_tbl.setItem(i, 0, make_mono_item(f["cve_id"]))
            ms = f["match_status"]
            self.res_tbl.setItem(i, 1, make_severity_table_item(verdict_sev.get(ms, "UNKNOWN"), ms.replace("_", " ")))
            self.res_tbl.setItem(i, 2, make_severity_table_item(f["severity"]))
            self.res_tbl.setItem(i, 3, QTableWidgetItem(f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "—"))
            self.res_tbl.setItem(i, 4, QTableWidgetItem("YES" if f["is_kev"] else "No"))
            self.res_tbl.setItem(i, 5, QTableWidgetItem(f"{f['vendor']}:{f['product']}" if f["vendor"] else f["product"]))
            self.res_tbl.setItem(i, 6, make_mono_item(f["installed_version"]))
            self.res_tbl.setItem(i, 7, make_mono_item(f["fixed_version"] or "—"))
        self.res_tbl.resizeColumnsToContents()
        self.res_tbl.horizontalHeader().setStretchLastSection(True)

    def _show_finding_detail(self) -> None:
        from html import escape

        items = self.res_tbl.selectedItems()
        if not items:
            return
        row = items[0].row()
        if row >= len(self._last_findings):
            return
        f = self._last_findings[row]
        self.explain_box.setHtml(
            f"<b style='color:#fb7185;'>{escape(f['cve_id'])}</b> — "
            f"<b>{escape(f['match_status'].replace('_', ' ').upper())}</b> "
            f"(CVSS: {escape(str(f['cvss_score']))} | Vector: <span style='font-family:monospace;'>{escape(f.get('cvss_vector') or '—')}</span>)<br>"
            f"<b>Matched CPE:</b> <span style='font-family:monospace;color:#94a3b8;'>{escape(f['cpe_uri'])}</span><br>"
            f"<b>Why matched:</b> {escape(f['explanation'])}<br>"
            f"<b>Remediation:</b> {escape(f.get('remediation') or 'Check vendor advisory for patched release.')}"
        )
