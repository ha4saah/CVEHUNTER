"""CISA Known Exploited Vulnerabilities (KEV) Intelligence Dashboard."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    StatCard,
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class KEVView(QWidget):
    """Module 06: Dedicated CISA KEV catalog dashboard & local assessment cross-check."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        open_cve: Callable[[str], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.open_cve = open_cve
        self.on_data_changed = on_data_changed
        self._rows: list[dict] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "CISA KEV Intelligence",
            "Track actively exploited vulnerabilities from the official CISA Known Exploited Vulnerabilities Catalog.",
        )
        self.btn_sync = QPushButton("Sync CISA KEV Catalog")
        self.btn_sync.setObjectName("PrimaryButton")
        self.btn_sync.clicked.connect(self._sync)
        hdr.actions_layout.addWidget(self.btn_sync)
        root.addWidget(hdr)

        kpis = QHBoxLayout()
        self.card_total = StatCard("Total KEV Entries", "0", "#FB7185", "Locally synced catalog")
        self.card_ransom = StatCard("Ransomware Linked", "0", "#EF4444", "Known campaign use")
        self.card_match = StatCard("Matched in Assessments", "0", "#F97316", "Overlap with saved scans")
        kpis.addWidget(self.card_total)
        kpis.addWidget(self.card_ransom)
        kpis.addWidget(self.card_match)
        root.addLayout(kpis)

        fcard = CardFrame()
        frow = QHBoxLayout()
        self.inp_q = QLineEdit()
        self.inp_q.setPlaceholderText("Search CVE ID, name, or description…")
        self.inp_q.returnPressed.connect(self.refresh)
        self.inp_vendor = QLineEdit()
        self.inp_vendor.setPlaceholderText("Vendor")
        self.inp_vendor.setMaximumWidth(160)
        self.inp_prod = QLineEdit()
        self.inp_prod.setPlaceholderText("Product")
        self.inp_prod.setMaximumWidth(160)
        self.chk_ransom = QCheckBox("Ransomware Only")
        self.chk_assess = QCheckBox("In My Assessments Only")
        btn_filter = QPushButton("Filter")
        btn_filter.clicked.connect(self.refresh)
        frow.addWidget(self.inp_q, stretch=2)
        frow.addWidget(self.inp_vendor)
        frow.addWidget(self.inp_prod)
        frow.addWidget(self.chk_ransom)
        frow.addWidget(self.chk_assess)
        frow.addWidget(btn_filter)
        fcard.body.addLayout(frow)
        root.addWidget(fcard)

        self.tbl = QTableWidget(0, 8)
        self.tbl.setHorizontalHeaderLabels(
            ["CVE ID", "Vendor", "Product", "Date Added", "Due Date", "Ransomware", "Assessed?", "Vulnerability Name"]
        )
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.horizontalHeader().setStretchLastSection(True)
        self.tbl.itemSelectionChanged.connect(self._show_detail)
        self.tbl.cellDoubleClicked.connect(lambda r, _: self.tbl.item(r, 0) and self.open_cve(self.tbl.item(r, 0).text()))
        root.addWidget(self.tbl, stretch=1)

        det_card = CardFrame("Selected KEV Required Remediation")
        self.det = QTextBrowser()
        self.det.setMaximumHeight(120)
        det_card.body.addWidget(self.det)
        root.addWidget(det_card)

        self.refresh()

    def refresh(self) -> None:
        summary = self.engine.intel.kev_summary()
        self.card_total.set_value(summary["total"])
        self.card_ransom.set_value(summary["ransomware"])
        self.card_match.set_value(summary["matched_in_assessments"])

        self._rows = self.engine.intel.search_kev(
            query=self.inp_q.text().strip(),
            vendor=self.inp_vendor.text().strip(),
            product=self.inp_prod.text().strip(),
            ransomware_only=self.chk_ransom.isChecked(),
            only_in_assessments=self.chk_assess.isChecked(),
            limit=300,
        )
        self.tbl.setRowCount(len(self._rows))
        for i, r in enumerate(self._rows):
            self.tbl.setItem(i, 0, make_mono_item(r["cve_id"]))
            self.tbl.setItem(i, 1, QTableWidgetItem(r["vendor_project"]))
            self.tbl.setItem(i, 2, QTableWidgetItem(r["product"]))
            self.tbl.setItem(i, 3, QTableWidgetItem(r["date_added"]))
            self.tbl.setItem(i, 4, QTableWidgetItem(r["due_date"]))
            rw = r["known_ransomware_campaign_use"]
            self.tbl.setItem(i, 5, make_severity_table_item("CRITICAL" if rw.lower() == "known" else "UNKNOWN", rw))
            self.tbl.setItem(i, 6, make_severity_table_item("HIGH" if r["in_assessments"] else "LOW", "MATCH" if r["in_assessments"] else "—"))
            self.tbl.setItem(i, 7, QTableWidgetItem(r["vulnerability_name"]))
        self.tbl.resizeColumnsToContents()
        max_widths = [145, 130, 150, 98, 98, 96, 78]
        for col, mw in enumerate(max_widths):
            if self.tbl.columnWidth(col) > mw:
                self.tbl.setColumnWidth(col, mw)
        self.tbl.horizontalHeader().setStretchLastSection(True)

    def _show_detail(self) -> None:
        from html import escape

        items = self.tbl.selectedItems()
        if not items:
            return
        row = items[0].row()
        if row >= len(self._rows):
            return
        r = self._rows[row]
        self.det.setHtml(
            f"<b style='color:#fb7185;'>{escape(r['cve_id'])}</b> — {escape(r['vulnerability_name'])}<br>"
            f"<b>Description:</b> {escape(r['short_description'])}<br>"
            f"<b style='color:#86efac;'>Required Action:</b> {escape(r['required_action'])} "
            f"(Due: <b>{escape(r['due_date'])}</b>)"
        )

    def _sync(self) -> None:
        self.btn_sync.setEnabled(False)
        self.btn_sync.setText("Syncing…")

        def done(res: dict) -> None:
            self.btn_sync.setEnabled(True)
            self.btn_sync.setText("Sync CISA KEV Catalog")
            self.refresh()
            self.on_data_changed()
            show_info(
                self,
                "CISA KEV Synced",
                f"Catalog v{res['catalog_version']} synced.\n"
                f"Total: {res['total']} | Added: {res['added']} | Updated: {res['updated']}",
            )

        def fail(err: str) -> None:
            self.btn_sync.setEnabled(True)
            self.btn_sync.setText("Sync CISA KEV Catalog")
            show_error(self, "KEV Sync Failed", err)

        run_async(self.engine.intel.sync_cisa_kev, done, fail)
