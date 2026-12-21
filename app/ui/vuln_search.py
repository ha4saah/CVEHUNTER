"""Dedicated multi-criteria Vulnerability Search workbench with export capability."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class VulnSearchView(QWidget):
    """Advanced faceted search with preset chips and instant JSON/CSV export."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        open_cve: Callable[[str], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.open_cve = open_cve
        self._last_rows: list[dict] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        hdr = SectionHeader(
            "Vulnerability Search",
            "Multi-criteria query builder with quick threat presets and direct CSV/JSON export.",
        )
        self.btn_exp_csv = QPushButton("Export CSV")
        self.btn_exp_csv.clicked.connect(lambda: self._export("csv"))
        self.btn_exp_json = QPushButton("Export JSON")
        self.btn_exp_json.clicked.connect(lambda: self._export("json"))
        hdr.actions_layout.addWidget(self.btn_exp_csv)
        hdr.actions_layout.addWidget(self.btn_exp_json)
        root.addWidget(hdr)

        # Quick presets
        preset_row = QHBoxLayout()
        preset_row.addWidget(QLabel("Quick Filters:"))
        for label, cb in [
            ("Critical CVEs", lambda: self._preset(sev="CRITICAL", min_s=9.0)),
            ("Active KEV", lambda: self._preset(kev=True)),
            ("High+ (≥7.0)", lambda: self._preset(min_s=7.0)),
            ("Bookmarked", lambda: self._preset(bm=True)),
            ("Reset", lambda: self._preset()),
        ]:
            b = QPushButton(label)
            b.clicked.connect(cb)
            preset_row.addWidget(b)
        preset_row.addStretch()
        root.addLayout(preset_row)

        # Criteria grid
        form_card = CardFrame("Search Criteria")
        g = QGridLayout()
        g.setSpacing(8)
        self.inp_kw = QLineEdit()
        self.inp_kw.setPlaceholderText("Keywords, CWE-79, description terms…")
        self.inp_id = QLineEdit()
        self.inp_id.setPlaceholderText("CVE-2024-…")
        self.inp_vendor = QLineEdit()
        self.inp_vendor.setPlaceholderText("Vendor (e.g. openbsd)")
        self.inp_prod = QLineEdit()
        self.inp_prod.setPlaceholderText("Product (e.g. openssh)")
        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
        self.inp_status = QLineEdit()
        self.inp_status.setPlaceholderText("Status (e.g. Analyzed)")
        self.spn_min = QDoubleSpinBox()
        self.spn_min.setRange(0.0, 10.0)
        self.spn_min.setSingleStep(0.5)
        self.spn_max = QDoubleSpinBox()
        self.spn_max.setRange(0.0, 10.0)
        self.spn_max.setValue(10.0)
        self.spn_max.setSingleStep(0.5)
        self.inp_mod_start = QLineEdit()
        self.inp_mod_start.setPlaceholderText("Modified from YYYY-MM-DD")
        self.inp_mod_end = QLineEdit()
        self.inp_mod_end.setPlaceholderText("Modified to YYYY-MM-DD")
        self.chk_kev = QCheckBox("CISA KEV Only")
        self.chk_bm = QCheckBox("Bookmarked Only")
        self.chk_live = QCheckBox("Search NVD Live API")

        g.addWidget(QLabel("Keyword / CWE"), 0, 0)
        g.addWidget(self.inp_kw, 0, 1)
        g.addWidget(QLabel("CVE ID"), 0, 2)
        g.addWidget(self.inp_id, 0, 3)
        g.addWidget(QLabel("Vendor"), 1, 0)
        g.addWidget(self.inp_vendor, 1, 1)
        g.addWidget(QLabel("Product"), 1, 2)
        g.addWidget(self.inp_prod, 1, 3)
        g.addWidget(QLabel("Severity"), 2, 0)
        g.addWidget(self.cmb_sev, 2, 1)
        g.addWidget(QLabel("Vuln Status"), 2, 2)
        g.addWidget(self.inp_status, 2, 3)
        g.addWidget(QLabel("Min CVSS"), 3, 0)
        g.addWidget(self.spn_min, 3, 1)
        g.addWidget(QLabel("Max CVSS"), 3, 2)
        g.addWidget(self.spn_max, 3, 3)
        g.addWidget(QLabel("Modified From"), 4, 0)
        g.addWidget(self.inp_mod_start, 4, 1)
        g.addWidget(QLabel("Modified To"), 4, 2)
        g.addWidget(self.inp_mod_end, 4, 3)
        form_card.body.addLayout(g)

        opt_row = QHBoxLayout()
        opt_row.addWidget(self.chk_kev)
        opt_row.addWidget(self.chk_bm)
        opt_row.addWidget(self.chk_live)
        opt_row.addStretch()
        self.lbl_count = QLabel("0 result(s)")
        self.lbl_count.setObjectName("MutedLabel")
        opt_row.addWidget(self.lbl_count)
        self.btn_exec = QPushButton("Run Search")
        self.btn_exec.setObjectName("PrimaryButton")
        self.btn_exec.clicked.connect(self.run_query)
        opt_row.addWidget(self.btn_exec)
        form_card.body.addLayout(opt_row)
        root.addWidget(form_card)

        self.tbl = QTableWidget(0, 8)
        self.tbl.setHorizontalHeaderLabels(["CVE ID", "Severity", "CVSS", "KEV", "CWE", "Products", "Modified", "Title"])
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.horizontalHeader().setStretchLastSection(True)
        self.tbl.cellDoubleClicked.connect(self._open_row)
        root.addWidget(self.tbl, stretch=1)

    def _preset(self, sev: str = "ALL", min_s: float = 0.0, kev: bool = False, bm: bool = False) -> None:
        self.inp_kw.clear()
        self.inp_id.clear()
        self.inp_vendor.clear()
        self.inp_prod.clear()
        self.inp_status.clear()
        self.inp_mod_start.clear()
        self.inp_mod_end.clear()
        self.cmb_sev.setCurrentText(sev)
        self.spn_min.setValue(min_s)
        self.spn_max.setValue(10.0)
        self.chk_kev.setChecked(kev)
        self.chk_bm.setChecked(bm)
        self.chk_live.setChecked(False)
        self.run_query()

    def _open_row(self, row: int, _col: int) -> None:
        item = self.tbl.item(row, 0)
        if item:
            self.open_cve(item.text())

    def run_query(self) -> None:
        kw = self.inp_kw.text().strip()
        cid = self.inp_id.text().strip()
        vendor = self.inp_vendor.text().strip()
        prod = self.inp_prod.text().strip()
        sev = self.cmb_sev.currentText()
        status = self.inp_status.text().strip() or None
        min_s = self.spn_min.value() if self.spn_min.value() > 0 else None
        max_s = self.spn_max.value() if self.spn_max.value() < 10 else None
        ms = self.inp_mod_start.text().strip() or None
        me = self.inp_mod_end.text().strip() or None
        kev = self.chk_kev.isChecked()
        bm = self.chk_bm.isChecked()

        if self.chk_live.isChecked():
            self.btn_exec.setEnabled(False)
            self.lbl_count.setText("Searching NVD…")
            run_async(
                lambda: self.engine.intel.search_live_and_index(
                    query=kw, cve_id=cid, vendor=vendor, product=prod, severity=sev,
                    kev_only=kev, mod_start=ms, mod_end=me, page=1, page_size=50,
                ),
                lambda res: (
                    self.btn_exec.setEnabled(True),
                    self._render(res[0], res[1], res[2]),
                ),
                lambda err: (self.btn_exec.setEnabled(True), show_error(self, "Search Failed", err)),
            )
        else:
            rows, total = self.engine.intel.search_local(
                query=kw, cve_id=cid, vendor=vendor, product=prod, severity=sev,
                min_score=min_s, max_score=max_s, vuln_status=status, kev_only=kev,
                bookmarked_only=bm, mod_start=ms, mod_end=me, page=1, page_size=100,
            )
            self._render(rows, total, None)

    def _render(self, rows: list[dict], total: int, warning: str | None) -> None:
        self._last_rows = rows
        self.lbl_count.setText(f"{len(rows)} shown of {total}" + (f"  ⚠ {warning}" if warning else ""))
        self.tbl.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.tbl.setItem(i, 0, make_mono_item(r["cve_id"]))
            self.tbl.setItem(i, 1, make_severity_table_item(r["severity"]))
            self.tbl.setItem(i, 2, QTableWidgetItem(f"{r['cvss_score']:.1f}" if r["cvss_score"] is not None else "—"))
            self.tbl.setItem(i, 3, QTableWidgetItem("YES" if r["is_kev"] else "No"))
            self.tbl.setItem(i, 4, QTableWidgetItem(", ".join(r.get("cwe_ids") or [])[:24]))
            self.tbl.setItem(i, 5, QTableWidgetItem(", ".join(r.get("products") or [])[:30]))
            self.tbl.setItem(i, 6, QTableWidgetItem(str(r.get("last_modified_date") or "")[:10]))
            self.tbl.setItem(i, 7, QTableWidgetItem(r.get("title") or ""))
        self.tbl.resizeColumnsToContents()
        self.tbl.horizontalHeader().setStretchLastSection(True)

    def _export(self, fmt: str) -> None:
        if not self._last_rows:
            show_info(self, "No Results", "Run a search first before exporting.")
            return
        ext = "csv" if fmt == "csv" else "json"
        path, _ = QFileDialog.getSaveFileName(self, f"Export {ext.upper()}", f"cvehunter_search.{ext}", f"*.{ext}")
        if not path:
            return
        dest = Path(path)
        if fmt == "json":
            dest.write_text(json.dumps(self._last_rows, indent=2), encoding="utf-8")
        else:
            def safe(v):
                s = "" if v is None else str(v)
                return ("'" + s) if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s
            cols = ["cve_id", "severity", "cvss_score", "is_kev", "published_date", "last_modified_date", "cvss_vector", "title"]
            with dest.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=cols)
                w.writeheader()
                for r in self._last_rows:
                    w.writerow({k: safe(r.get(k)) for k in cols})
        show_info(self, "Exported", f"Saved {len(self._last_rows)} record(s) to {dest}")
