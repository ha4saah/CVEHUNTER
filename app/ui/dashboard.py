"""Main Dashboard view displaying strictly real SQLite & API-retrieved metrics."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.ui.widgets.charts import HorizontalBarChart, SeverityDonutChart, TimelineBarChart
from app.ui.widgets.components import (
    CardFrame,
    EmptyStateWidget,
    SectionHeader,
    StatCard,
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class DashboardView(QWidget):
    """Real-data security intelligence dashboard with zero hardcoded statistics."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        navigate_to: Callable[[str], None],
        open_cve: Callable[[str], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.navigate_to = navigate_to
        self.open_cve = open_cve
        self.on_data_changed = on_data_changed

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        scroll.setWidget(container)
        root = QVBoxLayout(container)
        root.setContentsMargins(20, 16, 20, 20)
        root.setSpacing(14)

        hdr = SectionHeader(
            "Security Operations Dashboard",
            "Live overview of indexed CVE intelligence, CISA KEV tracking, and assessment activity.",
        )
        self.btn_sync_kev = QPushButton("Sync CISA KEV")
        self.btn_sync_kev.clicked.connect(self._sync_kev)
        self.btn_sync_nvd = QPushButton("Fetch Recent NVD")
        self.btn_sync_nvd.setObjectName("PrimaryButton")
        self.btn_sync_nvd.clicked.connect(self._sync_nvd)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.refresh)
        hdr.actions_layout.addWidget(self.btn_sync_kev)
        hdr.actions_layout.addWidget(self.btn_sync_nvd)
        hdr.actions_layout.addWidget(self.btn_refresh)
        root.addWidget(hdr)

        # KPI Strip
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.card_total = StatCard("Total CVEs", "0", "#E5E9F0", "Local index")
        self.card_crit = StatCard("Critical", "0", "#EF4444", "CVSS 9.0–10.0")
        self.card_high = StatCard("High", "0", "#F97316", "CVSS 7.0–8.9")
        self.card_med = StatCard("Medium", "0", "#EAB308", "CVSS 4.0–6.9")
        self.card_low = StatCard("Low", "0", "#22C55E", "CVSS 0.1–3.9")
        self.card_kev = StatCard("CISA KEV", "0", "#FB7185", "Exploited")
        for c in (
            self.card_total,
            self.card_crit,
            self.card_high,
            self.card_med,
            self.card_low,
            self.card_kev,
        ):
            kpi_row.addWidget(c, stretch=1)
        root.addLayout(kpi_row)

        # Empty-state onboarding card (hidden automatically once data is present)
        self.empty_card = CardFrame()
        self.empty_widget = EmptyStateWidget(
            "Local Vulnerability Index Is Empty",
            "CVEHUNTER never displays fake or hardcoded statistics. Synchronize the official CISA KEV catalog, "
            "fetch recent records from NIST NVD 2.0, or run a software version assessment to populate your dashboard.",
            "Fetch Recent NVD CVEs",
            self._sync_nvd,
        )
        self.empty_card.body.addWidget(self.empty_widget)
        root.addWidget(self.empty_card)

        # Charts Row
        charts_grid = QGridLayout()
        charts_grid.setSpacing(12)
        charts_grid.setColumnStretch(0, 1)
        charts_grid.setColumnStretch(1, 1)

        sev_card = CardFrame("Severity Distribution")
        self.sev_chart = SeverityDonutChart()
        sev_card.body.addWidget(self.sev_chart)
        charts_grid.addWidget(sev_card, 0, 0)

        prod_card = CardFrame("Most Frequently Affected Products")
        self.prod_chart = HorizontalBarChart()
        prod_card.body.addWidget(self.prod_chart)
        charts_grid.addWidget(prod_card, 0, 1)

        timeline_card = CardFrame("14-Day Indexing & Assessment Timeline")
        self.timeline_chart = TimelineBarChart()
        timeline_card.body.addWidget(self.timeline_chart)
        charts_grid.addWidget(timeline_card, 1, 0, 1, 2)
        root.addLayout(charts_grid)

        # Bottom tables
        tables_grid = QGridLayout()
        tables_grid.setSpacing(12)
        tables_grid.setColumnStretch(0, 3)
        tables_grid.setColumnStretch(1, 2)

        recent_card = CardFrame("Recent Indexed CVEs")
        self.recent_tbl = self._make_table(["CVE ID", "Severity", "Score", "KEV", "Published", "Title"])
        self.recent_tbl.cellDoubleClicked.connect(self._on_recent_dbl)
        recent_card.body.addWidget(self.recent_tbl)
        tables_grid.addWidget(recent_card, 0, 0)

        assess_card = CardFrame("Recent Assessments")
        self.assess_tbl = self._make_table(["Session", "Target", "Findings", "Status", "Created"])
        self.assess_tbl.cellDoubleClicked.connect(lambda *_: self.navigate_to("history"))
        assess_card.body.addWidget(self.assess_tbl)
        tables_grid.addWidget(assess_card, 0, 1)

        updated_card = CardFrame("Recently Updated Vulnerability Records")
        self.updated_tbl = self._make_table(["CVE ID", "Severity", "Score", "Modified", "Title"])
        self.updated_tbl.cellDoubleClicked.connect(self._on_updated_dbl)
        updated_card.body.addWidget(self.updated_tbl)
        tables_grid.addWidget(updated_card, 1, 0, 1, 2)

        root.addLayout(tables_grid)
        root.addStretch()
        self.refresh()

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        tbl = QTableWidget(0, len(headers))
        tbl.setHorizontalHeaderLabels(headers)
        tbl.setAlternatingRowColors(True)
        tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        tbl.verticalHeader().setVisible(False)
        tbl.horizontalHeader().setStretchLastSection(True)
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        tbl.setMinimumHeight(185)
        return tbl

    def _on_recent_dbl(self, row: int, _col: int) -> None:
        item = self.recent_tbl.item(row, 0)
        if item and item.text():
            self.open_cve(item.text())

    def _on_updated_dbl(self, row: int, _col: int) -> None:
        item = self.updated_tbl.item(row, 0)
        if item and item.text():
            self.open_cve(item.text())

    def refresh(self) -> None:
        m = self.engine.intel.dashboard_metrics()
        sc = m["severity_counts"]
        self.card_total.set_value(m["total_cves"])
        self.card_crit.set_value(sc.get("CRITICAL", 0))
        self.card_high.set_value(sc.get("HIGH", 0))
        self.card_med.set_value(sc.get("MEDIUM", 0))
        self.card_low.set_value(sc.get("LOW", 0))
        self.card_kev.set_value(m["kev_total"])

        is_empty = m["total_cves"] == 0 and m["kev_total"] == 0 and m["assessment_total"] == 0
        self.empty_card.setVisible(is_empty)

        self.sev_chart.set_data(sc)
        self.prod_chart.set_data(m["top_products"])
        self.timeline_chart.set_data(m["timeline"])

        # Recent CVEs
        rc = m["recent_cves"]
        self.recent_tbl.setRowCount(len(rc))
        for i, r in enumerate(rc):
            self.recent_tbl.setItem(i, 0, make_mono_item(r["cve_id"]))
            self.recent_tbl.setItem(i, 1, make_severity_table_item(r["severity"]))
            self.recent_tbl.setItem(i, 2, QTableWidgetItem(f"{r['cvss_score']:.1f}" if r["cvss_score"] is not None else "—"))
            self.recent_tbl.setItem(i, 3, QTableWidgetItem("YES" if r["is_kev"] else "No"))
            self.recent_tbl.setItem(i, 4, QTableWidgetItem(r["published_date"]))
            self.recent_tbl.setItem(i, 5, QTableWidgetItem(r["title"]))
        self.recent_tbl.resizeColumnsToContents()
        for col, mw in enumerate([130, 82, 52, 46, 86]):
            if self.recent_tbl.columnWidth(col) > mw:
                self.recent_tbl.setColumnWidth(col, mw)
        self.recent_tbl.horizontalHeader().setStretchLastSection(True)

        # Recent Assessments
        ra = m["recent_assessments"]
        self.assess_tbl.setRowCount(len(ra))
        for i, a in enumerate(ra):
            summary = a.get("summary") or {}
            self.assess_tbl.setItem(i, 0, QTableWidgetItem(a["name"]))
            self.assess_tbl.setItem(i, 1, make_mono_item(a["target"]))
            self.assess_tbl.setItem(i, 2, QTableWidgetItem(str(summary.get("total_findings", 0))))
            self.assess_tbl.setItem(i, 3, QTableWidgetItem(a["status"]))
            self.assess_tbl.setItem(i, 4, QTableWidgetItem(a["created_at"]))
        self.assess_tbl.resizeColumnsToContents()
        for col, mw in enumerate([180, 120, 68, 86]):
            if self.assess_tbl.columnWidth(col) > mw:
                self.assess_tbl.setColumnWidth(col, mw)
        self.assess_tbl.horizontalHeader().setStretchLastSection(True)

        # Recently Updated CVEs
        uc = m["updated_cves"]
        self.updated_tbl.setRowCount(len(uc))
        for i, r in enumerate(uc):
            self.updated_tbl.setItem(i, 0, make_mono_item(r["cve_id"]))
            self.updated_tbl.setItem(i, 1, make_severity_table_item(r["severity"]))
            self.updated_tbl.setItem(i, 2, QTableWidgetItem(f"{r['cvss_score']:.1f}" if r["cvss_score"] is not None else "—"))
            self.updated_tbl.setItem(i, 3, QTableWidgetItem(r["last_modified_date"]))
            self.updated_tbl.setItem(i, 4, QTableWidgetItem(r["title"]))
        self.updated_tbl.resizeColumnsToContents()
        self.updated_tbl.horizontalHeader().setStretchLastSection(True)

    def _sync_kev(self) -> None:
        self.btn_sync_kev.setEnabled(False)
        self.btn_sync_kev.setText("Syncing KEV…")

        def done(res: dict) -> None:
            self.btn_sync_kev.setEnabled(True)
            self.btn_sync_kev.setText("Sync CISA KEV")
            self.refresh()
            self.on_data_changed()
            show_info(
                self,
                "CISA KEV Synced",
                f"Catalog v{res['catalog_version']} synchronized.\n"
                f"Total: {res['total']} | Added: {res['added']} | Updated: {res['updated']}",
            )

        def fail(err: str) -> None:
            self.btn_sync_kev.setEnabled(True)
            self.btn_sync_kev.setText("Sync CISA KEV")
            show_error(self, "KEV Sync Failed", err)

        run_async(self.engine.intel.sync_cisa_kev, done, fail)

    def _sync_nvd(self) -> None:
        self.btn_sync_nvd.setEnabled(False)
        self.btn_sync_nvd.setText("Fetching NVD…")

        def done(count: int) -> None:
            self.btn_sync_nvd.setEnabled(True)
            self.btn_sync_nvd.setText("Fetch Recent NVD")
            self.refresh()
            self.on_data_changed()
            show_info(self, "NVD Sync Complete", f"Indexed {count} recently modified CVE record(s) from NIST NVD 2.0.")

        def fail(err: str) -> None:
            self.btn_sync_nvd.setEnabled(True)
            self.btn_sync_nvd.setText("Fetch Recent NVD")
            show_error(self, "NVD Sync Failed", err)

        run_async(lambda: self.engine.intel.sync_recent_nvd(days=7, limit=30), done, fail)
