"""Watchlist rules and local notification alerts view."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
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
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class WatchlistView(QWidget):
    """Module 09: Monitor CVE IDs, vendors, products, severity levels, and KEV additions."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        on_notifications_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.on_notifications_changed = on_notifications_changed
        self._items: list[dict] = []
        self._notifs: list[dict] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "Watchlist & Alerts",
            "Monitor specific CVEs, vendors, products, severity thresholds, and CISA KEV additions.",
        )
        self.chk_live = QCheckBox("Live API Check")
        self.btn_check = QPushButton("Check Now")
        self.btn_check.setObjectName("PrimaryButton")
        self.btn_check.clicked.connect(self._check_now)
        hdr.actions_layout.addWidget(self.chk_live)
        hdr.actions_layout.addWidget(self.btn_check)
        root.addWidget(hdr)

        add_card = CardFrame("Add Watchlist Rule")
        arow = QHBoxLayout()
        self.cmb_type = QComboBox()
        self.cmb_type.addItems(["cve", "vendor", "product", "severity", "kev"])
        self.inp_val = QLineEdit()
        self.inp_val.setPlaceholderText("e.g. CVE-2024-3094, openssh, apache, CRITICAL")
        self.cmb_min_sev = QComboBox()
        self.cmb_min_sev.addItems(["ANY", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        btn_add = QPushButton("Add Rule")
        btn_add.clicked.connect(self._add_rule)
        arow.addWidget(QLabel("Type:"))
        arow.addWidget(self.cmb_type)
        arow.addWidget(self.inp_val, stretch=1)
        arow.addWidget(QLabel("Min Severity:"))
        arow.addWidget(self.cmb_min_sev)
        arow.addWidget(btn_add)
        add_card.body.addLayout(arow)
        root.addWidget(add_card)

        splitter = QSplitter(Qt.Orientation.Vertical)

        wl_card = CardFrame("Active Watchlist Rules")
        self.wl_tbl = QTableWidget(0, 5)
        self.wl_tbl.setHorizontalHeaderLabels(["Type", "Value", "Min Sev", "Enabled", "Last Checked"])
        self.wl_tbl.setAlternatingRowColors(True)
        self.wl_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.wl_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.wl_tbl.verticalHeader().setVisible(False)
        self.wl_tbl.horizontalHeader().setStretchLastSection(True)
        wl_card.body.addWidget(self.wl_tbl, stretch=1)
        wbtns = QHBoxLayout()
        b_tog = QPushButton("Toggle Enabled")
        b_tog.clicked.connect(self._toggle_rule)
        b_rem = QPushButton("Remove Rule")
        b_rem.setObjectName("DangerButton")
        b_rem.clicked.connect(self._remove_rule)
        wbtns.addWidget(b_tog)
        wbtns.addWidget(b_rem)
        wbtns.addStretch()
        wl_card.body.addLayout(wbtns)
        splitter.addWidget(wl_card)

        n_card = CardFrame("Alerts & Notifications")
        self.n_tbl = QTableWidget(0, 5)
        self.n_tbl.setHorizontalHeaderLabels(["Time", "Severity", "Category", "Title", "Message"])
        self.n_tbl.setAlternatingRowColors(True)
        self.n_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.n_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.n_tbl.verticalHeader().setVisible(False)
        self.n_tbl.horizontalHeader().setStretchLastSection(True)
        n_card.body.addWidget(self.n_tbl, stretch=1)
        nbtns = QHBoxLayout()
        b_read = QPushButton("Mark All Read")
        b_read.clicked.connect(self._mark_all_read)
        b_clr = QPushButton("Clear Notifications")
        b_clr.clicked.connect(self._clear_notifs)
        nbtns.addWidget(b_read)
        nbtns.addWidget(b_clr)
        nbtns.addStretch()
        n_card.body.addLayout(nbtns)
        splitter.addWidget(n_card)

        root.addWidget(splitter, stretch=1)
        self.refresh()

    def refresh(self) -> None:
        self._items = self.engine.watchlist.list_items()
        self.wl_tbl.setRowCount(len(self._items))
        for i, w in enumerate(self._items):
            self.wl_tbl.setItem(i, 0, QTableWidgetItem(w["entry_type"].upper()))
            self.wl_tbl.setItem(i, 1, make_mono_item(w["value"]))
            self.wl_tbl.setItem(i, 2, QTableWidgetItem(w["min_severity"] or "ANY"))
            self.wl_tbl.setItem(i, 3, QTableWidgetItem("YES" if w["enabled"] else "Paused"))
            self.wl_tbl.setItem(i, 4, QTableWidgetItem(w["last_checked_at"][:19].replace("T", " ") or "Never"))
        self.wl_tbl.resizeColumnsToContents()
        self.wl_tbl.horizontalHeader().setStretchLastSection(True)

        self._notifs = self.engine.watchlist.list_notifications(limit=100)
        self.n_tbl.setRowCount(len(self._notifs))
        for i, n in enumerate(self._notifs):
            prefix = "● " if not n["is_read"] else ""
            self.n_tbl.setItem(i, 0, QTableWidgetItem(n["created_at"][:19].replace("T", " ")))
            self.n_tbl.setItem(i, 1, make_severity_table_item(n["severity"]))
            self.n_tbl.setItem(i, 2, QTableWidgetItem(n["category"]))
            self.n_tbl.setItem(i, 3, QTableWidgetItem(prefix + n["title"]))
            self.n_tbl.setItem(i, 4, QTableWidgetItem(n["message"]))
        self.n_tbl.resizeColumnsToContents()
        self.n_tbl.horizontalHeader().setStretchLastSection(True)
        self.on_notifications_changed()

    def _add_rule(self) -> None:
        etype = self.cmb_type.currentText()
        val = self.inp_val.text().strip()
        min_sev = self.cmb_min_sev.currentText()
        try:
            self.engine.watchlist.add_item(etype, val, min_severity=None if min_sev == "ANY" else min_sev)
            self.inp_val.clear()
            self.refresh()
        except ValueError as exc:
            show_error(self, "Invalid Rule", str(exc))

    def _toggle_rule(self) -> None:
        items = self.wl_tbl.selectedItems()
        if not items:
            return
        self.engine.watchlist.toggle_item(self._items[items[0].row()]["id"])
        self.refresh()

    def _remove_rule(self) -> None:
        items = self.wl_tbl.selectedItems()
        if not items:
            return
        self.engine.watchlist.remove_item(self._items[items[0].row()]["id"])
        self.refresh()

    def _check_now(self) -> None:
        live = self.chk_live.isChecked()
        self.btn_check.setEnabled(False)
        self.btn_check.setText("Checking…")

        def done(res: dict) -> None:
            self.btn_check.setEnabled(True)
            self.btn_check.setText("Check Now")
            self.refresh()
            msg = f"Checked {res['checked']} rule(s), generated {res['alerts_created']} new alert(s)."
            if res["errors"]:
                msg += "\nWarnings:\n" + "\n".join(res["errors"])
            show_info(self, "Watchlist Check Complete", msg)

        def fail(err: str) -> None:
            self.btn_check.setEnabled(True)
            self.btn_check.setText("Check Now")
            show_error(self, "Watchlist Error", err)

        run_async(lambda: self.engine.watchlist.check_watchlist(live=live), done, fail)

    def _mark_all_read(self) -> None:
        self.engine.watchlist.mark_all_read()
        self.refresh()

    def _clear_notifs(self) -> None:
        self.engine.watchlist.clear_notifications()
        self.refresh()
