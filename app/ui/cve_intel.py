"""CVE Intelligence view with live/local search, pagination, full details, bookmarks, and notes."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.core.schemas import NormalizedCVE
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    SeverityBadge,
    make_mono_item,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class CVEIntelView(QWidget):
    """Module 01: Complete CVE research, filtering, detail inspection, bookmarking, and notes."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        send_to_exploit: Callable[[str], None],
        send_to_cvss: Callable[[str], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.send_to_exploit = send_to_exploit
        self.send_to_cvss = send_to_cvss
        self.on_data_changed = on_data_changed
        self._current_page = 1
        self._page_size = 25
        self._total = 0
        self._selected_cve: NormalizedCVE | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "CVE Intelligence",
            "Research vulnerabilities across NIST NVD 2.0, MITRE CVE v5.1, CISA KEV, and your local index.",
        )
        root.addWidget(hdr)

        # Filter bar
        filter_card = CardFrame()
        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.inp_query = QLineEdit()
        self.inp_query.setPlaceholderText("CVE ID (e.g. CVE-2021-44228) or keyword…")
        self.inp_query.returnPressed.connect(self._run_search_reset)
        self.inp_vendor = QLineEdit()
        self.inp_vendor.setPlaceholderText("Vendor (e.g. apache)")
        self.inp_vendor.setMaximumWidth(160)
        self.inp_product = QLineEdit()
        self.inp_product.setPlaceholderText("Product (e.g. log4j)")
        self.inp_product.setMaximumWidth(160)
        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self.cmb_sort = QComboBox()
        self.cmb_sort.addItem("Newest Published", "date_desc")
        self.cmb_sort.addItem("Recently Modified", "modified_desc")
        self.cmb_sort.addItem("Highest CVSS Score", "score_desc")
        self.cmb_sort.addItem("Oldest Published", "date_asc")
        self.cmb_sort.addItem("CVE ID (Desc)", "cve_desc")

        self.btn_search = QPushButton("Search")
        self.btn_search.setObjectName("PrimaryButton")
        self.btn_search.clicked.connect(self._run_search_reset)

        row1.addWidget(self.inp_query, stretch=2)
        row1.addWidget(self.inp_vendor)
        row1.addWidget(self.inp_product)
        row1.addWidget(self.cmb_sev)
        row1.addWidget(self.cmb_sort)
        row1.addWidget(self.btn_search)
        filter_card.body.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        self.chk_live = QCheckBox("Query NVD Live API (caches locally)")
        self.chk_kev = QCheckBox("CISA KEV Only")
        self.chk_bm = QCheckBox("Bookmarked Only")
        self.spn_min = QDoubleSpinBox()
        self.spn_min.setRange(0.0, 10.0)
        self.spn_min.setSingleStep(0.5)
        self.spn_min.setPrefix("Min CVSS: ")
        self.inp_pub_start = QLineEdit()
        self.inp_pub_start.setPlaceholderText("Pub from YYYY-MM-DD")
        self.inp_pub_start.setMaximumWidth(145)
        self.inp_pub_end = QLineEdit()
        self.inp_pub_end.setPlaceholderText("Pub to YYYY-MM-DD")
        self.inp_pub_end.setMaximumWidth(145)
        self.lbl_status = QLabel("Ready")
        self.lbl_status.setObjectName("MutedLabel")

        row2.addWidget(self.chk_live)
        row2.addWidget(self.chk_kev)
        row2.addWidget(self.chk_bm)
        row2.addWidget(self.spn_min)
        row2.addWidget(self.inp_pub_start)
        row2.addWidget(self.inp_pub_end)
        row2.addStretch()
        row2.addWidget(self.lbl_status)
        filter_card.body.addLayout(row2)
        root.addWidget(filter_card)

        # Splitter: Results Table | Detail Inspector
        splitter = QSplitter(Qt.Orientation.Horizontal)

        left_widget = QWidget()
        left_lay = QVBoxLayout(left_widget)
        left_lay.setContentsMargins(0, 0, 4, 0)
        self.tbl = QTableWidget(0, 6)
        self.tbl.setHorizontalHeaderLabels(["CVE ID", "Severity", "Score", "KEV", "Published", "Title"])
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.horizontalHeader().setStretchLastSection(True)
        self.tbl.itemSelectionChanged.connect(self._on_row_selected)
        left_lay.addWidget(self.tbl, stretch=1)

        pager = QHBoxLayout()
        self.btn_prev = QPushButton("Previous")
        self.btn_prev.clicked.connect(self._prev_page)
        self.lbl_page = QLabel("Page 1")
        self.lbl_page.setObjectName("SecondaryLabel")
        self.btn_next = QPushButton("Next")
        self.btn_next.clicked.connect(self._next_page)
        pager.addWidget(self.btn_prev)
        pager.addWidget(self.lbl_page)
        pager.addWidget(self.btn_next)
        pager.addStretch()
        left_lay.addLayout(pager)
        splitter.addWidget(left_widget)

        # Right Detail Pane
        detail_card = CardFrame("CVE Record Inspector")
        dhdr = QHBoxLayout()
        self.det_id_lbl = QLabel("Select a CVE")
        self.det_id_lbl.setStyleSheet("font-size: 16px; font-weight: 700; color: #FB7185;")
        self.det_sev_badge = SeverityBadge("UNKNOWN", "—")
        self.det_kev_badge = SeverityBadge("CRITICAL", "KEV")
        self.det_kev_badge.hide()
        dhdr.addWidget(self.det_id_lbl)
        dhdr.addStretch()
        dhdr.addWidget(self.det_kev_badge)
        dhdr.addWidget(self.det_sev_badge)
        detail_card.body.addLayout(dhdr)

        act_row = QHBoxLayout()
        self.btn_bookmark = QPushButton("Bookmark")
        self.btn_bookmark.setEnabled(False)
        self.btn_bookmark.clicked.connect(self._toggle_bookmark)
        self.btn_exploit = QPushButton("Exploit Refs")
        self.btn_exploit.setEnabled(False)
        self.btn_exploit.clicked.connect(lambda: self._selected_cve and self.send_to_exploit(self._selected_cve.cve_id))
        self.btn_cvss = QPushButton("Open in CVSS")
        self.btn_cvss.setEnabled(False)
        self.btn_cvss.clicked.connect(lambda: self._selected_cve and self._selected_cve.cvss_vector and self.send_to_cvss(self._selected_cve.cvss_vector))
        self.btn_watch = QPushButton("Watch CVE")
        self.btn_watch.setEnabled(False)
        self.btn_watch.clicked.connect(self._add_to_watchlist)
        for b in (self.btn_bookmark, self.btn_exploit, self.btn_cvss, self.btn_watch):
            act_row.addWidget(b)
        detail_card.body.addLayout(act_row)

        self.detail_browser = QTextBrowser()
        self.detail_browser.setOpenExternalLinks(False)
        self.detail_browser.anchorClicked.connect(lambda url: QDesktopServices.openUrl(url))
        self.detail_browser.setPlaceholderText("Select a CVE row to inspect CVSS vector, CWEs, affected version ranges, fixed versions, and references.")
        detail_card.body.addWidget(self.detail_browser, stretch=1)

        notes_lbl = QLabel("PERSONAL RESEARCH NOTES")
        notes_lbl.setObjectName("CardTitle")
        detail_card.body.addWidget(notes_lbl)
        self.notes_list = QTextBrowser()
        self.notes_list.setMaximumHeight(95)
        detail_card.body.addWidget(self.notes_list)
        note_add_row = QHBoxLayout()
        self.inp_note = QPlainTextEdit()
        self.inp_note.setPlaceholderText("Add a research note for the selected CVE…")
        self.inp_note.setMaximumHeight(58)
        self.btn_save_note = QPushButton("Save Note")
        self.btn_save_note.setEnabled(False)
        self.btn_save_note.clicked.connect(self._save_note)
        note_add_row.addWidget(self.inp_note, stretch=1)
        note_add_row.addWidget(self.btn_save_note)
        detail_card.body.addLayout(note_add_row)

        splitter.addWidget(detail_card)
        splitter.setSizes([640, 480])
        root.addWidget(splitter, stretch=1)

        self._run_search()

    def search_for(self, query: str, live: bool = False) -> None:
        self.inp_query.setText(query.strip())
        self.chk_live.setChecked(live)
        self._current_page = 1
        self._run_search()

    def load_cve_direct(self, cve_id: str) -> None:
        self.inp_query.setText(cve_id.strip().upper())
        self.chk_live.setChecked(False)
        self._current_page = 1
        self._run_search()
        local = self.engine.intel.get_local_cve(cve_id)
        if local is not None:
            self._render_detail(local)
        else:
            # Fetch live automatically when requested explicitly.
            self.lbl_status.setText(f"Fetching {cve_id}…")
            run_async(
                lambda: self.engine.intel.get_cve(cve_id, live=True),
                lambda c: (self._render_detail(c) if c else None, self._run_search(), self.on_data_changed()),
                lambda e: self.lbl_status.setText(f"Lookup error: {e}"),
            )

    def _run_search_reset(self) -> None:
        self._current_page = 1
        self._run_search()

    def _prev_page(self) -> None:
        if self._current_page > 1:
            self._current_page -= 1
            self._run_search()

    def _next_page(self) -> None:
        max_page = max(1, (self._total + self._page_size - 1) // self._page_size)
        if self._current_page < max_page:
            self._current_page += 1
            self._run_search()

    def _run_search(self) -> None:
        raw_q = self.inp_query.text().strip()
        cve_id = raw_q.upper() if raw_q.upper().startswith("CVE-") else ""
        kw = "" if cve_id else raw_q
        vendor = self.inp_vendor.text().strip()
        product = self.inp_product.text().strip()
        sev = self.cmb_sev.currentText()
        sort_by = self.cmb_sort.currentData()
        min_score = self.spn_min.value() if self.spn_min.value() > 0 else None
        kev_only = self.chk_kev.isChecked()
        bm_only = self.chk_bm.isChecked()
        pub_start = self.inp_pub_start.text().strip() or None
        pub_end = self.inp_pub_end.text().strip() or None
        live = self.chk_live.isChecked()
        page = self._current_page

        if live:
            self.btn_search.setEnabled(False)
            self.lbl_status.setText("Querying NIST NVD API 2.0…")

            def task():
                return self.engine.intel.search_live_and_index(
                    query=kw, cve_id=cve_id, vendor=vendor, product=product,
                    severity=sev, kev_only=kev_only, pub_start=pub_start, pub_end=pub_end,
                    page=page, page_size=self._page_size,
                )

            def done(res):
                rows, total, warn = res
                self.btn_search.setEnabled(True)
                self._populate(rows, total, warn or f"Live NVD: {total} match(es)")
                self.on_data_changed()

            def fail(err: str):
                self.btn_search.setEnabled(True)
                self.lbl_status.setText(f"Error: {err}")
                show_error(self, "Search Error", err)

            run_async(task, done, fail)
        else:
            rows, total = self.engine.intel.search_local(
                query=kw, cve_id=cve_id, vendor=vendor, product=product,
                severity=sev, min_score=min_score, kev_only=kev_only,
                bookmarked_only=bm_only, pub_start=pub_start, pub_end=pub_end,
                sort_by=sort_by, page=page, page_size=self._page_size,
            )
            self._populate(rows, total, f"Local index: {total} match(es)")

    def _populate(self, rows: list[dict], total: int, status_msg: str) -> None:
        self._total = int(total)
        self.lbl_status.setText(status_msg)
        max_page = max(1, (self._total + self._page_size - 1) // self._page_size)
        self.lbl_page.setText(f"Page {self._current_page} / {max_page} ({self._total} total)")
        self.btn_prev.setEnabled(self._current_page > 1)
        self.btn_next.setEnabled(self._current_page < max_page)

        self.tbl.setRowCount(len(rows))
        for i, r in enumerate(rows):
            star = "★ " if r.get("bookmarked") else ""
            cid_item = make_mono_item(star + r["cve_id"])
            cid_item.setData(Qt.ItemDataRole.UserRole, r["cve_id"])
            self.tbl.setItem(i, 0, cid_item)
            self.tbl.setItem(i, 1, make_severity_table_item(r["severity"]))
            self.tbl.setItem(i, 2, QTableWidgetItem(f"{r['cvss_score']:.1f}" if r["cvss_score"] is not None else "—"))
            self.tbl.setItem(i, 3, QTableWidgetItem("YES" if r["is_kev"] else "No"))
            self.tbl.setItem(i, 4, QTableWidgetItem(str(r.get("published_date") or "")[:10]))
            self.tbl.setItem(i, 5, QTableWidgetItem(r.get("title") or ""))
        self.tbl.resizeColumnsToContents()
        self.tbl.horizontalHeader().setStretchLastSection(True)

    def _on_row_selected(self) -> None:
        items = self.tbl.selectedItems()
        if not items:
            return
        cid = self.tbl.item(items[0].row(), 0).data(Qt.ItemDataRole.UserRole)
        if not cid:
            return
        cve = self.engine.intel.get_local_cve(cid)
        if cve is not None:
            self._render_detail(cve)

    def _render_detail(self, cve: NormalizedCVE) -> None:
        from html import escape

        self._selected_cve = cve
        self.det_id_lbl.setText(cve.cve_id)
        sc_text = f"{cve.severity} {cve.cvss_score:.1f}" if cve.cvss_score is not None else cve.severity
        self.det_sev_badge.set_severity(cve.severity, sc_text)
        self.det_kev_badge.setVisible(cve.is_kev)

        self.btn_bookmark.setEnabled(True)
        self.btn_exploit.setEnabled(True)
        self.btn_cvss.setEnabled(bool(cve.cvss_vector))
        self.btn_watch.setEnabled(True)
        self.btn_save_note.setEnabled(True)

        # Reflect bookmark state.
        rows, _ = self.engine.intel.search_local(cve_id=cve.cve_id, page=1, page_size=1)
        is_bm = bool(rows[0]["bookmarked"]) if rows else False
        self.btn_bookmark.setText("Remove Bookmark" if is_bm else "Bookmark")

        kev = self.engine.intel.get_kev_entry(cve.cve_id)
        parts: list[str] = [
            f"<h3 style='color:#f1f5f9;margin:0 0 6px;'>{escape(cve.title)}</h3>",
            f"<p style='color:#cbd5e1;'>{escape(cve.description)}</p>",
            "<table style='width:100%;font-size:12px;border-collapse:collapse;'>",
            f"<tr><td style='color:#94a3b8;width:128px;padding:2px 10px 2px 0;'><b>Source / Status</b></td><td style='padding:2px 0;'>{escape(cve.source)} — {escape(cve.vuln_status)}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>Published</b></td><td style='padding:2px 0;'>{escape(cve.published_date.strftime('%Y-%m-%d %H:%M UTC') if cve.published_date else '—')}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>Last Modified</b></td><td style='padding:2px 0;'>{escape(cve.last_modified_date.strftime('%Y-%m-%d %H:%M UTC') if cve.last_modified_date else '—')}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>CVSS Version</b></td><td style='padding:2px 0;'>{escape(cve.cvss_version or '—')}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>CVSS Vector</b></td><td style='font-family:monospace;color:#fb7185;padding:2px 0;'>{escape(cve.cvss_vector or '—')}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>CWE</b></td><td style='padding:2px 0;'>{escape(', '.join(cve.cwe_ids) or '—')}</td></tr>",
            f"<tr><td style='color:#94a3b8;padding:2px 10px 2px 0;'><b>Fixed Versions</b></td><td style='padding:2px 0;'>{escape(', '.join(cve.fixed_versions[:10]) or 'Not specified')}</td></tr>",
            "</table>",
        ]
        if kev:
            parts.append(
                "<div style='margin-top:10px;padding:8px;border:1px solid #be123c;background:#32101c;border-radius:4px;'>"
                f"<b style='color:#fda4af;'>CISA KEV ACTIVE</b> — Added {escape(kev['date_added'])} | "
                f"Due {escape(kev['due_date'])} | Ransomware: {escape(kev['known_ransomware_campaign_use'])}<br>"
                f"<span style='color:#e5e9f0;'><b>Required Action:</b> {escape(kev['required_action'])}</span></div>"
            )
        if cve.remediation:
            parts.append(f"<h4 style='color:#86efac;margin:10px 0 4px;'>Remediation</h4><p>{escape(cve.remediation)}</p>")

        if cve.affected_products:
            parts.append("<h4 style='color:#94a3b8;margin:10px 0 4px;'>Affected Products &amp; Version Ranges</h4><ul>")
            for ap in cve.affected_products[:20]:
                bounds = []
                if ap.version_start_including:
                    bounds.append(f"&gt;= {escape(ap.version_start_including)}")
                if ap.version_start_excluding:
                    bounds.append(f"&gt; {escape(ap.version_start_excluding)}")
                if ap.version_end_including:
                    bounds.append(f"&lt;= {escape(ap.version_end_including)}")
                if ap.version_end_excluding:
                    bounds.append(f"&lt; {escape(ap.version_end_excluding)}")
                btxt = " and ".join(bounds) if bounds else f"= {escape(ap.target_version)}"
                parts.append(
                    f"<li><b>{escape(ap.vendor)}:{escape(ap.product)}</b> ({btxt}) "
                    f"<span style='color:#64748b;font-family:monospace;font-size:11px;'>{escape(ap.cpe_criteria)}</span></li>"
                )
            parts.append("</ul>")

        if cve.references:
            parts.append("<h4 style='color:#94a3b8;margin:10px 0 4px;'>References</h4><ul>")
            for r in cve.references[:15]:
                unv = " <i>(unverified)</i>" if r.unverified else ""
                parts.append(
                    f"<li><a style='color:#fb7185;' href='{escape(r.url)}'>{escape(r.url)}</a> "
                    f"<span style='color:#64748b;'>[{escape(r.source_type)}]{unv}</span></li>"
                )
            parts.append("</ul>")

        self.detail_browser.setHtml("".join(parts))
        self._load_notes(cve.cve_id)

    def _load_notes(self, cve_id: str) -> None:
        from html import escape

        notes = self.engine.intel.get_notes("cve", cve_id)
        if not notes:
            self.notes_list.setHtml("<p style='color:#64748B;font-size:12px;'>No personal notes yet.</p>")
            return
        html = "".join(
            f"<div style='margin-bottom:6px;border-bottom:1px solid #243044;padding-bottom:4px;'>"
            f"<span style='color:#64748B;font-size:10px;'>{escape(n['updated_at'][:19])}</span><br>"
            f"<span style='color:#E5E9F0;font-size:12px;'>{escape(n['content'])}</span></div>"
            for n in notes
        )
        self.notes_list.setHtml(html)

    def _save_note(self) -> None:
        if not self._selected_cve:
            return
        text = self.inp_note.toPlainText().strip()
        if not text:
            return
        self.engine.intel.add_note("cve", self._selected_cve.cve_id, text)
        self.inp_note.clear()
        self._load_notes(self._selected_cve.cve_id)

    def _toggle_bookmark(self) -> None:
        if not self._selected_cve:
            return
        state = self.engine.intel.toggle_bookmark(self._selected_cve.cve_id)
        self.btn_bookmark.setText("Remove Bookmark" if state else "Bookmark")
        self._run_search()

    def _add_to_watchlist(self) -> None:
        if not self._selected_cve:
            return
        self.engine.watchlist.add_item("cve", self._selected_cve.cve_id, notes="Added from CVE Intelligence")
        show_info(self, "Watchlist Updated", f"Added {self._selected_cve.cve_id} to your watchlist.")
