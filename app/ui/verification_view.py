"""Safe Vulnerability Verification Lab (non-destructive, explicit authorization required)."""

from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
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
)
from app.ui.workers import run_async


class VerificationLabView(QWidget):
    """Module 04: Controlled defensive verification (headers, TLS, banners, config audit)."""

    def __init__(self, engine: CVEHunterEngine, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.engine = engine

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "Safe Verification Lab",
            "Non-destructive defensive checks for systems you own or are explicitly authorized to assess.",
        )
        btn_refresh = QPushButton("Reload Evidence")
        btn_refresh.clicked.connect(self.refresh)
        hdr.actions_layout.addWidget(btn_refresh)
        root.addWidget(hdr)

        # Explicit authorization banner
        banner = QFrame()
        banner.setObjectName("WarningBanner")
        blay = QHBoxLayout(banner)
        blay.setContentsMargins(12, 8, 12, 8)
        self.chk_auth = QCheckBox(
            "I confirm I own or hold explicit written authorization to perform non-destructive checks against the target."
        )
        self.chk_lab = QCheckBox("Safe Lab Mode (localhost / RFC1918 only)")
        self.chk_lab.setChecked(self.engine.config.safe_lab_mode)
        blay.addWidget(self.chk_auth, stretch=1)
        blay.addWidget(self.chk_lab)
        root.addWidget(banner)

        tabs = QTabWidget()

        # Tab 1: HTTP Security Headers
        t_http = QWidget()
        hl = QVBoxLayout(t_http)
        hl.setContentsMargins(12, 12, 12, 12)
        hrow = QHBoxLayout()
        self.inp_url = QLineEdit("http://127.0.0.1:8000")
        self.inp_url.setPlaceholderText("http://127.0.0.1:8000 or https://lab.local")
        btn_http = QPushButton("Inspect Security Headers")
        btn_http.setObjectName("PrimaryButton")
        btn_http.clicked.connect(self._run_headers)
        hrow.addWidget(QLabel("Target URL:"))
        hrow.addWidget(self.inp_url, stretch=1)
        hrow.addWidget(btn_http)
        hl.addLayout(hrow)
        hl.addWidget(QLabel("Checks HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, cookie flags, and Server/X-Powered-By version headers."))
        tabs.addTab(t_http, "HTTP Security Headers")

        # Tab 2: TLS Inspection
        t_tls = QWidget()
        tl = QVBoxLayout(t_tls)
        tl.setContentsMargins(12, 12, 12, 12)
        trow = QHBoxLayout()
        self.inp_tls_host = QLineEdit("127.0.0.1")
        self.spn_tls_port = QSpinBox()
        self.spn_tls_port.setRange(1, 65535)
        self.spn_tls_port.setValue(443)
        btn_tls = QPushButton("Inspect TLS Config")
        btn_tls.setObjectName("PrimaryButton")
        btn_tls.clicked.connect(self._run_tls)
        trow.addWidget(QLabel("Host:"))
        trow.addWidget(self.inp_tls_host, stretch=1)
        trow.addWidget(QLabel("Port:"))
        trow.addWidget(self.spn_tls_port)
        trow.addWidget(btn_tls)
        tl.addLayout(trow)
        tl.addWidget(QLabel("Inspects negotiated TLS protocol version, cipher strength, certificate validity window, self-signed status, and Subject Alternative Names."))
        tabs.addTab(t_tls, "TLS Inspection")

        # Tab 3: Service Banner
        t_ban = QWidget()
        bl = QVBoxLayout(t_ban)
        bl.setContentsMargins(12, 12, 12, 12)
        brow = QHBoxLayout()
        self.inp_ban_host = QLineEdit("127.0.0.1")
        self.spn_ban_port = QSpinBox()
        self.spn_ban_port.setRange(1, 65535)
        self.spn_ban_port.setValue(22)
        btn_ban = QPushButton("Collect Banner")
        btn_ban.setObjectName("PrimaryButton")
        btn_ban.clicked.connect(self._run_banner)
        brow.addWidget(QLabel("Host:"))
        brow.addWidget(self.inp_ban_host, stretch=1)
        brow.addWidget(QLabel("Port:"))
        brow.addWidget(self.spn_ban_port)
        brow.addWidget(btn_ban)
        bl.addLayout(brow)
        bl.addWidget(QLabel("Passively reads service greeting banners (zero exploit payloads) and extracts software/version fingerprints for assessment."))
        tabs.addTab(t_ban, "Service Banner")

        # Tab 4: Static Config Audit
        t_cfg = QWidget()
        cl = QVBoxLayout(t_cfg)
        cl.setContentsMargins(12, 12, 12, 12)
        crow = QHBoxLayout()
        self.inp_cfg_name = QLineEdit("sshd_config / apache2.conf")
        btn_cfg = QPushButton("Audit Configuration")
        btn_cfg.setObjectName("PrimaryButton")
        btn_cfg.clicked.connect(self._run_config_audit)
        crow.addWidget(QLabel("Config Label:"))
        crow.addWidget(self.inp_cfg_name, stretch=1)
        crow.addWidget(btn_cfg)
        cl.addLayout(crow)
        self.txt_cfg = QPlainTextEdit()
        self.txt_cfg.setPlaceholderText("Paste sshd_config, nginx/apache, or app config lines here for read-only baseline auditing…")
        self.txt_cfg.setMaximumHeight(110)
        cl.addWidget(self.txt_cfg)
        tabs.addTab(t_cfg, "Local Config Audit")

        tabs.setMaximumHeight(220)
        root.addWidget(tabs)

        # Evidence Table
        ev_card = CardFrame("Recorded Verification Evidence")
        self.tbl = QTableWidget(0, 7)
        self.tbl.setHorizontalHeaderLabels(
            ["Timestamp", "Target", "Check Type", "Result", "Confidence", "Expected", "Actual Observation"]
        )
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.horizontalHeader().setStretchLastSection(True)
        ev_card.body.addWidget(self.tbl, stretch=1)
        root.addWidget(ev_card, stretch=1)

        self.refresh()

    def _run_headers(self) -> None:
        url = self.inp_url.text().strip()
        auth = self.chk_auth.isChecked()
        lab = self.chk_lab.isChecked()
        run_async(
            lambda: self.engine.verification.run_http_headers(url, confirmed_authorized=auth, safe_lab_mode=lab),
            lambda _: self.refresh(),
            lambda err: show_error(self, "Verification Blocked / Error", err),
        )

    def _run_tls(self) -> None:
        host = self.inp_tls_host.text().strip()
        port = self.spn_tls_port.value()
        auth = self.chk_auth.isChecked()
        lab = self.chk_lab.isChecked()
        run_async(
            lambda: self.engine.verification.run_tls_inspection(host, port, confirmed_authorized=auth, safe_lab_mode=lab),
            lambda _: self.refresh(),
            lambda err: show_error(self, "TLS Check Blocked / Error", err),
        )

    def _run_banner(self) -> None:
        host = self.inp_ban_host.text().strip()
        port = self.spn_ban_port.value()
        auth = self.chk_auth.isChecked()
        lab = self.chk_lab.isChecked()
        run_async(
            lambda: self.engine.verification.run_banner_check(host, port, confirmed_authorized=auth, safe_lab_mode=lab),
            lambda _: self.refresh(),
            lambda err: show_error(self, "Banner Check Blocked / Error", err),
        )

    def _run_config_audit(self) -> None:
        name = self.inp_cfg_name.text().strip() or "local-config"
        text = self.txt_cfg.toPlainText()
        if not text.strip():
            show_error(self, "Empty Configuration", "Paste configuration text to audit.")
            return
        self.engine.verification.run_config_audit(name, text)
        self.refresh()

    def refresh(self) -> None:
        rows = self.engine.verification.list_results(limit=120)
        sev_map = {
            "verified": "CRITICAL",
            "potentially_vulnerable": "MEDIUM",
            "not_vulnerable": "LOW",
            "inconclusive": "UNKNOWN",
            "not_tested": "UNKNOWN",
        }
        self.tbl.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.tbl.setItem(i, 0, QTableWidgetItem(r["timestamp"][:19].replace("T", " ")))
            self.tbl.setItem(i, 1, make_mono_item(r["target"]))
            self.tbl.setItem(i, 2, QTableWidgetItem(r["check_type"]))
            self.tbl.setItem(i, 3, make_severity_table_item(sev_map.get(r["result"], "UNKNOWN"), r["result"].replace("_", " ")))
            self.tbl.setItem(i, 4, QTableWidgetItem(r["confidence"].upper()))
            self.tbl.setItem(i, 5, QTableWidgetItem(r["expected_condition"][:70]))
            obs_item = QTableWidgetItem(r["actual_observation"])
            obs_item.setToolTip(json.dumps(r["evidence"], indent=2))
            self.tbl.setItem(i, 6, obs_item)
        self.tbl.resizeColumnsToContents()
        max_widths = [140, 145, 190, 115, 86, 220]
        for col, mw in enumerate(max_widths):
            if self.tbl.columnWidth(col) > mw:
                self.tbl.setColumnWidth(col, mw)
        self.tbl.horizontalHeader().setStretchLastSection(True)
