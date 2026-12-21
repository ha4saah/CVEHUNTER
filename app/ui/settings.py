"""Settings view: API credentials (.env only), connectivity tests, theme, lab mode, DB backup/restore."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.engine import CVEHunterEngine
from app.core.schemas import APIStatusResult
from app.ui.widgets.components import (
    CardFrame,
    SectionHeader,
    confirm_dialog,
    make_severity_table_item,
    show_error,
    show_info,
)
from app.ui.workers import run_async


class SettingsView(QWidget):
    """Application settings, secret-safe API config, connectivity tests, and DB maintenance."""

    def __init__(
        self,
        engine: CVEHunterEngine,
        on_theme_changed: Callable[[str], None],
        on_data_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.on_theme_changed = on_theme_changed
        self.on_data_changed = on_data_changed

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        inner = QWidget()
        scroll.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(20, 16, 20, 20)
        root.setSpacing(12)

        hdr = SectionHeader(
            "Settings & Maintenance",
            "Configure API integrations (never stored in SQLite), themes, Safe Lab Mode, and database backups.",
        )
        root.addWidget(hdr)

        # API Keys
        api_card = CardFrame("API Credentials (Stored in env / ~/.config/cvehunter/.env with chmod 0600)")
        ag = QGridLayout()
        ag.setSpacing(8)
        self.inp_nvd_key = QLineEdit()
        self.inp_nvd_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_nvd_key.setPlaceholderText("Optional NIST NVD API key (50 req/30s vs 5 req/30s)")
        self.lbl_nvd_state = QLabel("Configured" if engine.config.nvd_api_key else "Not set")
        self.lbl_nvd_state.setObjectName("MutedLabel")
        self.inp_gh_token = QLineEdit()
        self.inp_gh_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_gh_token.setPlaceholderText("Optional GitHub Personal Access Token (public read)")
        self.lbl_gh_state = QLabel("Configured" if engine.config.github_token else "Not set")
        self.lbl_gh_state.setObjectName("MutedLabel")
        self.chk_persist_env = QCheckBox("Save to user .env file (0600 permissions) instead of session memory only")

        btn_apply_keys = QPushButton("Apply API Keys")
        btn_apply_keys.setObjectName("PrimaryButton")
        btn_apply_keys.clicked.connect(self._apply_keys)

        ag.addWidget(QLabel("NVD_API_KEY"), 0, 0)
        ag.addWidget(self.inp_nvd_key, 0, 1)
        ag.addWidget(self.lbl_nvd_state, 0, 2)
        ag.addWidget(QLabel("GITHUB_TOKEN"), 1, 0)
        ag.addWidget(self.inp_gh_token, 1, 1)
        ag.addWidget(self.lbl_gh_state, 1, 2)
        api_card.body.addLayout(ag)
        krow = QHBoxLayout()
        krow.addWidget(self.chk_persist_env)
        krow.addStretch()
        krow.addWidget(btn_apply_keys)
        api_card.body.addLayout(krow)
        root.addWidget(api_card)

        # Connectivity Tests
        conn_card = CardFrame("Live API Connectivity Status")
        self.api_tbl = QTableWidget(0, 5)
        self.api_tbl.setHorizontalHeaderLabels(["Source", "Status", "HTTP", "Latency", "Details"])
        self.api_tbl.setAlternatingRowColors(True)
        self.api_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.api_tbl.verticalHeader().setVisible(False)
        self.api_tbl.horizontalHeader().setStretchLastSection(True)
        self.api_tbl.setMinimumHeight(145)
        conn_card.body.addWidget(self.api_tbl)
        crow = QHBoxLayout()
        self.btn_test_apis = QPushButton("Test All API Connections")
        self.btn_test_apis.setObjectName("PrimaryButton")
        self.btn_test_apis.clicked.connect(self._test_apis)
        crow.addStretch()
        crow.addWidget(self.btn_test_apis)
        conn_card.body.addLayout(crow)
        root.addWidget(conn_card)

        # Preferences
        pref_card = CardFrame("Application Preferences")
        pg = QGridLayout()
        self.cmb_theme = QComboBox()
        self.cmb_theme.addItem("Dark Navy (Default)", "dark_navy")
        self.cmb_theme.addItem("Slate High Contrast", "slate_contrast")
        cur_theme = engine.get_setting("theme", engine.config.theme) or "dark_navy"
        idx = self.cmb_theme.findData(cur_theme)
        if idx >= 0:
            self.cmb_theme.setCurrentIndex(idx)
        self.chk_lab_default = QCheckBox("Enable Safe Lab Mode by default (localhost / RFC1918 only)")
        self.chk_lab_default.setChecked(engine.config.safe_lab_mode)
        self.spn_poll = QSpinBox()
        self.spn_poll.setRange(5, 1440)
        self.spn_poll.setSuffix(" min")
        self.spn_poll.setValue(int(engine.get_setting("poll_interval_minutes", str(engine.config.poll_interval_minutes)) or 60))

        btn_save_prefs = QPushButton("Save Preferences")
        btn_save_prefs.clicked.connect(self._save_prefs)

        pg.addWidget(QLabel("Interface Theme"), 0, 0)
        pg.addWidget(self.cmb_theme, 0, 1)
        pg.addWidget(QLabel("Watchlist Poll Interval"), 1, 0)
        pg.addWidget(self.spn_poll, 1, 1)
        pg.addWidget(self.chk_lab_default, 2, 0, 1, 2)
        pref_card.body.addLayout(pg)
        prow = QHBoxLayout()
        prow.addStretch()
        prow.addWidget(btn_save_prefs)
        pref_card.body.addLayout(prow)
        root.addWidget(pref_card)

        # Database Maintenance
        db_card = CardFrame("SQLite Database & Backup")
        self.lbl_db = QLabel("")
        self.lbl_db.setObjectName("SecondaryLabel")
        self.lbl_db.setWordWrap(True)
        db_card.body.addWidget(self.lbl_db)
        drow = QHBoxLayout()
        btn_backup = QPushButton("Backup Database")
        btn_backup.clicked.connect(self._backup_db)
        btn_restore = QPushButton("Restore Database")
        btn_restore.clicked.connect(self._restore_db)
        btn_clear_cache = QPushButton("Clear API Cache")
        btn_clear_cache.clicked.connect(self._clear_cache)
        btn_opt = QPushButton("Optimize / Vacuum")
        btn_opt.clicked.connect(self._vacuum_db)
        for b in (btn_backup, btn_restore, btn_clear_cache, btn_opt):
            drow.addWidget(b)
        drow.addStretch()
        db_card.body.addLayout(drow)
        root.addWidget(db_card)

        root.addStretch()
        self.refresh()

    def refresh(self) -> None:
        st = self.engine.db.stats()
        size_kb = float(st["size_bytes"]) / 1024.0
        self.lbl_db.setText(
            f"Path: {st['db_path']}  ({size_kb:.1f} KB)\n"
            f"CVEs: {st['cve_records']} | KEVs: {st['kev_entries']} | CPEs: {st['cpe_records']} | "
            f"Assessments: {st['assessment_sessions']} | Findings: {st['assessment_findings']} | "
            f"References: {st['research_references']} | Watchlist: {st['watchlist']}"
        )

    def _apply_keys(self) -> None:
        persist = self.chk_persist_env.isChecked()
        nvd_val = self.inp_nvd_key.text().strip()
        gh_val = self.inp_gh_token.text().strip()
        try:
            if nvd_val:
                self.engine.configure_api_key("NVD_API_KEY", nvd_val, persist_env=persist)
                self.inp_nvd_key.clear()
                self.lbl_nvd_state.setText("Configured" + (" (.env)" if persist else " (session)"))
            if gh_val:
                self.engine.configure_api_key("GITHUB_TOKEN", gh_val, persist_env=persist)
                self.inp_gh_token.clear()
                self.lbl_gh_state.setText("Configured" + (" (.env)" if persist else " (session)"))
            show_info(self, "API Keys Updated", "Credentials applied in memory" + (" and saved to user .env (0600)." if persist else " for this session only."))
        except Exception as exc:
            show_error(self, "Key Update Failed", str(exc))

    def _test_apis(self) -> None:
        self.btn_test_apis.setEnabled(False)
        self.btn_test_apis.setText("Testing…")

        def done(results: list[APIStatusResult]) -> None:
            self.btn_test_apis.setEnabled(True)
            self.btn_test_apis.setText("Test All API Connections")
            self.api_tbl.setRowCount(len(results))
            for i, r in enumerate(results):
                self.api_tbl.setItem(i, 0, QTableWidgetItem(r.source))
                self.api_tbl.setItem(i, 1, make_severity_table_item("LOW" if r.connected else "CRITICAL", "ONLINE" if r.connected else "OFFLINE"))
                self.api_tbl.setItem(i, 2, QTableWidgetItem(str(r.status_code or "—")))
                self.api_tbl.setItem(i, 3, QTableWidgetItem(f"{r.latency_ms:.0f} ms" if r.latency_ms is not None else "—"))
                self.api_tbl.setItem(i, 4, QTableWidgetItem(r.message))
            self.api_tbl.resizeColumnsToContents()
            self.api_tbl.horizontalHeader().setStretchLastSection(True)

        def fail(err: str) -> None:
            self.btn_test_apis.setEnabled(True)
            self.btn_test_apis.setText("Test All API Connections")
            show_error(self, "API Test Error", err)

        run_async(self.engine.test_all_apis, done, fail)

    def _save_prefs(self) -> None:
        theme = self.cmb_theme.currentData()
        self.engine.set_setting("theme", theme)
        self.engine.set_setting("safe_lab_mode", "true" if self.chk_lab_default.isChecked() else "false")
        self.engine.set_setting("poll_interval_minutes", str(self.spn_poll.value()))
        self.on_theme_changed(theme)
        show_info(self, "Saved", "Preferences persisted to SQLite settings.")

    def _backup_db(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        path, _ = QFileDialog.getSaveFileName(
            self, "Backup SQLite Database", str(self.engine.config.backups_dir / f"cvehunter_{stamp}.db"), "SQLite (*.db)"
        )
        if not path:
            return
        try:
            dest = self.engine.db.backup(path)
            show_info(self, "Backup Complete", f"Consistent online backup saved to:\n{dest}")
        except Exception as exc:
            show_error(self, "Backup Failed", str(exc))

    def _restore_db(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Restore SQLite Backup", str(self.engine.config.backups_dir), "SQLite (*.db)")
        if not path:
            return
        if not confirm_dialog(self, "Confirm Restore", f"Restore database from:\n{path}\n\nA safety backup of the current DB will be created automatically."):
            return
        try:
            safety = self.engine.db.restore(path)
            self.refresh()
            self.on_data_changed()
            show_info(self, "Restore Complete", f"Database restored.\nPrevious safety copy: {safety}")
        except Exception as exc:
            show_error(self, "Restore Failed", str(exc))

    def _clear_cache(self) -> None:
        n = self.engine.intel.clear_cache()
        show_info(self, "Cache Cleared", f"Removed {n} cached API response(s).")

    def _vacuum_db(self) -> None:
        self.engine.db.vacuum_and_optimize()
        self.refresh()
        show_info(self, "Database Optimized", "SQLite PRAGMA optimize and VACUUM completed.")
