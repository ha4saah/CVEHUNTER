"""Main desktop window shell: left sidebar, top status bar, and stacked module views."""

from __future__ import annotations

import getpass
import platform

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.core.engine import CVEHunterEngine
from app.ui.assessment_view import AssessmentView
from app.ui.cve_intel import CVEIntelView
from app.ui.cvss_calc import CVSSCalculatorView
from app.ui.dashboard import DashboardView
from app.ui.exploit_intel import ExploitIntelView
from app.ui.history_view import HistoryView
from app.ui.kev_view import KEVView
from app.ui.reports_view import ReportsView
from app.ui.settings import SettingsView
from app.ui.styles.theme import build_stylesheet
from app.ui.verification_view import VerificationLabView
from app.ui.vuln_search import VulnSearchView
from app.ui.watchlist_view import WatchlistView
from app.ui.widgets.charts import LogoWidget, make_sidebar_icon
from app.ui.workers import run_async

NAV_ITEMS: list[tuple[str, str, str]] = [
    ("dashboard", "Dashboard", "dashboard"),
    ("cve_intel", "CVE Intelligence", "intel"),
    ("vuln_search", "Vulnerability Search", "search"),
    ("assessment", "Software Assessment", "assessment"),
    ("verification", "Verification Lab", "verify"),
    ("cvss", "CVSS Calculator", "cvss"),
    ("exploit_intel", "Exploit Intelligence", "exploit"),
    ("kev", "CISA KEV", "kev"),
    ("history", "Assessment History", "history"),
    ("reports", "Reports", "reports"),
    ("watchlist", "Watchlist", "watchlist"),
    ("settings", "Settings", "settings"),
]


class MainWindow(QMainWindow):
    """Primary desktop window hosting all 12 CVEHUNTER modules."""

    def __init__(self, engine: CVEHunterEngine) -> None:
        super().__init__()
        self.engine = engine
        self.setWindowTitle(f"CVEHUNTER v{__version__} — Vulnerability Intelligence & Assessment Framework")
        self.resize(1380, 860)
        self.setMinimumSize(1080, 680)

        central = QWidget()
        self.setCentralWidget(central)
        outer_h = QHBoxLayout(central)
        outer_h.setContentsMargins(0, 0, 0, 0)
        outer_h.setSpacing(0)

        # ---- Left Sidebar ----
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(226)
        slay = QVBoxLayout(sidebar)
        slay.setContentsMargins(10, 14, 10, 12)
        slay.setSpacing(4)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(6, 0, 6, 12)
        brand_row.setSpacing(9)
        brand_row.addWidget(LogoWidget(30))
        brand_col = QVBoxLayout()
        brand_col.setSpacing(0)
        b_title = QLabel("CVEHUNTER")
        b_title.setStyleSheet("font-size: 15px; font-weight: 800; letter-spacing: 1px; color: #FFFFFF;")
        b_sub = QLabel(f"v{__version__} • Local-First")
        b_sub.setStyleSheet("font-size: 10px; color: #FB7185; font-weight: 600;")
        brand_col.addWidget(b_title)
        brand_col.addWidget(b_sub)
        brand_row.addLayout(brand_col)
        brand_row.addStretch()
        slay.addLayout(brand_row)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._nav_buttons: dict[str, QPushButton] = {}
        self._view_index: dict[str, int] = {}

        for idx, (key, label, icon_kind) in enumerate(NAV_ITEMS):
            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setIcon(make_sidebar_icon(icon_kind, "#94A3B8", 16))
            btn.setIconSize(QSize(16, 16))
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked, k=key: self.navigate_to(k))
            self._nav_group.addButton(btn)
            self._nav_buttons[key] = btn
            self._view_index[key] = idx
            slay.addWidget(btn)

        slay.addStretch()

        sys_lbl = QLabel(f"{platform.system()} • Python {platform.python_version()}")
        sys_lbl.setStyleSheet("color: #475569; font-size: 10px; padding-left: 8px;")
        slay.addWidget(sys_lbl)
        outer_h.addWidget(sidebar)

        # ---- Right Area: Top Bar + Stacked Content ----
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setFixedHeight(54)
        tlay = QHBoxLayout(topbar)
        tlay.setContentsMargins(16, 0, 16, 0)
        tlay.setSpacing(10)

        self.global_search = QLineEdit()
        self.global_search.setObjectName("GlobalSearch")
        self.global_search.setPlaceholderText("Global search CVE ID or keyword… (Ctrl+K)")
        self.global_search.setMaximumWidth(360)
        self.global_search.returnPressed.connect(self._on_global_search)
        tlay.addWidget(self.global_search, stretch=1)

        tlay.addStretch()

        self.pill_api = QPushButton("API: Checking…")
        self.pill_api.setObjectName("TopPill")
        self.pill_api.setToolTip("Click to test live connectivity to NVD, CISA KEV, MITRE, and GitHub")
        self.pill_api.clicked.connect(self._probe_apis)

        self.pill_db = QPushButton("DB: 0 CVEs")
        self.pill_db.setObjectName("TopPill")
        self.pill_db.clicked.connect(lambda: self.navigate_to("settings"))

        self.pill_notif = QPushButton("Alerts: 0")
        self.pill_notif.setObjectName("TopPill")
        self.pill_notif.clicked.connect(lambda: self.navigate_to("watchlist"))

        self.btn_theme = QPushButton("Theme")
        self.btn_theme.setObjectName("TopPill")
        self.btn_theme.setToolTip("Toggle between Dark Navy and Slate High-Contrast theme")
        self.btn_theme.clicked.connect(self._toggle_theme)

        user_lbl = QLabel(f"{getpass.getuser()}@local")
        user_lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 600; padding-left: 4px;")

        for w in (self.pill_api, self.pill_db, self.pill_notif, self.btn_theme, user_lbl):
            tlay.addWidget(w)

        right_col.addWidget(topbar)

        self.stack = QStackedWidget()

        # Instantiate all 12 real modules wired directly to CVEHunterEngine
        self.view_dashboard = DashboardView(
            engine,
            navigate_to=self.navigate_to,
            open_cve=self.open_cve_detail,
            on_data_changed=self.refresh_all_views,
        )
        self.view_cve_intel = CVEIntelView(
            engine,
            send_to_exploit=self.open_exploit_refs,
            send_to_cvss=self.open_cvss_vector,
            on_data_changed=self.refresh_all_views,
        )
        self.view_vuln_search = VulnSearchView(engine, open_cve=self.open_cve_detail)
        self.view_assessment = AssessmentView(
            engine,
            open_report_for_session=self.open_report_for_session,
            open_cve=self.open_cve_detail,
            on_data_changed=self.refresh_all_views,
        )
        self.view_verification = VerificationLabView(engine)
        self.view_cvss = CVSSCalculatorView(engine)
        self.view_exploit = ExploitIntelView(engine)
        self.view_kev = KEVView(engine, open_cve=self.open_cve_detail, on_data_changed=self.refresh_all_views)
        self.view_history = HistoryView(
            engine,
            open_report_for_session=self.open_report_for_session,
            on_data_changed=self.refresh_all_views,
        )
        self.view_reports = ReportsView(engine)
        self.view_watchlist = WatchlistView(engine, on_notifications_changed=self.update_status_pills)
        self.view_settings = SettingsView(
            engine,
            on_theme_changed=self.apply_theme,
            on_data_changed=self.refresh_all_views,
        )

        for view in (
            self.view_dashboard,
            self.view_cve_intel,
            self.view_vuln_search,
            self.view_assessment,
            self.view_verification,
            self.view_cvss,
            self.view_exploit,
            self.view_kev,
            self.view_history,
            self.view_reports,
            self.view_watchlist,
            self.view_settings,
        ):
            self.stack.addWidget(view)

        right_col.addWidget(self.stack, stretch=1)
        outer_h.addLayout(right_col, stretch=1)

        # Keyboard shortcuts
        sc_search = QShortcut(QKeySequence("Ctrl+K"), self)
        sc_search.activated.connect(self.global_search.setFocus)
        sc_refresh = QShortcut(QKeySequence("Ctrl+R"), self)
        sc_refresh.activated.connect(self.refresh_all_views)

        self.navigate_to("dashboard")
        self.update_status_pills()
        self.pill_api.setText("API: Click to Test")

    def navigate_to(self, key: str) -> None:
        if key not in self._view_index:
            return
        self.stack.setCurrentIndex(self._view_index[key])
        btn = self._nav_buttons[key]
        btn.setChecked(True)
        # Update active icon tint
        for k, _, icon_kind in NAV_ITEMS:
            col = "#FFFFFF" if k == key else "#94A3B8"
            self._nav_buttons[k].setIcon(make_sidebar_icon(icon_kind, col, 16))

    def _on_global_search(self) -> None:
        query = self.global_search.text().strip()
        if not query:
            return
        self.navigate_to("cve_intel")
        self.view_cve_intel.search_for(query, live=False)

    def open_cve_detail(self, cve_id: str) -> None:
        self.navigate_to("cve_intel")
        self.view_cve_intel.load_cve_direct(cve_id)

    def open_exploit_refs(self, cve_id: str) -> None:
        self.navigate_to("exploit_intel")
        self.view_exploit.search_cve(cve_id)

    def open_cvss_vector(self, vector: str) -> None:
        self.navigate_to("cvss")
        self.view_cvss.load_vector(vector)

    def open_report_for_session(self, session_id: int) -> None:
        self.navigate_to("reports")
        self.view_reports.select_session(session_id)

    def update_status_pills(self) -> None:
        st = self.engine.db.stats()
        self.pill_db.setText(f"DB: {st['cve_records']} CVEs | {st['kev_entries']} KEV")
        unread = self.engine.watchlist.unread_count()
        self.pill_notif.setText(f"Alerts: {unread}")
        if unread > 0:
            self.pill_notif.setStyleSheet(
                "QPushButton#TopPill { border-color: #BE123C; color: #FDA4AF; background-color: #32101C; }"
            )
        else:
            self.pill_notif.setStyleSheet("")

    def refresh_all_views(self) -> None:
        self.view_dashboard.refresh()
        self.view_kev.refresh()
        self.view_history.refresh()
        self.view_reports.refresh()
        self.view_settings.refresh()
        self.view_watchlist.refresh()
        self.update_status_pills()

    def apply_theme(self, theme_name: str) -> None:
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_stylesheet(theme_name))

    def _toggle_theme(self) -> None:
        cur = self.engine.get_setting("theme", "dark_navy") or "dark_navy"
        nxt = "slate_contrast" if cur == "dark_navy" else "dark_navy"
        self.engine.set_setting("theme", nxt)
        self.apply_theme(nxt)

    def _probe_apis(self) -> None:
        self.pill_api.setText("API: Testing…")

        def done(results) -> None:
            online = sum(1 for r in results if r.connected)
            total = len(results)
            self.pill_api.setText(f"API: {online}/{total} Online")
            if online == total:
                self.pill_api.setStyleSheet("QPushButton#TopPill { border-color: #22C55E; color: #86EFAC; }")
            elif online > 0:
                self.pill_api.setStyleSheet("QPushButton#TopPill { border-color: #EAB308; color: #FDE047; }")
            else:
                self.pill_api.setStyleSheet("QPushButton#TopPill { border-color: #EF4444; color: #FCA5A5; }")

        def fail(_err: str) -> None:
            self.pill_api.setText("API: Offline")
            self.pill_api.setStyleSheet("QPushButton#TopPill { border-color: #EF4444; color: #FCA5A5; }")

        run_async(self.engine.test_all_apis, done, fail)
