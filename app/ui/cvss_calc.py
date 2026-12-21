"""Interactive official CVSS 3.1 and CVSS 4.0 Calculator view."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.cvss_engine import (
    CVSS31_METRICS,
    CVSS40_METRICS,
    DEFAULT_CVSS31_VALUES,
    DEFAULT_CVSS40_VALUES,
    build_cvss31_vector,
    build_cvss40_vector,
    calculate_cvss,
    explain_metric,
    parse_vector_metrics,
)
from app.core.engine import CVEHunterEngine
from app.ui.widgets.charts import CvssGaugeWidget
from app.ui.widgets.components import CardFrame, SectionHeader, make_mono_item, make_severity_table_item, show_error, show_info


class CVSSCalculatorView(QWidget):
    """Module 02: FIRST-compliant CVSS 3.1 & 4.0 interactive calculator with history."""

    def __init__(self, engine: CVEHunterEngine, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.engine = engine
        self._v31_vals = dict(DEFAULT_CVSS31_VALUES)
        self._v40_vals = dict(DEFAULT_CVSS40_VALUES)
        self._v31_groups: dict[str, dict[str, QPushButton]] = {}
        self._v40_groups: dict[str, dict[str, QPushButton]] = {}
        self._last_result = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        hdr = SectionHeader(
            "CVSS Calculator (3.1 & 4.0)",
            "Official FIRST scoring via Red Hat `cvss` library with live vector validation and history.",
        )
        root.addWidget(hdr)

        # Manual vector input bar
        vec_card = CardFrame()
        vrow = QHBoxLayout()
        self.inp_vector = QLineEdit()
        self.inp_vector.setPlaceholderText("Paste CVSS:3.1/... or CVSS:4.0/... vector string")
        btn_parse = QPushButton("Parse && Calculate")
        btn_parse.setObjectName("PrimaryButton")
        btn_parse.clicked.connect(self._parse_manual_vector)
        btn_copy = QPushButton("Copy Vector")
        btn_copy.clicked.connect(self._copy_vector)
        self.inp_label = QLineEdit()
        self.inp_label.setPlaceholderText("Label / CVE ID (optional)")
        self.inp_label.setMaximumWidth(190)
        btn_save = QPushButton("Save to History")
        btn_save.clicked.connect(self._save_history)
        vrow.addWidget(self.inp_vector, stretch=2)
        vrow.addWidget(btn_parse)
        vrow.addWidget(btn_copy)
        vrow.addWidget(self.inp_label)
        vrow.addWidget(btn_save)
        vec_card.body.addLayout(vrow)
        self.lbl_valid = QLabel("Select metrics below or paste a vector string.")
        self.lbl_valid.setObjectName("MutedLabel")
        vec_card.body.addWidget(self.lbl_valid)
        root.addWidget(vec_card)

        # Main split: Metric Tabs | Gauge + Details + History
        body_row = QHBoxLayout()
        body_row.setSpacing(12)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_metric_panel("3.1", CVSS31_METRICS, self._v31_vals, self._v31_groups), "CVSS 3.1")
        self.tabs.addTab(self._build_metric_panel("4.0", CVSS40_METRICS, self._v40_vals, self._v40_groups), "CVSS 4.0")
        self.tabs.currentChanged.connect(lambda _: self._recalculate_from_active_tab())
        body_row.addWidget(self.tabs, stretch=3)

        side = QVBoxLayout()
        side.setSpacing(10)

        gauge_card = CardFrame("Computed Score")
        self.gauge = CvssGaugeWidget()
        gauge_card.body.addWidget(self.gauge)
        self.lbl_sub = QLabel("")
        self.lbl_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_sub.setObjectName("SecondaryLabel")
        self.lbl_sub.setWordWrap(True)
        gauge_card.body.addWidget(self.lbl_sub)
        side.addWidget(gauge_card)

        exp_card = CardFrame("Metric Explanation")
        self.lbl_explain = QLabel("Click any metric chip to read its official definition.")
        self.lbl_explain.setWordWrap(True)
        self.lbl_explain.setStyleSheet("color: #CBD5E1; font-size: 12px;")
        exp_card.body.addWidget(self.lbl_explain)
        side.addWidget(exp_card)

        hist_card = CardFrame("Saved Calculation History")
        self.hist_tbl = QTableWidget(0, 4)
        self.hist_tbl.setHorizontalHeaderLabels(["Label", "Ver", "Score", "Vector"])
        self.hist_tbl.setAlternatingRowColors(True)
        self.hist_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.hist_tbl.verticalHeader().setVisible(False)
        self.hist_tbl.horizontalHeader().setStretchLastSection(True)
        self.hist_tbl.cellDoubleClicked.connect(self._load_hist_row)
        hist_card.body.addWidget(self.hist_tbl, stretch=1)
        side.addWidget(hist_card, stretch=1)

        body_row.addLayout(side, stretch=2)
        root.addLayout(body_row, stretch=1)

        self._recalculate_from_active_tab()
        self._refresh_history()

    def _build_metric_panel(
        self,
        version: str,
        schema: dict,
        state: dict[str, str],
        btn_registry: dict[str, dict[str, QPushButton]],
    ) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(10)

        last_group = ""
        for key, meta in schema.items():
            grp = meta["group"]
            if grp != last_group:
                glbl = QLabel(grp.upper())
                glbl.setObjectName("CardTitle")
                glbl.setStyleSheet("color: #FB7185; margin-top: 4px;")
                lay.addWidget(glbl)
                last_group = grp

            mlbl = QLabel(f"{meta['name']} ({key})")
            mlbl.setToolTip(meta["description"])
            mlbl.setStyleSheet("font-size: 12px; font-weight: 600; color: #CBD5E1;")
            lay.addWidget(mlbl)

            chips_row = QHBoxLayout()
            chips_row.setSpacing(6)
            bg = QButtonGroup(self)
            bg.setExclusive(True)
            btn_registry[key] = {}
            for opt_code, (opt_label, opt_desc) in meta["options"].items():
                btn = QPushButton(f"{opt_label} ({opt_code})")
                btn.setObjectName("MetricChip")
                btn.setCheckable(True)
                btn.setToolTip(opt_desc)
                if state.get(key) == opt_code:
                    btn.setChecked(True)
                btn.clicked.connect(
                    lambda _checked, v=version, k=key, c=opt_code, st=state: self._on_metric_click(v, k, c, st)
                )
                bg.addButton(btn)
                btn_registry[key][opt_code] = btn
                chips_row.addWidget(btn)
            chips_row.addStretch()
            lay.addLayout(chips_row)

        lay.addStretch()
        scroll.setWidget(inner)
        return scroll

    def _on_metric_click(self, version: str, key: str, code: str, state: dict[str, str]) -> None:
        state[key] = code
        self.lbl_explain.setText(explain_metric(version, key, code))
        self._recalculate_from_active_tab()

    def _recalculate_from_active_tab(self) -> None:
        if self.tabs.currentIndex() == 0:
            vec = build_cvss31_vector(self._v31_vals)
        else:
            vec = build_cvss40_vector(self._v40_vals)
        self._apply_vector(vec, sync_buttons=False)

    def load_vector(self, vector: str) -> None:
        self.inp_vector.setText(vector.strip())
        self._apply_vector(vector.strip(), sync_buttons=True)

    def _parse_manual_vector(self) -> None:
        vec = self.inp_vector.text().strip()
        self._apply_vector(vec, sync_buttons=True)

    def _apply_vector(self, vec: str, sync_buttons: bool) -> None:
        try:
            res = calculate_cvss(vec)
        except ValueError as exc:
            self.lbl_valid.setText(f"Invalid vector: {exc}")
            self.lbl_valid.setStyleSheet("color: #EF4444; font-size: 12px;")
            return
        self._last_result = res
        self.inp_vector.setText(res.vector_string)
        self.lbl_valid.setText(f"Valid CVSS {res.version} vector")
        self.lbl_valid.setStyleSheet("color: #22C55E; font-size: 12px;")
        self.gauge.set_score(res.base_score, res.severity, res.version)

        details = []
        if res.exploitability_subscore is not None:
            details.append(f"Exploitability: {res.exploitability_subscore:.2f}")
        if res.impact_subscore is not None:
            details.append(f"Impact: {res.impact_subscore:.2f}")
        if res.nomenclature:
            details.append(f"Nomenclature: {res.nomenclature}")
        if res.macro_vector:
            details.append(f"MacroVector: {res.macro_vector}")
        self.lbl_sub.setText("  •  ".join(details) if details else f"Base Score {res.base_score:.1f} ({res.severity})")

        if sync_buttons:
            ver, metrics = parse_vector_metrics(res.vector_string)
            if ver.startswith("4"):
                self.tabs.blockSignals(True)
                self.tabs.setCurrentIndex(1)
                self.tabs.blockSignals(False)
                for k, v in metrics.items():
                    if k in self._v40_vals:
                        self._v40_vals[k] = v
                    if k in self._v40_groups and v in self._v40_groups[k]:
                        self._v40_groups[k][v].setChecked(True)
            elif ver.startswith("3"):
                self.tabs.blockSignals(True)
                self.tabs.setCurrentIndex(0)
                self.tabs.blockSignals(False)
                for k, v in metrics.items():
                    if k in self._v31_vals:
                        self._v31_vals[k] = v
                    if k in self._v31_groups and v in self._v31_groups[k]:
                        self._v31_groups[k][v].setChecked(True)

    def _copy_vector(self) -> None:
        vec = self.inp_vector.text().strip()
        if vec:
            QGuiApplication.clipboard().setText(vec)
            show_info(self, "Copied", f"Copied vector to clipboard:\n{vec}")

    def _save_history(self) -> None:
        if self._last_result is None:
            show_error(self, "Nothing to Save", "Calculate a valid CVSS vector first.")
            return
        label = self.inp_label.text().strip() or f"CVSS {self._last_result.version}"
        cve_id = label.upper() if label.upper().startswith("CVE-") else None
        self.engine.watchlist.save_cvss_calculation(
            label=label,
            cvss_version=self._last_result.version,
            vector_string=self._last_result.vector_string,
            base_score=self._last_result.base_score,
            severity=self._last_result.severity,
            cve_id=cve_id,
        )
        self._refresh_history()

    def _refresh_history(self) -> None:
        rows = self.engine.watchlist.list_cvss_history(limit=30)
        self.hist_tbl.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.hist_tbl.setItem(i, 0, QTableWidgetItem(r["label"]))
            self.hist_tbl.setItem(i, 1, QTableWidgetItem(r["cvss_version"]))
            self.hist_tbl.setItem(i, 2, make_severity_table_item(r["severity"], f"{r['base_score']:.1f}"))
            self.hist_tbl.setItem(i, 3, make_mono_item(r["vector_string"]))
        self.hist_tbl.resizeColumnsToContents()
        self.hist_tbl.horizontalHeader().setStretchLastSection(True)

    def _load_hist_row(self, row: int, _col: int) -> None:
        item = self.hist_tbl.item(row, 3)
        if item:
            self.load_vector(item.text())
