"""Tests for PDF, HTML (XSS-safe), JSON, and CSV (formula-safe) report generation."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from pypdf import PdfReader

from app.config import AppConfig
from app.core.cve_processor import normalize_nvd_cve
from app.core.engine import CVEHunterEngine
from app.core.schemas import SoftwareInventoryItem
from tests.test_api import SAMPLE_NVD_LOG4SHELL


def test_all_report_formats(tmp_path: Path) -> None:
    cfg = AppConfig(data_dir=tmp_path / "data", config_dir=tmp_path / "cfg")
    eng = CVEHunterEngine(cfg)
    try:
        eng.intel.upsert_cve(normalize_nvd_cve(SAMPLE_NVD_LOG4SHELL))
        res = eng.assessment.assess_inventory(
            items=[SoftwareInventoryItem(vendor="apache", product="log4j", version="2.14.1")],
            session_name="Report <script>alert(1)</script> Test",
            target="=HYPERLINK(\"http://evil.invalid\")",
            os_info="Kali Linux",
            save=True,
        )
        sid = res["session_id"]
        assert sid is not None

        pdf_path = eng.export_report(sid, tmp_path / "out.pdf", fmt="pdf", metadata={"author": "QA Engineer"})
        assert pdf_path.is_file() and pdf_path.stat().st_size > 2000
        reader = PdfReader(str(pdf_path))
        assert len(reader.pages) >= 2
        text = "\n".join(p.extract_text() or "" for p in reader.pages)
        assert "CVE-2021-44228" in text

        html_path = eng.export_report(sid, tmp_path / "out.html", fmt="html")
        html = html_path.read_text(encoding="utf-8")
        assert "CVE-2021-44228" in html
        # Confirm Jinja2 autoescape neutralized raw HTML tags
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

        json_path = eng.export_report(sid, tmp_path / "out.json", fmt="json")
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["assessment"]["findings"][0]["cve_id"] == "CVE-2021-44228"

        csv_path = eng.export_report(sid, tmp_path / "out.csv", fmt="csv")
        with csv_path.open("r", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 1
        # Verify CSV formula-injection neutralization prefix
        assert rows[0]["target"].startswith("'=")
    finally:
        eng.close()
