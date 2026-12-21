"""Tests for SQLite persistence, migrations, deduplication, watchlist, and backup/restore."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import AppConfig
from app.core.cve_processor import normalize_nvd_cve
from app.core.engine import CVEHunterEngine
from app.core.schemas import SoftwareInventoryItem
from tests.test_api import SAMPLE_NVD_LOG4SHELL


def test_db_persistence_dedup_backup_restore(tmp_path: Path) -> None:
    cfg = AppConfig(data_dir=tmp_path / "data", config_dir=tmp_path / "cfg")
    eng = CVEHunterEngine(cfg)
    try:
        # Duplicate upserts must never create duplicate CVE rows
        cve = normalize_nvd_cve(SAMPLE_NVD_LOG4SHELL)
        eng.intel.upsert_cve(cve)
        eng.intel.upsert_cve(cve)
        assert eng.db.stats()["cve_records"] == 1

        # Bookmark & notes
        assert eng.intel.toggle_bookmark("CVE-2021-44228") is True
        nid = eng.intel.add_note("cve", "CVE-2021-44228", "Verified affected in lab container")
        notes = eng.intel.get_notes("cve", "CVE-2021-44228")
        assert len(notes) == 1 and notes[0]["id"] == nid

        # Secrets must never be stored in SQLite application_settings
        with pytest.raises(ValueError):
            eng.set_setting("NVD_API_KEY", "secret-should-fail")

        # Assessment session lifecycle
        res = eng.assessment.assess_inventory(
            items=[SoftwareInventoryItem(vendor="apache", product="log4j", version="2.14.1")],
            session_name="DB Test Session",
            target="lab-box",
            save=True,
        )
        sid = res["session_id"]
        assert sid is not None
        detail = eng.history.get_session_detail(sid)
        assert detail is not None and len(detail["findings"]) == 1
        fid = detail["findings"][0]["id"]
        eng.history.update_finding(fid, remediation_status="mitigated", notes="Upgraded to 2.17.1")
        assert eng.history.get_session_detail(sid)["findings"][0]["remediation_status"] == "mitigated"

        # Watchlist alert creation
        eng.watchlist.add_item("cve", "CVE-2021-44228")
        wres = eng.watchlist.check_watchlist(live=False)
        assert wres["alerts_created"] >= 1
        assert eng.watchlist.unread_count() >= 1
        eng.watchlist.mark_all_read()
        assert eng.watchlist.unread_count() == 0

        # Online SQLite backup
        backup_path = tmp_path / "backup.db"
        eng.db.backup(backup_path)
        assert backup_path.is_file()

        # Delete session then restore from backup and verify it returned!
        assert eng.history.delete_session(sid) is True
        assert eng.history.get_session_detail(sid) is None
        eng.db.restore(backup_path)
        assert eng.history.get_session_detail(sid) is not None

        # Idempotent migrations re-run
        assert eng.db.initialize() == []
    finally:
        eng.close()
