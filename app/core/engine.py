"""Central CVEHunterEngine facade unifying DB, APIs, domain modules, and reporting."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.config import AppConfig, load_config, save_api_key_to_env_file
from app.core.schemas import APIStatusResult
from app.database.database import DatabaseManager
from app.database.models import ApplicationSetting
from app.integrations.cisa_kev import CISAKEVClient
from app.integrations.github_advisories import GitHubAdvisoryClient
from app.integrations.mitre import MitreCVEClient
from app.integrations.nvd import NVDClient
from app.modules.assessment import AssessmentService
from app.modules.exploit_intel import ExploitIntelService
from app.modules.history import HistoryService
from app.modules.intelligence import IntelligenceService
from app.modules.verification import VerificationService
from app.modules.watchlist import WatchlistService

logger = logging.getLogger("cvehunter.engine")


class CVEHunterEngine:
    """Single cohesive runtime container shared by GUI, CLI, and optional local API."""

    def __init__(self, config: AppConfig | None = None) -> None:
        self.config = config or load_config()
        self.config.ensure_directories()
        self.db = DatabaseManager(self.config.resolved_db_path)

        # Load persisted non-secret settings (e.g. safe_lab_mode, theme, poll_interval).
        stored_lab = self.get_setting("safe_lab_mode")
        if stored_lab is not None:
            self.config.safe_lab_mode = stored_lab.lower() in {"true", "1", "yes"}

        # External intelligence clients.
        self.nvd = NVDClient(self.config.nvd, api_key=self.config.nvd_api_key)
        self.kev = CISAKEVClient(self.config.cisa_kev)
        self.mitre = MitreCVEClient(self.config.mitre)
        self.github = GitHubAdvisoryClient(self.config.github, token=self.config.github_token)

        # Domain modules.
        self.intel = IntelligenceService(
            db=self.db,
            nvd=self.nvd,
            kev=self.kev,
            mitre=self.mitre,
            cache_ttl_seconds=self.config.cache_ttl_seconds,
        )
        self.assessment = AssessmentService(db=self.db, intel=self.intel)
        self.verification = VerificationService(
            db=self.db, default_safe_lab_mode=self.config.safe_lab_mode
        )
        self.exploit_intel = ExploitIntelService(
            db=self.db, intel=self.intel, github=self.github
        )
        self.history = HistoryService(db=self.db)
        self.watchlist = WatchlistService(db=self.db, intel=self.intel)

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.db.session() as sess:
            row = sess.get(ApplicationSetting, key)
            return row.value if row is not None else default

    def set_setting(self, key: str, value: str) -> None:
        if key.upper() in {"NVD_API_KEY", "GITHUB_TOKEN", "PASSWORD", "SECRET", "TOKEN"}:
            raise ValueError("Secrets must not be stored in SQLite application_settings.")
        with self.db.session() as sess:
            row = sess.get(ApplicationSetting, key)
            if row is None:
                sess.add(ApplicationSetting(key=key, value=str(value)))
            else:
                row.value = str(value)
        if key == "safe_lab_mode":
            enabled = str(value).lower() in {"true", "1", "yes"}
            self.config.safe_lab_mode = enabled
            self.verification.default_safe_lab_mode = enabled
        elif key == "theme":
            self.config.theme = str(value)
        elif key == "poll_interval_minutes":
            try:
                self.config.poll_interval_minutes = max(5, int(value))
            except ValueError:
                pass

    def all_settings(self) -> dict[str, str]:
        with self.db.session() as sess:
            rows = sess.scalars(select(ApplicationSetting)).all()
            return {r.key: r.value for r in rows}

    def configure_api_key(self, key_name: str, value: str, persist_env: bool = False) -> None:
        """Apply an API key at runtime and optionally write it to user .env (chmod 0600)."""
        clean = (value or "").strip() or None
        if persist_env:
            save_api_key_to_env_file(self.config, key_name, clean or "")
        if key_name == "NVD_API_KEY":
            self.config.nvd_api_key = clean
            self.nvd.set_api_key(clean)
        elif key_name == "GITHUB_TOKEN":
            self.config.github_token = clean
            self.github.set_token(clean)
        else:
            raise ValueError(f"Unsupported API key name: {key_name}")

    def test_all_apis(self) -> list[APIStatusResult]:
        """Execute live connectivity checks against all configured intelligence APIs."""
        return [
            self.nvd.test_connection(),
            self.kev.test_connection(),
            self.mitre.test_connection(),
            self.github.test_connection(),
        ]

    def export_report(
        self,
        session_id: int,
        output_path: Path | str,
        fmt: str = "pdf",
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        """Generate a PDF, HTML, JSON, or CSV report from a persisted assessment session."""
        from app.reporting.html import generate_html_report
        from app.reporting.json_export import generate_csv_report, generate_json_report
        from app.reporting.pdf import generate_pdf_report

        session_data = self.history.get_session_detail(session_id)
        if session_data is None:
            raise KeyError(f"Assessment session {session_id} not found.")

        # Enrich findings with full local CVE records (descriptions, CWEs, references).
        cve_details: dict[str, Any] = {}
        for f in session_data.get("findings", []):
            cid = f["cve_id"]
            if cid not in cve_details:
                local = self.intel.get_local_cve(cid)
                if local is not None:
                    cve_details[cid] = local.model_dump(mode="json")
                kev_info = self.intel.get_kev_entry(cid)
                if kev_info and cid in cve_details:
                    cve_details[cid]["kev_detail"] = kev_info

        bundle = {
            "session": session_data,
            "cve_details": cve_details,
            "metadata": metadata or {},
        }

        dest = Path(output_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fmt_low = fmt.strip().lower()
        if fmt_low == "pdf":
            return generate_pdf_report(bundle, dest)
        if fmt_low == "html":
            return generate_html_report(bundle, dest)
        if fmt_low == "json":
            return generate_json_report(bundle, dest)
        if fmt_low == "csv":
            return generate_csv_report(bundle, dest)
        raise ValueError(f"Unsupported report format '{fmt}'. Choose pdf, html, json, or csv.")

    def close(self) -> None:
        self.db.close()
