"""Software Version Assessment workflow module."""

from __future__ import annotations

import csv
import io
import json
import logging
from typing import Any

from app.core.schemas import (
    NormalizedCVE,
    SoftwareInventoryItem,
    VersionMatchEvaluation,
)
from app.core.version_matcher import (
    build_cpe23,
    build_virtual_match_string,
    evaluate_cve_against_software,
    normalize_vendor_product,
)
from app.database.database import DatabaseManager
from app.database.models import AssessmentFinding, AssessmentSession
from app.modules.intelligence import IntelligenceService

logger = logging.getLogger("cvehunter.assessment")


class AssessmentService:
    """Matches software inventories against NVD/local CVEs using CPE & version range matching."""

    def __init__(self, db: DatabaseManager, intel: IntelligenceService) -> None:
        self.db = db
        self.intel = intel

    def _gather_candidate_cves(
        self, item: SoftwareInventoryItem, live: bool = False, max_per_item: int = 50
    ) -> tuple[list[NormalizedCVE], list[str]]:
        warnings: list[str] = []
        v_norm, p_norm = normalize_vendor_product(item.vendor, item.product)
        vmatch = build_virtual_match_string(item)

        if live:
            try:
                if vmatch:
                    fetched, _ = self.intel.nvd.search_cves(
                        virtual_match_string=vmatch,
                        results_per_page=min(max_per_item, 100),
                    )
                else:
                    fetched, _ = self.intel.nvd.search_cves(
                        keyword=f"{item.vendor} {item.product}".strip(),
                        results_per_page=min(max_per_item, 100),
                    )
                self.intel.upsert_cves(fetched)
            except Exception as exc:
                warnings.append(
                    f"Live NVD query failed for {item.product} ({exc}); evaluated against local DB only."
                )

        # Pull matching records from local DB (by product + optional vendor or keyword fallback).
        rows, _ = self.intel.search_local(
            vendor=v_norm if v_norm else "",
            product=p_norm,
            page=1,
            page_size=max_per_item,
        )
        if not rows and v_norm:
            # Retry without vendor filter in case NVD uses an alternate vendor string.
            rows, _ = self.intel.search_local(product=p_norm, page=1, page_size=max_per_item)
        if not rows:
            rows, _ = self.intel.search_local(query=item.product, page=1, page_size=max_per_item)

        cves: list[NormalizedCVE] = []
        for r in rows:
            full = self.intel.get_local_cve(r["cve_id"])
            if full is not None:
                cves.append(full)
        return cves, warnings

    def assess_inventory(
        self,
        items: list[SoftwareInventoryItem],
        session_name: str = "Software Assessment",
        target: str = "local",
        os_info: str = "",
        notes: str = "",
        live: bool = False,
        save: bool = True,
        include_not_affected: bool = False,
        max_per_item: int = 50,
    ) -> dict[str, Any]:
        """Run accurate CPE & version-range assessment across one or more software entries."""
        if not items:
            raise ValueError("Provide at least one software inventory item to assess.")

        evaluations: list[VersionMatchEvaluation] = []
        warnings: list[str] = []
        total_candidates = 0

        for item in items:
            effective_item = item.model_copy(update={"os_name": item.os_name or os_info})
            candidates, item_warnings = self._gather_candidate_cves(
                effective_item, live=live, max_per_item=max_per_item
            )
            warnings.extend(item_warnings)
            total_candidates += len(candidates)

            for cve in candidates:
                ev = evaluate_cve_against_software(effective_item, cve)
                if ev.match_status == "not_affected" and not include_not_affected:
                    continue
                evaluations.append(ev)

        # Deduplicate evaluations by (cve_id, product, installed_version).
        deduped: dict[tuple[str, str, str], VersionMatchEvaluation] = {}
        rank = {
            "confirmed_affected": 4,
            "potentially_affected": 3,
            "insufficient_information": 2,
            "not_affected": 1,
        }
        for ev in evaluations:
            key = (ev.cve_id, ev.product, ev.installed_version)
            if key not in deduped or rank.get(ev.match_status, 0) > rank.get(deduped[key].match_status, 0):
                deduped[key] = ev

        final_evals = sorted(
            deduped.values(),
            key=lambda e: (
                rank.get(e.match_status, 0),
                1 if e.is_kev else 0,
                e.cvss_score if e.cvss_score is not None else -1.0,
            ),
            reverse=True,
        )

        # Real summary statistics.
        summary = {
            "items_assessed": len(items),
            "cves_evaluated": total_candidates,
            "total_findings": len(final_evals),
            "confirmed_affected": sum(1 for e in final_evals if e.match_status == "confirmed_affected"),
            "potentially_affected": sum(1 for e in final_evals if e.match_status == "potentially_affected"),
            "not_affected": sum(1 for e in final_evals if e.match_status == "not_affected"),
            "insufficient_information": sum(1 for e in final_evals if e.match_status == "insufficient_information"),
            "critical": sum(1 for e in final_evals if e.severity == "CRITICAL" and e.match_status != "not_affected"),
            "high": sum(1 for e in final_evals if e.severity == "HIGH" and e.match_status != "not_affected"),
            "medium": sum(1 for e in final_evals if e.severity == "MEDIUM" and e.match_status != "not_affected"),
            "low": sum(1 for e in final_evals if e.severity == "LOW" and e.match_status != "not_affected"),
            "kev_count": sum(1 for e in final_evals if e.is_kev and e.match_status != "not_affected"),
            "live_mode": live,
        }

        session_id: int | None = None
        if save:
            with self.db.session() as sess:
                record = AssessmentSession(
                    name=(session_name or "Software Assessment").strip(),
                    target=(target or "local").strip(),
                    os_info=(os_info or "").strip(),
                    notes=(notes or "").strip(),
                    status="completed",
                    inventory_json=json.dumps([i.model_dump() for i in items]),
                    summary_json=json.dumps(summary),
                )
                sess.add(record)
                sess.flush()
                session_id = int(record.id)

                for ev in final_evals:
                    sess.add(
                        AssessmentFinding(
                            session_id=session_id,
                            cve_id=ev.cve_id,
                            vendor=ev.vendor,
                            product=ev.product,
                            installed_version=ev.installed_version,
                            cpe_uri=ev.cpe_uri,
                            match_status=ev.match_status,
                            fixed_version=ev.fixed_version,
                            cvss_score=ev.cvss_score,
                            cvss_version=ev.cvss_version,
                            cvss_vector=ev.cvss_vector,
                            severity=ev.severity,
                            is_kev=ev.is_kev,
                            explanation=ev.explanation,
                            remediation=ev.remediation,
                            remediation_status="open",
                            verification_status="not_tested",
                            evidence_json=json.dumps(ev.evidence),
                        )
                    )

        return {
            "session_id": session_id,
            "session_name": session_name,
            "target": target,
            "os_info": os_info,
            "summary": summary,
            "findings": [e.model_dump() for e in final_evals],
            "warnings": warnings,
            "inventory": [
                {
                    **i.model_dump(),
                    "normalized_cpe": i.cpe or build_cpe23(i.vendor, i.product, i.version),
                }
                for i in items
            ],
        }

    @staticmethod
    def parse_inventory_text(content: str, fmt: str = "auto") -> list[SoftwareInventoryItem]:
        """Parse software inventory imported from JSON or CSV."""
        text = (content or "").strip()
        if not text:
            return []
        use_json = fmt == "json" or (fmt == "auto" and text.startswith(("[", "{")))
        items: list[SoftwareInventoryItem] = []
        if use_json:
            data = json.loads(text)
            rows = data.get("inventory", data) if isinstance(data, dict) else data
            for row in rows:
                if not isinstance(row, dict) or not row.get("product"):
                    continue
                items.append(
                    SoftwareInventoryItem(
                        vendor=str(row.get("vendor") or ""),
                        product=str(row.get("product") or ""),
                        version=str(row.get("version") or ""),
                        os_name=str(row.get("os_name") or row.get("os") or ""),
                        cpe=str(row.get("cpe") or ""),
                    )
                )
        else:
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                norm = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items() if k}
                if not norm.get("product"):
                    continue
                items.append(
                    SoftwareInventoryItem(
                        vendor=norm.get("vendor", ""),
                        product=norm.get("product", ""),
                        version=norm.get("version", ""),
                        os_name=norm.get("os_name", norm.get("os", "")),
                        cpe=norm.get("cpe", ""),
                    )
                )
        return items
