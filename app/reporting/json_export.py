"""JSON and CSV report exporters with CSV formula-injection neutralization."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _csv_safe(value: Any) -> str:
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def generate_json_report(bundle: dict[str, Any], output_path: Path) -> Path:
    session = bundle["session"]
    metadata = bundle.get("metadata") or {}
    payload = {
        "schema_version": "1.0",
        "generator": "CVEHUNTER — Vulnerability Intelligence & Assessment Framework",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_metadata": {
            "title": metadata.get("title") or f"Security Assessment: {session['name']}",
            "author": metadata.get("author") or "Security Analyst",
            "organization": metadata.get("organization") or "",
            "scope": metadata.get("scope") or f"Target: {session.get('target', 'local')}",
            "methodology": metadata.get("methodology")
            or "CPE 2.3 normalization, affected version-range evaluation, NIST NVD / CISA KEV correlation, and non-destructive verification.",
            "conclusion": metadata.get("conclusion") or "",
        },
        "assessment": session,
        "cve_details": bundle.get("cve_details") or {},
    }
    output_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return output_path


def generate_csv_report(bundle: dict[str, Any], output_path: Path) -> Path:
    session = bundle["session"]
    findings = session.get("findings") or []
    fieldnames = [
        "session_name",
        "target",
        "cve_id",
        "severity",
        "cvss_score",
        "cvss_version",
        "cvss_vector",
        "match_status",
        "is_kev",
        "vendor",
        "product",
        "installed_version",
        "fixed_version",
        "cpe_uri",
        "remediation_status",
        "verification_status",
        "explanation",
        "remediation",
        "notes",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            writer.writerow(
                {
                    "session_name": _csv_safe(session.get("name")),
                    "target": _csv_safe(session.get("target")),
                    "cve_id": _csv_safe(f.get("cve_id")),
                    "severity": _csv_safe(f.get("severity")),
                    "cvss_score": _csv_safe(f.get("cvss_score")),
                    "cvss_version": _csv_safe(f.get("cvss_version")),
                    "cvss_vector": _csv_safe(f.get("cvss_vector")),
                    "match_status": _csv_safe(f.get("match_status")),
                    "is_kev": _csv_safe(f.get("is_kev")),
                    "vendor": _csv_safe(f.get("vendor")),
                    "product": _csv_safe(f.get("product")),
                    "installed_version": _csv_safe(f.get("installed_version")),
                    "fixed_version": _csv_safe(f.get("fixed_version")),
                    "cpe_uri": _csv_safe(f.get("cpe_uri")),
                    "remediation_status": _csv_safe(f.get("remediation_status")),
                    "verification_status": _csv_safe(f.get("verification_status")),
                    "explanation": _csv_safe(f.get("explanation")),
                    "remediation": _csv_safe(f.get("remediation")),
                    "notes": _csv_safe(f.get("notes")),
                }
            )
    return output_path
