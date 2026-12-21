"""Persistent Assessment History & Findings management service."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import and_, desc, or_, select

from app.core.cve_processor import parse_iso_datetime
from app.database.database import DatabaseManager
from app.database.models import AssessmentFinding, AssessmentSession, VerificationResult

VALID_REMEDIATION_STATUSES = {
    "open",
    "in_progress",
    "mitigated",
    "accepted_risk",
    "false_positive",
}


class HistoryService:
    """Manages saved assessment sessions, findings, remediation updates, and comments."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def list_sessions(
        self,
        query: str = "",
        severity: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        conds = []
        if query and query.strip():
            q = f"%{query.strip()}%"
            conds.append(
                or_(
                    AssessmentSession.name.ilike(q),
                    AssessmentSession.target.ilike(q),
                    AssessmentSession.os_info.ilike(q),
                    AssessmentSession.notes.ilike(q),
                )
            )
        if date_from:
            dt = parse_iso_datetime(date_from)
            if dt:
                conds.append(AssessmentSession.created_at >= dt)
        if date_to:
            dt = parse_iso_datetime(date_to)
            if dt:
                conds.append(AssessmentSession.created_at <= dt)
        if severity and severity.upper() not in {"ALL", ""}:
            subq = select(AssessmentFinding.session_id).where(
                AssessmentFinding.severity == severity.upper()
            )
            conds.append(AssessmentSession.id.in_(subq))

        with self.db.session() as sess:
            stmt = select(AssessmentSession)
            if conds:
                stmt = stmt.where(and_(*conds))
            stmt = stmt.order_by(desc(AssessmentSession.created_at)).limit(limit)
            rows = sess.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "name": r.name,
                    "target": r.target,
                    "os_info": r.os_info,
                    "notes": r.notes,
                    "status": r.status,
                    "summary": json.loads(r.summary_json or "{}"),
                    "finding_count": len(r.findings or []),
                    "verification_count": len(r.verifications or []),
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                }
                for r in rows
            ]

    def get_session_detail(self, session_id: int) -> dict[str, Any] | None:
        with self.db.session() as sess:
            r = sess.get(AssessmentSession, session_id)
            if r is None:
                return None
            findings = sorted(
                r.findings or [],
                key=lambda f: (f.cvss_score if f.cvss_score is not None else -1.0, f.cve_id),
                reverse=True,
            )
            verifs = sess.scalars(
                select(VerificationResult)
                .where(VerificationResult.session_id == session_id)
                .order_by(desc(VerificationResult.timestamp))
            ).all()
            return {
                "id": r.id,
                "name": r.name,
                "target": r.target,
                "os_info": r.os_info,
                "notes": r.notes,
                "status": r.status,
                "inventory": json.loads(r.inventory_json or "[]"),
                "summary": json.loads(r.summary_json or "{}"),
                "created_at": r.created_at.isoformat() if r.created_at else "",
                "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                "findings": [
                    {
                        "id": f.id,
                        "cve_id": f.cve_id,
                        "vendor": f.vendor,
                        "product": f.product,
                        "installed_version": f.installed_version,
                        "cpe_uri": f.cpe_uri,
                        "match_status": f.match_status,
                        "fixed_version": f.fixed_version,
                        "cvss_score": f.cvss_score,
                        "cvss_version": f.cvss_version or "",
                        "cvss_vector": f.cvss_vector or "",
                        "severity": f.severity,
                        "is_kev": bool(f.is_kev),
                        "explanation": f.explanation,
                        "remediation": f.remediation,
                        "remediation_status": f.remediation_status,
                        "verification_status": f.verification_status,
                        "evidence": json.loads(f.evidence_json or "{}"),
                        "notes": f.notes,
                    }
                    for f in findings
                ],
                "verifications": [
                    {
                        "id": v.id,
                        "target": v.target,
                        "check_type": v.check_type,
                        "timestamp": v.timestamp.isoformat() if v.timestamp else "",
                        "expected_condition": v.expected_condition,
                        "actual_observation": v.actual_observation,
                        "result": v.result,
                        "confidence": v.confidence,
                        "evidence": json.loads(v.evidence_json or "{}"),
                        "authorized_confirmed": bool(v.authorized_confirmed),
                        "notes": v.notes,
                    }
                    for v in verifs
                ],
            }

    def update_finding(
        self,
        finding_id: int,
        remediation_status: str | None = None,
        verification_status: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        with self.db.session() as sess:
            f = sess.get(AssessmentFinding, finding_id)
            if f is None:
                raise KeyError(f"Finding {finding_id} not found.")
            if remediation_status is not None:
                rs = remediation_status.strip().lower()
                if rs not in VALID_REMEDIATION_STATUSES:
                    raise ValueError(f"Invalid remediation status: {remediation_status}")
                f.remediation_status = rs
            if verification_status is not None:
                f.verification_status = verification_status.strip().lower()
            if notes is not None:
                f.notes = notes
            sess.flush()
            return {"id": f.id, "remediation_status": f.remediation_status, "verification_status": f.verification_status, "notes": f.notes}

    def update_session_notes(self, session_id: int, notes: str) -> None:
        with self.db.session() as sess:
            r = sess.get(AssessmentSession, session_id)
            if r is None:
                raise KeyError(f"Assessment session {session_id} not found.")
            r.notes = notes

    def delete_session(self, session_id: int) -> bool:
        with self.db.session() as sess:
            r = sess.get(AssessmentSession, session_id)
            if r is None:
                return False
            sess.delete(r)
            return True
