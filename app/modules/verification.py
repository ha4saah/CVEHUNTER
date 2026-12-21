"""Safe verification service persisting non-destructive check evidence in SQLite."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import desc, select

from app.core.schemas import VerificationCheckRecord
from app.core.verification import (
    audit_configuration_text,
    check_http_security_headers,
    check_service_banner,
    check_tls_configuration,
)
from app.database.database import DatabaseManager
from app.database.models import AssessmentFinding, VerificationResult


class VerificationService:
    """Executes authorized safe verification checks and stores evidence records."""

    def __init__(self, db: DatabaseManager, default_safe_lab_mode: bool = True) -> None:
        self.db = db
        self.default_safe_lab_mode = default_safe_lab_mode

    def _persist(
        self,
        records: list[VerificationCheckRecord],
        session_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self.db.session() as sess:
            for rec in records:
                row = VerificationResult(
                    session_id=session_id,
                    finding_id=finding_id,
                    target=rec.target,
                    check_type=rec.check_type,
                    timestamp=rec.timestamp,
                    expected_condition=rec.expected_condition,
                    actual_observation=rec.actual_observation,
                    result=rec.result,
                    confidence=rec.confidence,
                    evidence_json=json.dumps(rec.evidence),
                    authorized_confirmed=rec.authorized_confirmed,
                    notes=rec.notes,
                )
                sess.add(row)
                sess.flush()
                out.append(
                    {
                        "id": row.id,
                        **rec.model_dump(mode="json"),
                    }
                )
            if finding_id is not None and records:
                finding = sess.get(AssessmentFinding, finding_id)
                if finding is not None:
                    finding.verification_status = records[0].result
        return out

    def run_http_headers(
        self,
        url: str,
        confirmed_authorized: bool,
        safe_lab_mode: bool | None = None,
        session_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[dict[str, Any]]:
        lab = self.default_safe_lab_mode if safe_lab_mode is None else safe_lab_mode
        records = check_http_security_headers(
            url=url, confirmed_authorized=confirmed_authorized, safe_lab_mode=lab
        )
        return self._persist(records, session_id=session_id, finding_id=finding_id)

    def run_tls_inspection(
        self,
        host: str,
        port: int = 443,
        confirmed_authorized: bool = False,
        safe_lab_mode: bool | None = None,
        session_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[dict[str, Any]]:
        lab = self.default_safe_lab_mode if safe_lab_mode is None else safe_lab_mode
        records = check_tls_configuration(
            host=host, port=port, confirmed_authorized=confirmed_authorized, safe_lab_mode=lab
        )
        return self._persist(records, session_id=session_id, finding_id=finding_id)

    def run_banner_check(
        self,
        host: str,
        port: int,
        confirmed_authorized: bool = False,
        safe_lab_mode: bool | None = None,
        session_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[dict[str, Any]]:
        lab = self.default_safe_lab_mode if safe_lab_mode is None else safe_lab_mode
        rec = check_service_banner(
            host=host, port=port, confirmed_authorized=confirmed_authorized, safe_lab_mode=lab
        )
        return self._persist([rec], session_id=session_id, finding_id=finding_id)

    def run_config_audit(
        self,
        target_name: str,
        config_text: str,
        session_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[dict[str, Any]]:
        records = audit_configuration_text(target_name=target_name, config_text=config_text)
        return self._persist(records, session_id=session_id, finding_id=finding_id)

    def list_results(self, limit: int = 100, session_id: int | None = None) -> list[dict[str, Any]]:
        with self.db.session() as sess:
            stmt = select(VerificationResult)
            if session_id is not None:
                stmt = stmt.where(VerificationResult.session_id == session_id)
            stmt = stmt.order_by(desc(VerificationResult.timestamp)).limit(limit)
            rows = sess.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "session_id": r.session_id,
                    "finding_id": r.finding_id,
                    "target": r.target,
                    "check_type": r.check_type,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else "",
                    "expected_condition": r.expected_condition,
                    "actual_observation": r.actual_observation,
                    "result": r.result,
                    "confidence": r.confidence,
                    "evidence": json.loads(r.evidence_json or "{}"),
                    "authorized_confirmed": bool(r.authorized_confirmed),
                    "notes": r.notes,
                }
                for r in rows
            ]

    def update_note(self, result_id: int, notes: str) -> None:
        with self.db.session() as sess:
            row = sess.get(VerificationResult, result_id)
            if row is not None:
                row.notes = notes
