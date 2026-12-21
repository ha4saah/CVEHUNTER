"""Watchlist monitoring, notifications, and CVSS history service."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, func, select

from app.database.database import DatabaseManager
from app.database.models import CVSSHistory, Notification, WatchlistItem
from app.modules.intelligence import IntelligenceService

logger = logging.getLogger("cvehunter.watchlist")

VALID_WATCH_TYPES = {"cve", "vendor", "product", "severity", "kev"}


class WatchlistService:
    """Monitors CVE IDs, vendors, products, severity thresholds, and CISA KEV additions."""

    def __init__(self, db: DatabaseManager, intel: IntelligenceService) -> None:
        self.db = db
        self.intel = intel

    def list_items(self) -> list[dict[str, Any]]:
        with self.db.session() as sess:
            rows = sess.scalars(select(WatchlistItem).order_by(desc(WatchlistItem.created_at))).all()
            return [
                {
                    "id": r.id,
                    "entry_type": r.entry_type,
                    "value": r.value,
                    "min_severity": r.min_severity or "",
                    "enabled": bool(r.enabled),
                    "notes": r.notes,
                    "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else "",
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                }
                for r in rows
            ]

    def add_item(
        self,
        entry_type: str,
        value: str,
        min_severity: str | None = None,
        notes: str = "",
    ) -> int:
        etype = (entry_type or "").strip().lower()
        if etype not in VALID_WATCH_TYPES:
            raise ValueError(f"Unsupported watchlist type '{entry_type}'. Choose from {sorted(VALID_WATCH_TYPES)}.")
        clean_val = (value or "").strip()
        if etype == "kev" and not clean_val:
            clean_val = "CISA-KEV-ADDITIONS"
        if not clean_val:
            raise ValueError("Watchlist value cannot be empty.")
        if etype == "cve":
            clean_val = clean_val.upper()
        elif etype == "severity":
            clean_val = clean_val.upper()

        with self.db.session() as sess:
            existing = sess.scalar(
                select(WatchlistItem).where(
                    WatchlistItem.entry_type == etype,
                    WatchlistItem.value == clean_val,
                )
            )
            if existing is not None:
                existing.enabled = True
                existing.notes = notes or existing.notes
                return int(existing.id)
            row = WatchlistItem(
                entry_type=etype,
                value=clean_val,
                min_severity=min_severity.upper() if min_severity else None,
                enabled=True,
                notes=notes.strip(),
            )
            sess.add(row)
            sess.flush()
            return int(row.id)

    def toggle_item(self, item_id: int) -> bool:
        with self.db.session() as sess:
            row = sess.get(WatchlistItem, item_id)
            if row is None:
                raise KeyError(f"Watchlist item {item_id} not found.")
            row.enabled = not bool(row.enabled)
            return bool(row.enabled)

    def remove_item(self, item_id: int) -> bool:
        with self.db.session() as sess:
            row = sess.get(WatchlistItem, item_id)
            if row is None:
                return False
            sess.delete(row)
            return True

    def create_notification(
        self,
        title: str,
        message: str,
        severity: str = "INFO",
        category: str = "watchlist",
        related_cve_id: str | None = None,
    ) -> int:
        with self.db.session() as sess:
            n = Notification(
                title=title[:256],
                message=message,
                severity=severity.upper(),
                category=category,
                related_cve_id=related_cve_id,
                is_read=False,
            )
            sess.add(n)
            sess.flush()
            return int(n.id)

    def check_watchlist(self, live: bool = False) -> dict[str, Any]:
        """Evaluate enabled watchlist rules against local or live intelligence sources."""
        alerts_created = 0
        checked = 0
        errors: list[str] = []

        with self.db.session() as sess:
            items = sess.scalars(select(WatchlistItem).where(WatchlistItem.enabled.is_(True))).all()
            work = [(i.id, i.entry_type, i.value, i.min_severity, i.last_seen_signature) for i in items]

        for wid, etype, value, min_sev, prev_sig in work:
            checked += 1
            new_sig = prev_sig
            try:
                if etype == "cve":
                    cve = self.intel.get_cve(value, live=live)
                    if cve is not None:
                        mod_str = cve.last_modified_date.isoformat() if cve.last_modified_date else ""
                        sig = f"{cve.cve_id}:{mod_str}:{cve.cvss_score}:{cve.is_kev}"
                        if prev_sig and sig != prev_sig:
                            self.create_notification(
                                title=f"Watched CVE Updated: {cve.cve_id}",
                                message=f"{cve.cve_id} changed (Score: {cve.cvss_score}, KEV: {cve.is_kev}, Modified: {mod_str[:10]}).",
                                severity=cve.severity,
                                category="cve_update",
                                related_cve_id=cve.cve_id,
                            )
                            alerts_created += 1
                        elif not prev_sig:
                            self.create_notification(
                                title=f"Baseline Recorded: {cve.cve_id}",
                                message=f"Now tracking {cve.cve_id} (Severity: {cve.severity}, Score: {cve.cvss_score}).",
                                severity=cve.severity,
                                category="watchlist",
                                related_cve_id=cve.cve_id,
                            )
                            alerts_created += 1
                        new_sig = sig

                elif etype in {"vendor", "product"}:
                    if live:
                        rows, total, err = self.intel.search_live_and_index(
                            vendor=value if etype == "vendor" else "",
                            product=value if etype == "product" else "",
                            severity=min_sev,
                            page=1,
                            page_size=10,
                        )
                        if err:
                            errors.append(err)
                    else:
                        rows, total = self.intel.search_local(
                            vendor=value if etype == "vendor" else "",
                            product=value if etype == "product" else "",
                            severity=min_sev,
                            page=1,
                            page_size=10,
                        )
                    top_id = rows[0]["cve_id"] if rows else ""
                    sig = f"{total}:{top_id}"
                    if prev_sig != sig and rows:
                        self.create_notification(
                            title=f"Watchlist Match ({etype}: {value})",
                            message=f"{total} matching CVE(s) detected; latest: {top_id} ({rows[0].get('severity', 'UNKNOWN')}).",
                            severity=str(rows[0].get("severity") or "MEDIUM"),
                            category="new_cve",
                            related_cve_id=top_id or None,
                        )
                        alerts_created += 1
                    new_sig = sig

                elif etype == "severity":
                    rows, total = self.intel.search_local(severity=value, page=1, page_size=5)
                    top_id = rows[0]["cve_id"] if rows else ""
                    sig = f"{total}:{top_id}"
                    if prev_sig != sig and total > 0:
                        self.create_notification(
                            title=f"{value} Severity Alert",
                            message=f"{total} local CVE record(s) carry {value} severity (latest: {top_id}).",
                            severity=value,
                            category="severity_alert",
                            related_cve_id=top_id or None,
                        )
                        alerts_created += 1
                    new_sig = sig

                elif etype == "kev":
                    if live:
                        sync_res = self.intel.sync_cisa_kev()
                        if sync_res["added"] > 0:
                            sample = ", ".join(sync_res["new_cve_ids"][:5])
                            self.create_notification(
                                title=f"CISA KEV Update: {sync_res['added']} new entry/entries",
                                message=f"Catalog v{sync_res['catalog_version']} added: {sample}",
                                severity="CRITICAL",
                                category="kev_update",
                                related_cve_id=sync_res["new_cve_ids"][0] if sync_res["new_cve_ids"] else None,
                            )
                            alerts_created += 1
                        new_sig = f"{sync_res['total']}:{sync_res['catalog_version']}"
                    else:
                        summary = self.intel.kev_summary()
                        sig = f"{summary['total']}"
                        if prev_sig and sig != prev_sig:
                            self.create_notification(
                                title="CISA KEV Catalog Changed",
                                message=f"Local KEV catalog now holds {summary['total']} vulnerabilities ({summary['ransomware']} ransomware-linked).",
                                severity="HIGH",
                                category="kev_update",
                            )
                            alerts_created += 1
                        new_sig = sig
            except Exception as exc:
                errors.append(f"{etype}:{value} — {exc}")
                logger.warning("Watchlist check failed for %s:%s: %s", etype, value, exc)

            with self.db.session() as sess:
                w = sess.get(WatchlistItem, wid)
                if w is not None:
                    w.last_checked_at = datetime.now(timezone.utc)
                    w.last_seen_signature = new_sig

        return {"checked": checked, "alerts_created": alerts_created, "errors": errors}

    # --- Notifications ---

    def list_notifications(self, unread_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.session() as sess:
            stmt = select(Notification)
            if unread_only:
                stmt = stmt.where(Notification.is_read.is_(False))
            stmt = stmt.order_by(desc(Notification.created_at)).limit(limit)
            rows = sess.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "title": r.title,
                    "message": r.message,
                    "severity": r.severity,
                    "category": r.category,
                    "related_cve_id": r.related_cve_id or "",
                    "is_read": bool(r.is_read),
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                }
                for r in rows
            ]

    def unread_count(self) -> int:
        with self.db.session() as sess:
            return int(
                sess.scalar(
                    select(func.count()).select_from(Notification).where(Notification.is_read.is_(False))
                )
                or 0
            )

    def mark_read(self, notification_id: int) -> None:
        with self.db.session() as sess:
            n = sess.get(Notification, notification_id)
            if n is not None:
                n.is_read = True

    def mark_all_read(self) -> int:
        with self.db.session() as sess:
            rows = sess.scalars(select(Notification).where(Notification.is_read.is_(False))).all()
            for r in rows:
                r.is_read = True
            return len(rows)

    def clear_notifications(self) -> int:
        with self.db.session() as sess:
            rows = sess.scalars(select(Notification)).all()
            n = len(rows)
            for r in rows:
                sess.delete(r)
            return n

    # --- CVSS Calculation History ---

    def save_cvss_calculation(
        self,
        label: str,
        cvss_version: str,
        vector_string: str,
        base_score: float,
        severity: str,
        cve_id: str | None = None,
        notes: str = "",
    ) -> int:
        with self.db.session() as sess:
            rec = CVSSHistory(
                label=label or f"CVSS {cvss_version} Calculation",
                cve_id=(cve_id or "").strip().upper() or None,
                cvss_version=cvss_version,
                vector_string=vector_string,
                base_score=float(base_score),
                severity=severity.upper(),
                notes=notes,
            )
            sess.add(rec)
            sess.flush()
            return int(rec.id)

    def list_cvss_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as sess:
            rows = sess.scalars(select(CVSSHistory).order_by(desc(CVSSHistory.created_at)).limit(limit)).all()
            return [
                {
                    "id": r.id,
                    "label": r.label,
                    "cve_id": r.cve_id or "",
                    "cvss_version": r.cvss_version,
                    "vector_string": r.vector_string,
                    "base_score": r.base_score,
                    "severity": r.severity,
                    "notes": r.notes,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                }
                for r in rows
            ]
