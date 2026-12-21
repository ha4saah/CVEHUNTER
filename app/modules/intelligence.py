"""CVE & CISA KEV Intelligence service with local caching, indexing, and real dashboard analytics."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, asc, desc, func, or_, select

from app.core.cve_processor import parse_iso_datetime
from app.core.schemas import (
    AffectedProductRange,
    CVSSMetricSummary,
    NormalizedCVE,
    ReferenceItem,
)
from app.database.database import DatabaseManager
from app.database.models import (
    APICache,
    AffectedProduct,
    AssessmentFinding,
    AssessmentSession,
    CPERecord,
    CVERecord,
    KEVEntry,
    ResearchReference,
    UserNote,
)
from app.integrations.cisa_kev import CISAKEVClient
from app.integrations.http_client import APIError
from app.integrations.mitre import MitreCVEClient
from app.integrations.nvd import NVDClient

logger = logging.getLogger("cvehunter.intelligence")

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def is_valid_cve_id(value: str) -> bool:
    return bool(_CVE_ID_RE.match((value or "").strip()))


class IntelligenceService:
    """Coordinates NVD, MITRE, CISA KEV, local SQLite indexing, notes, and dashboard metrics."""

    def __init__(
        self,
        db: DatabaseManager,
        nvd: NVDClient,
        kev: CISAKEVClient,
        mitre: MitreCVEClient,
        cache_ttl_seconds: int = 3600,
    ) -> None:
        self.db = db
        self.nvd = nvd
        self.kev = kev
        self.mitre = mitre
        self.cache_ttl_seconds = cache_ttl_seconds

    # --- Persistence helpers ---

    def _row_to_normalized(self, row: CVERecord, refs: list[ResearchReference] | None = None) -> NormalizedCVE:
        metrics_raw = json.loads(row.cvss_metrics_json or "[]")
        metrics = [CVSSMetricSummary(**m) for m in metrics_raw if isinstance(m, dict)]
        cwes = json.loads(row.cwe_ids_json or "[]")
        fixed = json.loads(row.fixed_versions_json or "[]")
        affected = [
            AffectedProductRange(
                vendor=ap.vendor,
                product=ap.product,
                cpe_criteria=ap.cpe_criteria,
                part=ap.part,
                target_version=ap.target_version,
                version_start_including=ap.version_start_including,
                version_start_excluding=ap.version_start_excluding,
                version_end_including=ap.version_end_including,
                version_end_excluding=ap.version_end_excluding,
                os_target=ap.os_target,
                config_group=ap.config_group,
                config_operator=ap.config_operator,
                vulnerable=ap.vulnerable,
            )
            for ap in (row.affected_products or [])
        ]
        ref_items = [
            ReferenceItem(
                cve_id=r.cve_id,
                title=r.title,
                url=r.url,
                source=r.source,
                source_type=r.source_type,
                reliability=r.reliability,
                description=r.description,
                published_date=r.published_date,
                repository=r.repository,
                unverified=r.unverified,
                bookmarked=r.bookmarked,
            )
            for r in (refs or [])
        ]
        return NormalizedCVE(
            cve_id=row.cve_id,
            title=row.title,
            description=row.description,
            source=row.source,
            vuln_status=row.vuln_status,
            published_date=row.published_date,
            last_modified_date=row.last_modified_date,
            cvss_version=row.cvss_version,
            cvss_score=row.cvss_score,
            severity=row.severity,  # type: ignore[arg-type]
            cvss_vector=row.cvss_vector,
            cvss_metrics=metrics,
            cwe_ids=cwes,
            affected_products=affected,
            fixed_versions=fixed,
            references=ref_items,
            remediation=row.remediation,
            is_kev=row.is_kev,
        )

    def upsert_cve(self, item: NormalizedCVE) -> CVERecord:
        """Insert or update a normalized CVE record without creating duplicates."""
        cid = item.cve_id.strip().upper()
        with self.db.session() as sess:
            kev_exists = (
                sess.scalar(select(KEVEntry.id).where(KEVEntry.cve_id == cid)) is not None
            )
            is_kev = item.is_kev or kev_exists

            row = sess.scalar(select(CVERecord).where(CVERecord.cve_id == cid))
            if row is None:
                row = CVERecord(cve_id=cid)
                sess.add(row)

            # Avoid overwriting rich NVD CVSS/CPE data with sparser fallback data.
            is_downgrade = (
                row.source == "NVD"
                and item.source == "MITRE"
                and row.affected_products
                and not item.affected_products
            )
            if not is_downgrade:
                row.title = item.title or row.title or cid
                row.description = item.description or row.description
                row.source = item.source or row.source
                row.vuln_status = item.vuln_status or row.vuln_status
                row.published_date = item.published_date or row.published_date
                row.last_modified_date = item.last_modified_date or row.last_modified_date
                if item.cvss_score is not None or row.cvss_score is None:
                    row.cvss_version = item.cvss_version
                    row.cvss_score = item.cvss_score
                    row.severity = item.severity
                    row.cvss_vector = item.cvss_vector
                    row.cvss_metrics_json = json.dumps([m.model_dump() for m in item.cvss_metrics])
                if item.cwe_ids:
                    row.cwe_ids_json = json.dumps(item.cwe_ids)
                if item.fixed_versions:
                    row.fixed_versions_json = json.dumps(item.fixed_versions)
                if item.remediation:
                    row.remediation = item.remediation
                if item.raw_payload is not None:
                    row.raw_json = json.dumps(item.raw_payload)[:200_000]

            row.is_kev = is_kev
            sess.flush()

            # Refresh affected products if present in incoming item.
            if item.affected_products and not is_downgrade:
                for old in list(row.affected_products):
                    sess.delete(old)
                sess.flush()
                seen_cpes: set[str] = set()
                for ap in item.affected_products:
                    sess.add(
                        AffectedProduct(
                            cve_record_id=row.id,
                            cve_id=cid,
                            vendor=ap.vendor,
                            product=ap.product,
                            cpe_criteria=ap.cpe_criteria,
                            part=ap.part,
                            target_version=ap.target_version,
                            version_start_including=ap.version_start_including,
                            version_start_excluding=ap.version_start_excluding,
                            version_end_including=ap.version_end_including,
                            version_end_excluding=ap.version_end_excluding,
                            os_target=ap.os_target,
                            config_group=ap.config_group,
                            config_operator=ap.config_operator,
                            vulnerable=ap.vulnerable,
                        )
                    )
                    if ap.cpe_criteria and ap.cpe_criteria not in seen_cpes:
                        seen_cpes.add(ap.cpe_criteria)
                        existing_cpe = sess.scalar(
                            select(CPERecord).where(CPERecord.cpe_uri == ap.cpe_criteria)
                        )
                        if existing_cpe is None:
                            sess.add(
                                CPERecord(
                                    cpe_uri=ap.cpe_criteria,
                                    part=ap.part,
                                    vendor=ap.vendor,
                                    product=ap.product,
                                    version=ap.target_version,
                                    title=f"{ap.vendor}:{ap.product}",
                                    source=item.source,
                                )
                            )

            # Upsert references without duplicates (including duplicates inside a single NVD payload).
            seen_urls: set[str] = set()
            for ref in item.references:
                norm_url = (ref.url or "").strip()[:1024]
                if not norm_url or norm_url in seen_urls:
                    continue
                seen_urls.add(norm_url)
                existing_ref = sess.scalar(
                    select(ResearchReference).where(
                        and_(
                            ResearchReference.cve_id == cid,
                            ResearchReference.url == norm_url,
                        )
                    )
                )
                if existing_ref is None:
                    sess.add(
                        ResearchReference(
                            cve_id=cid,
                            title=(ref.title or "")[:512],
                            url=norm_url,
                            source=(ref.source or "NVD")[:128],
                            source_type=(ref.source_type or "third_party")[:64],
                            reliability=(ref.reliability or "unverified")[:32],
                            description=ref.description or "",
                            published_date=ref.published_date,
                            repository=ref.repository,
                            unverified=bool(ref.unverified),
                            bookmarked=bool(ref.bookmarked),
                        )
                    )

            sess.flush()
            sess.expunge(row)
            return row

    def upsert_cves(self, items: list[NormalizedCVE]) -> int:
        count = 0
        for item in items:
            if item.cve_id:
                self.upsert_cve(item)
                count += 1
        return count

    # --- Cache helpers ---

    def _get_cache(self, key: str) -> Any | None:
        now = datetime.now(timezone.utc)
        with self.db.session() as sess:
            entry = sess.scalar(select(APICache).where(APICache.cache_key == key))
            if entry is None:
                return None
            exp = entry.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                sess.delete(entry)
                return None
            try:
                return json.loads(entry.payload_json)
            except ValueError:
                return None

    def _set_cache(self, key: str, source: str, payload: Any, ttl_seconds: int | None = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.cache_ttl_seconds
        exp = datetime.now(timezone.utc) + timedelta(seconds=ttl)
        raw = json.dumps(payload, default=str)
        with self.db.session() as sess:
            entry = sess.scalar(select(APICache).where(APICache.cache_key == key))
            if entry is None:
                sess.add(
                    APICache(
                        cache_key=key,
                        source=source,
                        payload_json=raw,
                        expires_at=exp,
                    )
                )
            else:
                entry.payload_json = raw
                entry.expires_at = exp
                entry.created_at = datetime.now(timezone.utc)

    def clear_cache(self) -> int:
        with self.db.session() as sess:
            rows = sess.scalars(select(APICache)).all()
            n = len(rows)
            for r in rows:
                sess.delete(r)
            return n

    # --- CVE Lookup & Search ---

    def get_cve(self, cve_id: str, live: bool = False) -> NormalizedCVE | None:
        """Retrieve a CVE from local DB, optionally querying NVD (with MITRE fallback)."""
        cid = cve_id.strip().upper()
        if not is_valid_cve_id(cid):
            raise ValueError(f"Invalid CVE identifier format: '{cve_id}'. Expected CVE-YYYY-NNNN.")

        if not live:
            local = self.get_local_cve(cid)
            if local is not None:
                return local

        # Try NVD first, then MITRE CVE Services API fallback.
        fetched: NormalizedCVE | None = None
        errors: list[str] = []
        try:
            fetched = self.nvd.get_cve(cid)
        except Exception as exc:
            errors.append(str(exc))
            logger.warning("NVD lookup failed for %s: %s", cid, exc)

        if fetched is None:
            try:
                fetched = self.mitre.get_cve(cid)
            except Exception as exc:
                errors.append(str(exc))
                logger.warning("MITRE lookup failed for %s: %s", cid, exc)

        if fetched is not None:
            self.upsert_cve(fetched)
            return self.get_local_cve(cid)

        # Offline fallback to local record if live request failed.
        local = self.get_local_cve(cid)
        if local is not None:
            return local
        if errors:
            raise APIError("CVE-Lookup", f"Unable to retrieve {cid}: {'; '.join(errors)}")
        return None

    def get_local_cve(self, cve_id: str) -> NormalizedCVE | None:
        cid = cve_id.strip().upper()
        with self.db.session() as sess:
            row = sess.scalar(select(CVERecord).where(CVERecord.cve_id == cid))
            if row is None:
                return None
            refs = sess.scalars(
                select(ResearchReference)
                .where(ResearchReference.cve_id == cid)
                .order_by(desc(ResearchReference.bookmarked), asc(ResearchReference.source_type))
            ).all()
            return self._row_to_normalized(row, list(refs))

    def search_local(
        self,
        query: str = "",
        cve_id: str = "",
        vendor: str = "",
        product: str = "",
        severity: str | None = None,
        min_score: float | None = None,
        max_score: float | None = None,
        vuln_status: str | None = None,
        kev_only: bool = False,
        bookmarked_only: bool = False,
        pub_start: str | None = None,
        pub_end: str | None = None,
        mod_start: str | None = None,
        mod_end: str | None = None,
        sort_by: str = "date_desc",
        page: int = 1,
        page_size: int = 25,
    ) -> tuple[list[dict[str, Any]], int]:
        """Search locally indexed CVEs with full filtering, sorting, and pagination."""
        conditions = []

        if cve_id and cve_id.strip():
            conditions.append(CVERecord.cve_id.ilike(f"%{cve_id.strip()}%"))
        if query and query.strip():
            q = f"%{query.strip()}%"
            conditions.append(
                or_(
                    CVERecord.cve_id.ilike(q),
                    CVERecord.title.ilike(q),
                    CVERecord.description.ilike(q),
                    CVERecord.cwe_ids_json.ilike(q),
                )
            )
        if severity and severity.upper() not in {"ALL", ""}:
            conditions.append(CVERecord.severity == severity.upper())
        if min_score is not None:
            conditions.append(CVERecord.cvss_score >= float(min_score))
        if max_score is not None:
            conditions.append(CVERecord.cvss_score <= float(max_score))
        if vuln_status and vuln_status.upper() not in {"ALL", ""}:
            conditions.append(CVERecord.vuln_status.ilike(f"%{vuln_status.strip()}%"))
        if kev_only:
            conditions.append(CVERecord.is_kev.is_(True))
        if bookmarked_only:
            conditions.append(CVERecord.bookmarked.is_(True))

        if pub_start:
            dt = parse_iso_datetime(pub_start)
            if dt:
                conditions.append(CVERecord.published_date >= dt)
        if pub_end:
            dt = parse_iso_datetime(pub_end)
            if dt:
                conditions.append(CVERecord.published_date <= dt + timedelta(days=1))
        if mod_start:
            dt = parse_iso_datetime(mod_start)
            if dt:
                conditions.append(CVERecord.last_modified_date >= dt)
        if mod_end:
            dt = parse_iso_datetime(mod_end)
            if dt:
                conditions.append(CVERecord.last_modified_date <= dt + timedelta(days=1))

        if (vendor and vendor.strip()) or (product and product.strip()):
            sub_conds = []
            if vendor and vendor.strip():
                sub_conds.append(AffectedProduct.vendor.ilike(f"%{vendor.strip().replace(' ', '_')}%"))
            if product and product.strip():
                sub_conds.append(AffectedProduct.product.ilike(f"%{product.strip().replace(' ', '_')}%"))
            subq = select(AffectedProduct.cve_record_id).where(and_(*sub_conds))
            conditions.append(CVERecord.id.in_(subq))

        order_map = {
            "date_desc": desc(CVERecord.published_date),
            "date_asc": asc(CVERecord.published_date),
            "modified_desc": desc(CVERecord.last_modified_date),
            "score_desc": desc(func.coalesce(CVERecord.cvss_score, -1.0)),
            "score_asc": asc(func.coalesce(CVERecord.cvss_score, 99.0)),
            "cve_asc": asc(CVERecord.cve_id),
            "cve_desc": desc(CVERecord.cve_id),
        }
        order_col = order_map.get(sort_by, desc(CVERecord.published_date))

        stmt = select(CVERecord)
        count_stmt = select(func.count()).select_from(CVERecord)
        if conditions:
            stmt = stmt.where(and_(*conditions))
            count_stmt = count_stmt.where(and_(*conditions))

        offset = max(0, (max(1, page) - 1) * page_size)
        stmt = stmt.order_by(order_col, desc(CVERecord.cve_id)).offset(offset).limit(page_size)

        with self.db.session() as sess:
            total = int(sess.scalar(count_stmt) or 0)
            rows = sess.scalars(stmt).all()
            results: list[dict[str, Any]] = []
            for r in rows:
                vendors = sorted({ap.vendor for ap in r.affected_products if ap.vendor})
                products = sorted({ap.product for ap in r.affected_products if ap.product})
                results.append(
                    {
                        "cve_id": r.cve_id,
                        "title": r.title,
                        "description": r.description,
                        "source": r.source,
                        "vuln_status": r.vuln_status,
                        "published_date": r.published_date.isoformat() if r.published_date else "",
                        "last_modified_date": r.last_modified_date.isoformat() if r.last_modified_date else "",
                        "cvss_version": r.cvss_version or "",
                        "cvss_score": r.cvss_score,
                        "severity": r.severity,
                        "cvss_vector": r.cvss_vector or "",
                        "cwe_ids": json.loads(r.cwe_ids_json or "[]"),
                        "vendors": vendors[:6],
                        "products": products[:6],
                        "is_kev": bool(r.is_kev),
                        "bookmarked": bool(r.bookmarked),
                    }
                )
        return results, total

    def search_live_and_index(
        self,
        query: str = "",
        cve_id: str = "",
        vendor: str = "",
        product: str = "",
        severity: str | None = None,
        kev_only: bool = False,
        pub_start: str | None = None,
        pub_end: str | None = None,
        mod_start: str | None = None,
        mod_end: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[dict[str, Any]], int, str | None]:
        """Search NVD API 2.0 live, persist results locally, and fall back to local DB on failure."""
        if cve_id and is_valid_cve_id(cve_id):
            try:
                cve = self.get_cve(cve_id, live=True)
                if cve is None:
                    return [], 0, None
                rows, total = self.search_local(cve_id=cve.cve_id, page=1, page_size=1)
                return rows, total, None
            except Exception as exc:
                rows, total = self.search_local(cve_id=cve_id, page=1, page_size=page_size)
                return rows, total, f"Live API unavailable (showing local cache): {exc}"

        keyword_parts = [p.strip() for p in (query, vendor, product) if p and p.strip()]
        keyword = " ".join(keyword_parts)
        virtual_match = ""
        if vendor and product:
            v_norm = vendor.strip().lower().replace(" ", "_")
            p_norm = product.strip().lower().replace(" ", "_")
            virtual_match = f"cpe:2.3:a:{v_norm}:{p_norm}"

        start_index = max(0, (max(1, page) - 1) * page_size)
        try:
            items, total_remote = self.nvd.search_cves(
                keyword=keyword if not virtual_match else (query or None),
                virtual_match_string=virtual_match or None,
                pub_start_date=pub_start or None,
                pub_end_date=pub_end or None,
                last_mod_start_date=mod_start or None,
                last_mod_end_date=mod_end or None,
                severity=severity if severity and severity.upper() != "ALL" else None,
                has_kev=kev_only,
                results_per_page=page_size,
                start_index=start_index,
            )
            self.upsert_cves(items)
            cids = [i.cve_id for i in items]
            if not cids:
                return [], total_remote, None
            with self.db.session() as sess:
                rows = sess.scalars(select(CVERecord).where(CVERecord.cve_id.in_(cids))).all()
                by_id = {r.cve_id: r for r in rows}
                out: list[dict[str, Any]] = []
                for cid in cids:
                    r = by_id.get(cid)
                    if not r:
                        continue
                    out.append(
                        {
                            "cve_id": r.cve_id,
                            "title": r.title,
                            "description": r.description,
                            "source": r.source,
                            "vuln_status": r.vuln_status,
                            "published_date": r.published_date.isoformat() if r.published_date else "",
                            "last_modified_date": r.last_modified_date.isoformat() if r.last_modified_date else "",
                            "cvss_version": r.cvss_version or "",
                            "cvss_score": r.cvss_score,
                            "severity": r.severity,
                            "cvss_vector": r.cvss_vector or "",
                            "cwe_ids": json.loads(r.cwe_ids_json or "[]"),
                            "vendors": sorted({ap.vendor for ap in r.affected_products if ap.vendor})[:6],
                            "products": sorted({ap.product for ap in r.affected_products if ap.product})[:6],
                            "is_kev": bool(r.is_kev),
                            "bookmarked": bool(r.bookmarked),
                        }
                    )
            return out, total_remote, None
        except Exception as exc:
            logger.warning("Live NVD search failed: %s", exc)
            rows, total_local = self.search_local(
                query=query,
                cve_id=cve_id,
                vendor=vendor,
                product=product,
                severity=severity,
                kev_only=kev_only,
                pub_start=pub_start,
                pub_end=pub_end,
                mod_start=mod_start,
                mod_end=mod_end,
                page=page,
                page_size=page_size,
            )
            return rows, total_local, f"Live NVD API unavailable (showing {total_local} local record(s)): {exc}"

    def sync_recent_nvd(self, days: int = 7, limit: int = 40) -> int:
        items = self.nvd.fetch_recent(days=days, limit=limit)
        return self.upsert_cves(items)

    # --- Bookmarks & Notes ---

    def toggle_bookmark(self, cve_id: str) -> bool:
        cid = cve_id.strip().upper()
        with self.db.session() as sess:
            row = sess.scalar(select(CVERecord).where(CVERecord.cve_id == cid))
            if row is None:
                raise KeyError(f"CVE not found in local database: {cid}")
            row.bookmarked = not bool(row.bookmarked)
            return bool(row.bookmarked)

    def get_notes(self, entity_type: str, entity_id: str) -> list[dict[str, Any]]:
        with self.db.session() as sess:
            rows = sess.scalars(
                select(UserNote)
                .where(and_(UserNote.entity_type == entity_type, UserNote.entity_id == str(entity_id)))
                .order_by(desc(UserNote.updated_at))
            ).all()
            return [
                {
                    "id": r.id,
                    "entity_type": r.entity_type,
                    "entity_id": r.entity_id,
                    "content": r.content,
                    "tags": r.tags,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                }
                for r in rows
            ]

    def add_note(self, entity_type: str, entity_id: str, content: str, tags: str = "") -> int:
        text = (content or "").strip()
        if not text:
            raise ValueError("Note content cannot be empty.")
        with self.db.session() as sess:
            note = UserNote(
                entity_type=entity_type,
                entity_id=str(entity_id),
                content=text,
                tags=(tags or "").strip(),
            )
            sess.add(note)
            sess.flush()
            return int(note.id)

    def delete_note(self, note_id: int) -> None:
        with self.db.session() as sess:
            note = sess.get(UserNote, note_id)
            if note is not None:
                sess.delete(note)

    # --- CISA KEV Intelligence ---

    def sync_cisa_kev(self) -> dict[str, Any]:
        """Download and synchronize the official CISA KEV catalog into SQLite."""
        payload = self.kev.fetch_catalog()
        vulns = payload.get("vulnerabilities") or []
        catalog_version = str(payload.get("catalogVersion") or "unknown")
        date_released = str(payload.get("dateReleased") or "")
        source_url = str(payload.get("_source_url") or "")

        added = 0
        updated = 0
        new_cve_ids: list[str] = []

        with self.db.session() as sess:
            existing_map = {
                e.cve_id: e for e in sess.scalars(select(KEVEntry)).all()
            }
            for v in vulns:
                cid = str(v.get("cveID") or "").strip().upper()
                if not cid:
                    continue
                cwes = v.get("cwes") or []
                entry = existing_map.get(cid)
                if entry is None:
                    entry = KEVEntry(cve_id=cid)
                    sess.add(entry)
                    added += 1
                    new_cve_ids.append(cid)
                else:
                    updated += 1
                entry.vendor_project = str(v.get("vendorProject") or "")
                entry.product = str(v.get("product") or "")
                entry.vulnerability_name = str(v.get("vulnerabilityName") or "")
                entry.date_added = str(v.get("dateAdded") or "")
                entry.short_description = str(v.get("shortDescription") or "")
                entry.required_action = str(v.get("requiredAction") or "")
                entry.due_date = str(v.get("dueDate") or "")
                entry.known_ransomware_campaign_use = str(
                    v.get("knownRansomwareCampaignUse") or "Unknown"
                )
                entry.notes = str(v.get("notes") or "")
                entry.cwes_json = json.dumps(cwes)
                entry.synced_at = datetime.now(timezone.utc)

            # Flag matching local CVE records.
            if existing_map or new_cve_ids:
                all_kev_ids = set(existing_map.keys()) | set(new_cve_ids)
                local_cves = sess.scalars(
                    select(CVERecord).where(CVERecord.cve_id.in_(list(all_kev_ids)))
                ).all()
                for lc in local_cves:
                    lc.is_kev = True
                local_findings = sess.scalars(
                    select(AssessmentFinding).where(AssessmentFinding.cve_id.in_(list(all_kev_ids)))
                ).all()
                for lf in local_findings:
                    lf.is_kev = True

        return {
            "total": len(vulns),
            "added": added,
            "updated": updated,
            "new_cve_ids": new_cve_ids[:50],
            "catalog_version": catalog_version,
            "date_released": date_released,
            "source_url": source_url,
        }

    def search_kev(
        self,
        query: str = "",
        vendor: str = "",
        product: str = "",
        ransomware_only: bool = False,
        only_in_assessments: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        conds = []
        if query and query.strip():
            q = f"%{query.strip()}%"
            conds.append(
                or_(
                    KEVEntry.cve_id.ilike(q),
                    KEVEntry.vulnerability_name.ilike(q),
                    KEVEntry.short_description.ilike(q),
                    KEVEntry.product.ilike(q),
                    KEVEntry.vendor_project.ilike(q),
                )
            )
        if vendor and vendor.strip():
            conds.append(KEVEntry.vendor_project.ilike(f"%{vendor.strip()}%"))
        if product and product.strip():
            conds.append(KEVEntry.product.ilike(f"%{product.strip()}%"))
        if ransomware_only:
            conds.append(KEVEntry.known_ransomware_campaign_use.ilike("known"))

        with self.db.session() as sess:
            assessed_ids = set(sess.scalars(select(AssessmentFinding.cve_id).distinct()).all())
            if only_in_assessments:
                if not assessed_ids:
                    return []
                conds.append(KEVEntry.cve_id.in_(list(assessed_ids)))

            stmt = select(KEVEntry)
            if conds:
                stmt = stmt.where(and_(*conds))
            stmt = stmt.order_by(desc(KEVEntry.date_added), desc(KEVEntry.cve_id)).limit(limit)
            rows = sess.scalars(stmt).all()
            return [
                {
                    "cve_id": r.cve_id,
                    "vendor_project": r.vendor_project,
                    "product": r.product,
                    "vulnerability_name": r.vulnerability_name,
                    "date_added": r.date_added,
                    "short_description": r.short_description,
                    "required_action": r.required_action,
                    "due_date": r.due_date,
                    "known_ransomware_campaign_use": r.known_ransomware_campaign_use,
                    "notes": r.notes,
                    "cwes": json.loads(r.cwes_json or "[]"),
                    "in_assessments": r.cve_id in assessed_ids,
                }
                for r in rows
            ]

    def get_kev_entry(self, cve_id: str) -> dict[str, Any] | None:
        cid = cve_id.strip().upper()
        with self.db.session() as sess:
            r = sess.scalar(select(KEVEntry).where(KEVEntry.cve_id == cid))
            if r is None:
                return None
            return {
                "cve_id": r.cve_id,
                "vendor_project": r.vendor_project,
                "product": r.product,
                "vulnerability_name": r.vulnerability_name,
                "date_added": r.date_added,
                "short_description": r.short_description,
                "required_action": r.required_action,
                "due_date": r.due_date,
                "known_ransomware_campaign_use": r.known_ransomware_campaign_use,
                "notes": r.notes,
                "cwes": json.loads(r.cwes_json or "[]"),
            }

    def kev_summary(self) -> dict[str, int]:
        with self.db.session() as sess:
            total = int(sess.scalar(select(func.count()).select_from(KEVEntry)) or 0)
            ransomware = int(
                sess.scalar(
                    select(func.count())
                    .select_from(KEVEntry)
                    .where(KEVEntry.known_ransomware_campaign_use.ilike("known"))
                )
                or 0
            )
            assessed_ids = set(sess.scalars(select(AssessmentFinding.cve_id).distinct()).all())
            matched = 0
            if assessed_ids:
                matched = int(
                    sess.scalar(
                        select(func.count())
                        .select_from(KEVEntry)
                        .where(KEVEntry.cve_id.in_(list(assessed_ids)))
                    )
                    or 0
                )
        return {"total": total, "ransomware": ransomware, "matched_in_assessments": matched}

    # --- Dashboard real metrics (ZERO hardcoded stats) ---

    def dashboard_metrics(self) -> dict[str, Any]:
        with self.db.session() as sess:
            total_cves = int(sess.scalar(select(func.count()).select_from(CVERecord)) or 0)
            sev_rows = sess.execute(
                select(CVERecord.severity, func.count()).group_by(CVERecord.severity)
            ).all()
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0, "UNKNOWN": 0}
            for sev, cnt in sev_rows:
                key = str(sev or "UNKNOWN").upper()
                severity_counts[key] = severity_counts.get(key, 0) + int(cnt)

            kev_total = int(sess.scalar(select(func.count()).select_from(KEVEntry)) or 0)
            assessment_total = int(sess.scalar(select(func.count()).select_from(AssessmentSession)) or 0)

            recent_cves = sess.scalars(
                select(CVERecord)
                .order_by(desc(func.coalesce(CVERecord.published_date, CVERecord.created_at)))
                .limit(8)
            ).all()
            updated_cves = sess.scalars(
                select(CVERecord)
                .order_by(desc(func.coalesce(CVERecord.last_modified_date, CVERecord.updated_at)))
                .limit(8)
            ).all()
            recent_assessments = sess.scalars(
                select(AssessmentSession).order_by(desc(AssessmentSession.created_at)).limit(6)
            ).all()

            top_products_rows = sess.execute(
                select(AffectedProduct.vendor, AffectedProduct.product, func.count(func.distinct(AffectedProduct.cve_id)))
                .where(AffectedProduct.vulnerable.is_(True))
                .group_by(AffectedProduct.vendor, AffectedProduct.product)
                .order_by(desc(func.count(func.distinct(AffectedProduct.cve_id))))
                .limit(8)
            ).all()

            # Activity timeline: count assessments & indexed CVEs per day for last 14 days.
            today = datetime.now(timezone.utc).date()
            start_day = today - timedelta(days=13)
            timeline: list[dict[str, Any]] = []
            day_map: dict[str, dict[str, Any]] = {}
            for offset in range(14):
                d = start_day + timedelta(days=offset)
                iso = d.isoformat()
                day_map[iso] = {"date": iso, "label": d.strftime("%m/%d"), "cves": 0, "assessments": 0}
                timeline.append(day_map[iso])

            recent_sess_dates = sess.scalars(
                select(AssessmentSession.created_at).where(
                    AssessmentSession.created_at >= datetime(start_day.year, start_day.month, start_day.day, tzinfo=timezone.utc)
                )
            ).all()
            for dt in recent_sess_dates:
                key = dt.date().isoformat()
                if key in day_map:
                    day_map[key]["assessments"] += 1

            recent_cve_dates = sess.scalars(
                select(CVERecord.created_at).where(
                    CVERecord.created_at >= datetime(start_day.year, start_day.month, start_day.day, tzinfo=timezone.utc)
                )
            ).all()
            for dt in recent_cve_dates:
                key = dt.date().isoformat()
                if key in day_map:
                    day_map[key]["cves"] += 1

            return {
                "total_cves": total_cves,
                "severity_counts": severity_counts,
                "kev_total": kev_total,
                "assessment_total": assessment_total,
                "recent_cves": [
                    {
                        "cve_id": r.cve_id,
                        "title": r.title,
                        "severity": r.severity,
                        "cvss_score": r.cvss_score,
                        "is_kev": bool(r.is_kev),
                        "published_date": r.published_date.strftime("%Y-%m-%d") if r.published_date else "—",
                    }
                    for r in recent_cves
                ],
                "updated_cves": [
                    {
                        "cve_id": r.cve_id,
                        "title": r.title,
                        "severity": r.severity,
                        "cvss_score": r.cvss_score,
                        "last_modified_date": r.last_modified_date.strftime("%Y-%m-%d") if r.last_modified_date else "—",
                    }
                    for r in updated_cves
                ],
                "recent_assessments": [
                    {
                        "id": a.id,
                        "name": a.name,
                        "target": a.target,
                        "status": a.status,
                        "created_at": a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "—",
                        "summary": json.loads(a.summary_json or "{}"),
                    }
                    for a in recent_assessments
                ],
                "top_products": [
                    {"label": f"{v}:{p}" if v else p, "count": int(cnt)}
                    for v, p, cnt in top_products_rows
                ],
                "timeline": timeline,
            }
