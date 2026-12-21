"""FastAPI routes delegating to the shared CVEHunterEngine."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.core.cvss_engine import calculate_cvss
from app.core.engine import CVEHunterEngine
from app.core.schemas import SoftwareInventoryItem
from app.core.verification import AuthorizationRequiredError, LabModeRestrictionError


class AssessmentRequest(BaseModel):
    session_name: str = "API Software Assessment"
    target: str = "local"
    os_info: str = ""
    live: bool = False
    save: bool = True
    items: list[SoftwareInventoryItem] = Field(min_length=1)


class CVSSRequest(BaseModel):
    vector: str


class VerifyHeadersRequest(BaseModel):
    url: str
    confirmed_authorized: bool = False
    safe_lab_mode: bool | None = None
    session_id: int | None = None


class VerifyTLSRequest(BaseModel):
    host: str
    port: int = 443
    confirmed_authorized: bool = False
    safe_lab_mode: bool | None = None
    session_id: int | None = None


class WatchlistCreateRequest(BaseModel):
    entry_type: str
    value: str
    min_severity: str | None = None
    notes: str = ""


def build_router(engine: CVEHunterEngine) -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    @router.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "app": engine.config.name,
            "version": engine.config.version,
            "database": engine.db.stats(),
        }

    @router.get("/dashboard")
    def dashboard() -> dict[str, Any]:
        return engine.intel.dashboard_metrics()

    @router.get("/cves")
    def search_cves(
        q: str = "",
        cve_id: str = "",
        vendor: str = "",
        product: str = "",
        severity: str | None = None,
        kev_only: bool = False,
        live: bool = False,
        page: int = Query(1, ge=1),
        page_size: int = Query(25, ge=1, le=100),
    ) -> dict[str, Any]:
        if live:
            rows, total, warning = engine.intel.search_live_and_index(
                query=q,
                cve_id=cve_id,
                vendor=vendor,
                product=product,
                severity=severity,
                kev_only=kev_only,
                page=page,
                page_size=page_size,
            )
            return {"items": rows, "total": total, "page": page, "warning": warning}
        rows, total = engine.intel.search_local(
            query=q,
            cve_id=cve_id,
            vendor=vendor,
            product=product,
            severity=severity,
            kev_only=kev_only,
            page=page,
            page_size=page_size,
        )
        return {"items": rows, "total": total, "page": page, "warning": None}

    @router.get("/cves/{cve_id}")
    def get_cve(cve_id: str, live: bool = False) -> dict[str, Any]:
        try:
            item = engine.intel.get_cve(cve_id, live=live)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=404, detail=f"{cve_id} not found.")
        return item.model_dump(mode="json")

    @router.get("/kev")
    def list_kev(
        q: str = "", vendor: str = "", product: str = "", ransomware_only: bool = False
    ) -> dict[str, Any]:
        return {
            "summary": engine.intel.kev_summary(),
            "items": engine.intel.search_kev(
                query=q, vendor=vendor, product=product, ransomware_only=ransomware_only
            ),
        }

    @router.post("/kev/sync")
    def sync_kev() -> dict[str, Any]:
        try:
            return engine.intel.sync_cisa_kev()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @router.post("/cvss/calculate")
    def calc_cvss(req: CVSSRequest) -> dict[str, Any]:
        try:
            return calculate_cvss(req.vector).to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/assessments")
    def run_assessment(req: AssessmentRequest) -> dict[str, Any]:
        try:
            return engine.assessment.assess_inventory(
                items=req.items,
                session_name=req.session_name,
                target=req.target,
                os_info=req.os_info,
                live=req.live,
                save=req.save,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/assessments")
    def list_assessments(q: str = "", severity: str | None = None) -> list[dict[str, Any]]:
        return engine.history.list_sessions(query=q, severity=severity)

    @router.get("/assessments/{session_id}")
    def get_assessment(session_id: int) -> dict[str, Any]:
        data = engine.history.get_session_detail(session_id)
        if data is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return data

    @router.delete("/assessments/{session_id}")
    def delete_assessment(session_id: int) -> dict[str, bool]:
        if not engine.history.delete_session(session_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return {"deleted": True}

    @router.post("/verify/headers")
    def verify_headers(req: VerifyHeadersRequest) -> list[dict[str, Any]]:
        try:
            return engine.verification.run_http_headers(
                url=req.url,
                confirmed_authorized=req.confirmed_authorized,
                safe_lab_mode=req.safe_lab_mode,
                session_id=req.session_id,
            )
        except AuthorizationRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (LabModeRestrictionError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/verify/tls")
    def verify_tls(req: VerifyTLSRequest) -> list[dict[str, Any]]:
        try:
            return engine.verification.run_tls_inspection(
                host=req.host,
                port=req.port,
                confirmed_authorized=req.confirmed_authorized,
                safe_lab_mode=req.safe_lab_mode,
                session_id=req.session_id,
            )
        except AuthorizationRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (LabModeRestrictionError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/watchlist")
    def get_watchlist() -> list[dict[str, Any]]:
        return engine.watchlist.list_items()

    @router.post("/watchlist")
    def add_watchlist(req: WatchlistCreateRequest) -> dict[str, int]:
        try:
            wid = engine.watchlist.add_item(req.entry_type, req.value, req.min_severity, req.notes)
            return {"id": wid}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/notifications")
    def get_notifications(unread_only: bool = False) -> list[dict[str, Any]]:
        return engine.watchlist.list_notifications(unread_only=unread_only)

    return router
