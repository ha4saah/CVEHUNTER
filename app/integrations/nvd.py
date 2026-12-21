"""NIST National Vulnerability Database (NVD) REST API 2.0 client."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import NVDConfig
from app.core.cve_processor import normalize_nvd_cve
from app.core.schemas import APIStatusResult, NormalizedCVE
from app.integrations.http_client import (
    APIError,
    SlidingWindowRateLimiter,
    fetch_json_with_retry,
)

logger = logging.getLogger("cvehunter.nvd")


class NVDClient:
    """Official NVD API 2.0 client with rate limiting and API key support."""

    def __init__(self, config: NVDConfig, api_key: str | None = None) -> None:
        self.config = config
        self.api_key = api_key
        limit = (
            config.rate_limit_authenticated if api_key else config.rate_limit_unauthenticated
        )
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=limit, window_seconds=30.0)

    def set_api_key(self, api_key: str | None) -> None:
        self.api_key = (api_key or "").strip() or None
        limit = (
            self.config.rate_limit_authenticated
            if self.api_key
            else self.config.rate_limit_unauthenticated
        )
        self.rate_limiter.configure(limit, 30.0)

    def _headers(self) -> dict[str, str]:
        if self.api_key:
            return {"apiKey": self.api_key}
        return {}

    @staticmethod
    def _format_nvd_dt(dt: datetime | str) -> str:
        if isinstance(dt, str):
            s = dt.strip()
            if "T" in s:
                return s
            return f"{s}T00:00:00.000"
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")

    def get_cve(self, cve_id: str) -> NormalizedCVE | None:
        cid = cve_id.strip().upper()
        try:
            payload, _, _ = fetch_json_with_retry(
                source="NVD",
                url=self.config.base_url,
                params={"cveId": cid},
                headers=self._headers(),
                timeout=self.config.timeout_seconds,
                max_retries=self.config.max_retries,
                rate_limiter=self.rate_limiter,
            )
        except APIError as exc:
            if exc.status_code == 404:
                return None
            raise
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return None
        return normalize_nvd_cve(vulns[0])

    def search_cves(
        self,
        keyword: str | None = None,
        cpe_name: str | None = None,
        virtual_match_string: str | None = None,
        pub_start_date: datetime | str | None = None,
        pub_end_date: datetime | str | None = None,
        last_mod_start_date: datetime | str | None = None,
        last_mod_end_date: datetime | str | None = None,
        severity: str | None = None,
        has_kev: bool = False,
        results_per_page: int = 25,
        start_index: int = 0,
    ) -> tuple[list[NormalizedCVE], int]:
        """Query NVD API 2.0 and return (normalized_cves, total_results)."""
        params: dict[str, Any] = {
            "resultsPerPage": max(1, min(int(results_per_page), 200)),
            "startIndex": max(0, int(start_index)),
        }
        if keyword and keyword.strip():
            params["keywordSearch"] = keyword.strip()
        if cpe_name and cpe_name.strip():
            params["cpeName"] = cpe_name.strip()
        elif virtual_match_string and virtual_match_string.strip():
            params["virtualMatchString"] = virtual_match_string.strip()
        if pub_start_date:
            params["pubStartDate"] = self._format_nvd_dt(pub_start_date)
        if pub_end_date:
            params["pubEndDate"] = self._format_nvd_dt(pub_end_date)
        if last_mod_start_date:
            params["lastModStartDate"] = self._format_nvd_dt(last_mod_start_date)
        if last_mod_end_date:
            params["lastModEndDate"] = self._format_nvd_dt(last_mod_end_date)
        if severity and severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            params["cvssV3Severity"] = severity.upper()
        if has_kev:
            params["hasKev"] = ""

        payload, _, _ = fetch_json_with_retry(
            source="NVD",
            url=self.config.base_url,
            params=params,
            headers=self._headers(),
            timeout=self.config.timeout_seconds,
            max_retries=self.config.max_retries,
            rate_limiter=self.rate_limiter,
        )
        vulns = payload.get("vulnerabilities") or []
        total = int(payload.get("totalResults") or len(vulns))
        items = [normalize_nvd_cve(v) for v in vulns]
        return items, total

    def fetch_recent(self, days: int = 7, limit: int = 40) -> list[NormalizedCVE]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=max(1, min(days, 120)))
        items, _ = self.search_cves(
            last_mod_start_date=start,
            last_mod_end_date=end,
            results_per_page=limit,
            start_index=0,
        )
        items.sort(
            key=lambda c: c.last_modified_date or c.published_date or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        return items

    def test_connection(self) -> APIStatusResult:
        now = datetime.now(timezone.utc)
        try:
            payload, code, latency = fetch_json_with_retry(
                source="NVD",
                url=self.config.base_url,
                params={"resultsPerPage": 1},
                headers=self._headers(),
                timeout=min(self.config.timeout_seconds, 12.0),
                max_retries=1,
                rate_limiter=self.rate_limiter,
            )
            total = payload.get("totalResults", "unknown")
            return APIStatusResult(
                source="NIST NVD 2.0",
                url=self.config.base_url,
                connected=True,
                status_code=code,
                latency_ms=round(latency, 1),
                authenticated=bool(self.api_key),
                message=f"Connected ({total} CVEs indexed upstream)"
                + (" [API key active]" if self.api_key else " [Unauthenticated: 5 req/30s]"),
                checked_at=now,
            )
        except Exception as exc:
            return APIStatusResult(
                source="NIST NVD 2.0",
                url=self.config.base_url,
                connected=False,
                authenticated=bool(self.api_key),
                message=str(exc),
                checked_at=now,
            )
