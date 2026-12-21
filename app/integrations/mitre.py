"""MITRE CVE Services public API client (CVE Record Format v5.1)."""

from __future__ import annotations

from datetime import datetime, timezone

from app.config import MitreConfig
from app.core.cve_processor import normalize_mitre_cve
from app.core.schemas import APIStatusResult, NormalizedCVE
from app.integrations.http_client import APIError, fetch_json_with_retry


class MitreCVEClient:
    """Read-only client for public MITRE CVE Record retrieval (no API key required)."""

    def __init__(self, config: MitreConfig) -> None:
        self.config = config

    def get_cve(self, cve_id: str) -> NormalizedCVE | None:
        cid = cve_id.strip().upper()
        url = f"{self.config.base_url.rstrip('/')}/{cid}"
        try:
            payload, _, _ = fetch_json_with_retry(
                source="MITRE",
                url=url,
                timeout=self.config.timeout_seconds,
                max_retries=2,
            )
        except APIError as exc:
            if exc.status_code == 404:
                return None
            raise
        if not isinstance(payload, dict) or "cveMetadata" not in payload:
            return None
        return normalize_mitre_cve(payload)

    def test_connection(self) -> APIStatusResult:
        now = datetime.now(timezone.utc)
        test_url = f"{self.config.base_url.rstrip('/')}/CVE-2021-44228"
        try:
            payload, code, latency = fetch_json_with_retry(
                source="MITRE",
                url=test_url,
                timeout=min(self.config.timeout_seconds, 10.0),
                max_retries=1,
            )
            valid = isinstance(payload, dict) and "cveMetadata" in payload
            return APIStatusResult(
                source="MITRE CVE AWG",
                url=self.config.base_url,
                connected=valid,
                status_code=code,
                latency_ms=round(latency, 1),
                message="Connected (public CVE v5.1 record API)" if valid else "Unexpected response format",
                checked_at=now,
            )
        except Exception as exc:
            return APIStatusResult(
                source="MITRE CVE AWG",
                url=self.config.base_url,
                connected=False,
                message=str(exc),
                checked_at=now,
            )
