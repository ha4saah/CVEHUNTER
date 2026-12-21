"""CISA Known Exploited Vulnerabilities (KEV) Catalog integration."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from app.config import CISAKEVConfig
from app.core.schemas import APIStatusResult
from app.integrations.http_client import APIError, fetch_json_with_retry

logger = logging.getLogger("cvehunter.cisa_kev")


class CISAKEVClient:
    """Fetches the official CISA KEV JSON feed with official GitHub mirror fallback."""

    def __init__(self, config: CISAKEVConfig) -> None:
        self.config = config

    def fetch_catalog(self) -> dict[str, Any]:
        """Return parsed CISA KEV catalog JSON containing 'vulnerabilities'."""
        urls = [self.config.feed_url]
        if self.config.mirror_url and self.config.mirror_url != self.config.feed_url:
            urls.append(self.config.mirror_url)

        last_err: Exception | None = None
        for idx, url in enumerate(urls):
            label = "CISA-KEV" if idx == 0 else "CISA-KEV-Mirror"
            try:
                payload, _, _ = fetch_json_with_retry(
                    source=label,
                    url=url,
                    timeout=self.config.timeout_seconds,
                    max_retries=2,
                )
                if not isinstance(payload, dict) or "vulnerabilities" not in payload:
                    raise APIError(label, "Unexpected KEV payload structure (missing 'vulnerabilities').")
                payload["_source_url"] = url
                return payload
            except Exception as exc:
                last_err = exc
                logger.warning("[%s] Failed (%s); trying fallback if available.", label, exc)
        raise APIError("CISA-KEV", f"All KEV endpoints failed: {last_err}")

    def test_connection(self) -> APIStatusResult:
        now = datetime.now(timezone.utc)
        try:
            payload, code, latency = fetch_json_with_retry(
                source="CISA-KEV",
                url=self.config.feed_url,
                timeout=min(self.config.timeout_seconds, 12.0),
                max_retries=1,
            )
            count = len(payload.get("vulnerabilities") or [])
            ver = payload.get("catalogVersion", "unknown")
            return APIStatusResult(
                source="CISA KEV",
                url=self.config.feed_url,
                connected=True,
                status_code=code,
                latency_ms=round(latency, 1),
                message=f"Connected (catalog v{ver}, {count} exploited CVEs)",
                checked_at=now,
            )
        except Exception as exc:
            # Try official GitHub mirror.
            try:
                payload, code, latency = fetch_json_with_retry(
                    source="CISA-KEV-Mirror",
                    url=self.config.mirror_url,
                    timeout=10.0,
                    max_retries=1,
                )
                count = len(payload.get("vulnerabilities") or [])
                return APIStatusResult(
                    source="CISA KEV (Mirror)",
                    url=self.config.mirror_url,
                    connected=True,
                    status_code=code,
                    latency_ms=round(latency, 1),
                    message=f"Connected via cisagov mirror ({count} exploited CVEs)",
                    checked_at=now,
                )
            except Exception:
                return APIStatusResult(
                    source="CISA KEV",
                    url=self.config.feed_url,
                    connected=False,
                    message=str(exc),
                    checked_at=now,
                )
