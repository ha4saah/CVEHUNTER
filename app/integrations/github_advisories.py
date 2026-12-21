"""GitHub Security Advisories & reference metadata discovery client.

Strictly metadata-only: discovers advisory and public research repository links.
NEVER downloads, clones, or executes external proof-of-concept code.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.config import GitHubConfig
from app.core.schemas import APIStatusResult, ReferenceItem
from app.integrations.http_client import APIError, fetch_json_with_retry


class GitHubAdvisoryClient:
    """Queries public GitHub Advisory Database and repository metadata."""

    def __init__(self, config: GitHubConfig, token: str | None = None) -> None:
        self.config = config
        self.token = (token or "").strip() or None

    def set_token(self, token: str | None) -> None:
        self.token = (token or "").strip() or None

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def search_advisories_by_cve(self, cve_id: str, limit: int = 10) -> list[ReferenceItem]:
        cid = cve_id.strip().upper()
        url = f"{self.config.api_url.rstrip('/')}/advisories"
        payload, _, _ = fetch_json_with_retry(
            source="GitHub-Advisories",
            url=url,
            params={"cve_id": cid, "per_page": max(1, min(limit, 30))},
            headers=self._headers(),
            timeout=self.config.timeout_seconds,
            max_retries=2,
        )
        refs: list[ReferenceItem] = []
        if not isinstance(payload, list):
            return refs
        for adv in payload:
            html_url = str(adv.get("html_url") or "").strip()
            if not html_url:
                continue
            ghsa_id = str(adv.get("ghsa_id") or "")
            summary = str(adv.get("summary") or ghsa_id or cid)
            sev = str(adv.get("severity") or "").upper()
            pub = adv.get("published_at")
            refs.append(
                ReferenceItem(
                    cve_id=cid,
                    title=f"{ghsa_id}: {summary[:120]}" if ghsa_id else summary[:140],
                    url=html_url,
                    source="GitHub Security Advisory",
                    source_type="github_advisory",
                    reliability="high",
                    description=f"Severity: {sev or 'N/A'}. {str(adv.get('description') or '')[:260]}",
                    published_date=str(pub)[:10] if pub else None,
                    repository=None,
                    unverified=False,
                )
            )
            for ext_ref in (adv.get("references") or [])[:5]:
                rurl = str(ext_ref or "").strip()
                if not rurl or rurl == html_url:
                    continue
                refs.append(
                    ReferenceItem(
                        cve_id=cid,
                        title=f"GHSA Ref ({ghsa_id})",
                        url=rurl,
                        source="GitHub Advisory Reference",
                        source_type="vendor_advisory" if "advisories" in rurl.lower() else "research",
                        reliability="medium",
                        description="Referenced from GitHub Security Advisory (verify before trusting).",
                        published_date=str(pub)[:10] if pub else None,
                        unverified=True,
                    )
                )
        return refs

    def search_reference_repositories(self, cve_id: str, limit: int = 10) -> list[ReferenceItem]:
        """Search public GitHub repository metadata mentioning a CVE ID (links only!)."""
        cid = cve_id.strip().upper()
        url = f"{self.config.api_url.rstrip('/')}/search/repositories"
        try:
            payload, _, _ = fetch_json_with_retry(
                source="GitHub-Search",
                url=url,
                params={"q": f'"{cid}"', "sort": "stars", "order": "desc", "per_page": max(1, min(limit, 20))},
                headers=self._headers(),
                timeout=self.config.timeout_seconds,
                max_retries=2,
            )
        except APIError as exc:
            if exc.status_code == 422:
                return []
            raise

        refs: list[ReferenceItem] = []
        for repo in (payload.get("items") or []):
            html_url = str(repo.get("html_url") or "").strip()
            full_name = str(repo.get("full_name") or "").strip()
            if not html_url or not full_name:
                continue
            stars = int(repo.get("stargazers_count") or 0)
            desc = str(repo.get("description") or "No description provided.").strip()
            updated = str(repo.get("updated_at") or "")[:10]
            refs.append(
                ReferenceItem(
                    cve_id=cid,
                    title=f"{full_name} ({stars} ★)",
                    url=html_url,
                    source="GitHub Repository (Unverified)",
                    source_type="exploit_poc",
                    reliability="unverified",
                    description=f"UNVERIFIED external link — never execute untrusted code. {desc[:240]}",
                    published_date=updated or None,
                    repository=full_name,
                    unverified=True,
                )
            )
        return refs

    def test_connection(self) -> APIStatusResult:
        now = datetime.now(timezone.utc)
        url = f"{self.config.api_url.rstrip('/')}/advisories"
        try:
            payload, code, latency = fetch_json_with_retry(
                source="GitHub",
                url=url,
                params={"per_page": 1},
                headers=self._headers(),
                timeout=min(self.config.timeout_seconds, 10.0),
                max_retries=1,
            )
            ok = isinstance(payload, list)
            return APIStatusResult(
                source="GitHub Advisories",
                url=url,
                connected=ok,
                status_code=code,
                latency_ms=round(latency, 1),
                authenticated=bool(self.token),
                message="Connected" + (" [Token active]" if self.token else " [Public unauth rate limit]"),
                checked_at=now,
            )
        except Exception as exc:
            return APIStatusResult(
                source="GitHub Advisories",
                url=url,
                connected=False,
                authenticated=bool(self.token),
                message=str(exc),
                checked_at=now,
            )
