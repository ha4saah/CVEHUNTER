"""Offline mock-based tests for NVD, MITRE, CISA KEV, GitHub integrations, and FastAPI routes."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.server import create_app
from app.config import AppConfig
from app.core.cve_processor import classify_reference, normalize_mitre_cve, normalize_nvd_cve
from app.core.engine import CVEHunterEngine
from app.integrations.http_client import APIUnavailableError

SAMPLE_NVD_LOG4SHELL = {
    "cve": {
        "id": "CVE-2021-44228",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2024-03-01T12:00:00.000",
        "vulnStatus": "Analyzed",
        "cisaExploitAdd": "2021-12-10",
        "cisaRequiredAction": "Apply updates per vendor instructions.",
        "cisaVulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "descriptions": [
            {"lang": "en", "value": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features allow RCE."}
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "baseScore": 10.0,
                        "baseSeverity": "CRITICAL",
                    },
                    "exploitabilityScore": 3.9,
                    "impactScore": 6.0,
                }
            ]
        },
        "weaknesses": [
            {"description": [{"lang": "en", "value": "CWE-502"}]}
        ],
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "2.0",
                                "versionEndExcluding": "2.15.0",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [
            {"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "nvd", "tags": ["Vendor Advisory"]},
            {"url": "https://www.exploit-db.com/exploits/50592", "source": "nvd", "tags": ["Exploit"]},
            # Duplicate reference URL as seen in real NVD 2.0 payloads (regression test)
            {"url": "https://www.exploit-db.com/exploits/50592", "source": "nvd-dup", "tags": ["Exploit"]},
        ],
    }
}

SAMPLE_MITRE_CVE = {
    "cveMetadata": {
        "cveId": "CVE-2024-6387",
        "state": "PUBLISHED",
        "datePublished": "2024-07-01T10:00:00Z",
        "dateUpdated": "2024-07-02T12:00:00Z",
    },
    "containers": {
        "cna": {
            "title": "OpenSSH regreSSHion signal handler race",
            "descriptions": [{"lang": "en", "value": "Signal handler race condition in OpenSSH sshd."}],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-362"}]}],
            "affected": [
                {
                    "vendor": "OpenBSD",
                    "product": "OpenSSH",
                    "versions": [{"version": "8.5p1", "lessThan": "9.8p1", "status": "affected"}],
                }
            ],
            "metrics": [
                {
                    "cvssV3_1": {
                        "version": "3.1",
                        "baseScore": 8.1,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                }
            ],
            "references": [{"url": "https://www.openssh.com/txt/release-9.8", "tags": ["vendor-advisory"]}],
        }
    },
}

SAMPLE_KEV = {
    "catalogVersion": "2026.12.20",
    "dateReleased": "2026-12-20T00:00:00.000Z",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j",
            "vulnerabilityName": "Apache Log4j2 RCE",
            "dateAdded": "2021-12-10",
            "shortDescription": "Log4j2 JNDI injection.",
            "requiredAction": "Upgrade to 2.17.1 or later.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-502"],
        }
    ],
}


def _make_engine(tmp_path: Path) -> CVEHunterEngine:
    cfg = AppConfig(data_dir=tmp_path / "data", config_dir=tmp_path / "cfg")
    return CVEHunterEngine(cfg)


def test_normalize_nvd_and_mitre() -> None:
    nvd = normalize_nvd_cve(SAMPLE_NVD_LOG4SHELL)
    assert nvd.cve_id == "CVE-2021-44228"
    assert nvd.cvss_score == 10.0
    assert nvd.severity == "CRITICAL"
    assert nvd.is_kev is True
    assert nvd.fixed_versions == ["2.15.0"]
    assert "CWE-502" in nvd.cwe_ids
    assert any(r.source_type == "exploit_poc" and r.unverified for r in nvd.references)

    mitre = normalize_mitre_cve(SAMPLE_MITRE_CVE)
    assert mitre.cve_id == "CVE-2024-6387"
    assert mitre.cvss_score == 8.1
    assert mitre.fixed_versions == ["9.8p1"]
    assert "CWE-362" in mitre.cwe_ids


def test_reference_classification_safety() -> None:
    st, rel, unv, repo = classify_reference("https://github.com/example/CVE-2021-44228-poc", [], "GitHub")
    assert st == "exploit_poc"
    assert rel == "unverified"
    assert unv is True
    assert repo == "example/CVE-2021-44228-poc"


def test_nvd_mitre_fallback_and_kev_sync(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        with patch.object(eng.nvd, "get_cve", side_effect=APIUnavailableError("NVD", "down")), \
             patch.object(eng.mitre, "get_cve", return_value=normalize_mitre_cve(SAMPLE_MITRE_CVE)):
            cve = eng.intel.get_cve("CVE-2024-6387", live=True)
            assert cve is not None
            assert cve.source == "MITRE"
            assert cve.cvss_score == 8.1

        with patch.object(eng.kev, "fetch_catalog", return_value=SAMPLE_KEV):
            sync = eng.intel.sync_cisa_kev()
            assert sync["added"] == 1
            assert sync["total"] == 1

        # Upsert NVD record and confirm KEV flag persists automatically
        eng.intel.upsert_cve(normalize_nvd_cve(SAMPLE_NVD_LOG4SHELL))
        stored = eng.intel.get_local_cve("CVE-2021-44228")
        assert stored is not None and stored.is_kev is True

        # Offline fallback on live search failure returns local records + warning
        with patch.object(eng.nvd, "search_cves", side_effect=httpx.ConnectError("offline")):
            rows, total, warn = eng.intel.search_live_and_index(query="Log4j")
            assert total == 1
            assert rows[0]["cve_id"] == "CVE-2021-44228"
            assert warn is not None and "unavailable" in warn.lower()
    finally:
        eng.close()


def test_fastapi_endpoints(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    eng.intel.upsert_cve(normalize_nvd_cve(SAMPLE_NVD_LOG4SHELL))
    app = create_app(eng)
    client = TestClient(app)
    try:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        assert r.json()["database"]["cve_records"] == 1

        c = client.post("/api/v1/cvss/calculate", json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"})
        assert c.status_code == 200
        assert c.json()["base_score"] == 10.0

        # Active check without confirmation must return HTTP 403
        v = client.post("/api/v1/verify/headers", json={"url": "http://127.0.0.1:8000", "confirmed_authorized": False})
        assert v.status_code == 403

        a = client.post(
            "/api/v1/assessments",
            json={
                "session_name": "API Test",
                "target": "lab",
                "items": [{"vendor": "apache", "product": "log4j", "version": "2.14.1"}],
            },
        )
        assert a.status_code == 200
        assert a.json()["summary"]["confirmed_affected"] == 1
    finally:
        eng.close()
