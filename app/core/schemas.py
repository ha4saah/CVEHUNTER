"""Canonical Pydantic schemas shared across core, API, CLI, and UI layers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
MatchStatus = Literal[
    "confirmed_affected",
    "potentially_affected",
    "not_affected",
    "insufficient_information",
]
VerificationOutcome = Literal[
    "verified",
    "potentially_vulnerable",
    "not_vulnerable",
    "inconclusive",
    "not_tested",
]


class CVSSMetricSummary(BaseModel):
    version: str
    source: str = "NVD"
    base_score: float
    severity: SeverityLevel
    vector_string: str
    exploitability_score: float | None = None
    impact_score: float | None = None


class AffectedProductRange(BaseModel):
    vendor: str = ""
    product: str = ""
    cpe_criteria: str = ""
    part: str = "a"
    target_version: str = "*"
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    os_target: str | None = None
    config_group: int = 0
    config_operator: str = "OR"
    vulnerable: bool = True


class ReferenceItem(BaseModel):
    cve_id: str = ""
    title: str = ""
    url: str
    source: str = "NVD"
    source_type: str = "third_party"  # vendor_advisory | cisa_advisory | github_advisory | exploit_poc | patch | research | third_party
    reliability: str = "unverified"   # official | high | medium | unverified
    description: str = ""
    published_date: str | None = None
    repository: str | None = None
    unverified: bool = True
    bookmarked: bool = False


class NormalizedCVE(BaseModel):
    cve_id: str
    title: str = ""
    description: str = ""
    source: str = "NVD"
    vuln_status: str = "Unknown"
    published_date: datetime | None = None
    last_modified_date: datetime | None = None
    cvss_version: str | None = None
    cvss_score: float | None = None
    severity: SeverityLevel = "UNKNOWN"
    cvss_vector: str | None = None
    cvss_metrics: list[CVSSMetricSummary] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    affected_products: list[AffectedProductRange] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[ReferenceItem] = Field(default_factory=list)
    remediation: str = ""
    is_kev: bool = False
    raw_payload: dict[str, Any] | None = None


class SoftwareInventoryItem(BaseModel):
    vendor: str = ""
    product: str
    version: str
    os_name: str = ""
    cpe: str = ""


class VersionMatchEvaluation(BaseModel):
    cve_id: str
    vendor: str
    product: str
    installed_version: str
    cpe_uri: str = ""
    match_status: MatchStatus
    fixed_version: str = ""
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    severity: SeverityLevel = "UNKNOWN"
    is_kev: bool = False
    explanation: str
    remediation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class VerificationCheckRecord(BaseModel):
    target: str
    check_type: str
    timestamp: datetime
    expected_condition: str
    actual_observation: str
    result: VerificationOutcome
    confidence: Literal["high", "medium", "low"] = "medium"
    evidence: dict[str, Any] = Field(default_factory=dict)
    authorized_confirmed: bool = False
    notes: str = ""


class APIStatusResult(BaseModel):
    source: str
    url: str
    connected: bool
    status_code: int | None = None
    latency_ms: float | None = None
    authenticated: bool = False
    message: str = ""
    checked_at: datetime
