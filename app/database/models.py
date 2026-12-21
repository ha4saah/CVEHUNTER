"""SQLAlchemy ORM models for CVEHUNTER persistent storage."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SchemaMigration(Base):
    __tablename__ = "schema_migrations"

    version = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    applied_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class CVERecord(Base):
    __tablename__ = "cve_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(512), nullable=False, default="")
    description = Column(Text, nullable=False, default="")
    source = Column(String(64), nullable=False, default="NVD")
    vuln_status = Column(String(64), nullable=False, default="Unknown")

    published_date = Column(DateTime(timezone=True), nullable=True, index=True)
    last_modified_date = Column(DateTime(timezone=True), nullable=True, index=True)

    cvss_version = Column(String(16), nullable=True)
    cvss_score = Column(Float, nullable=True, index=True)
    severity = Column(String(24), nullable=False, default="UNKNOWN", index=True)
    cvss_vector = Column(String(256), nullable=True)
    cvss_metrics_json = Column(Text, nullable=False, default="[]")

    cwe_ids_json = Column(Text, nullable=False, default="[]")
    fixed_versions_json = Column(Text, nullable=False, default="[]")
    remediation = Column(Text, nullable=False, default="")
    raw_json = Column(Text, nullable=True)

    is_kev = Column(Boolean, nullable=False, default=False, index=True)
    bookmarked = Column(Boolean, nullable=False, default=False, index=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    affected_products = relationship(
        "AffectedProduct",
        back_populates="cve_record",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        Index("ix_cve_severity_score", "severity", "cvss_score"),
        Index("ix_cve_pub_mod", "published_date", "last_modified_date"),
    )


class AffectedProduct(Base):
    __tablename__ = "affected_products"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_record_id = Column(
        Integer, ForeignKey("cve_records.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_id = Column(String(32), nullable=False, index=True)
    vendor = Column(String(128), nullable=False, default="", index=True)
    product = Column(String(256), nullable=False, default="", index=True)
    cpe_criteria = Column(String(512), nullable=False, default="")
    part = Column(String(8), nullable=False, default="a")
    target_version = Column(String(128), nullable=False, default="*")
    version_start_including = Column(String(128), nullable=True)
    version_start_excluding = Column(String(128), nullable=True)
    version_end_including = Column(String(128), nullable=True)
    version_end_excluding = Column(String(128), nullable=True)
    os_target = Column(String(128), nullable=True)
    config_group = Column(Integer, nullable=False, default=0)
    config_operator = Column(String(16), nullable=False, default="OR")
    vulnerable = Column(Boolean, nullable=False, default=True)

    cve_record = relationship("CVERecord", back_populates="affected_products")

    __table_args__ = (Index("ix_affected_vendor_product", "vendor", "product"),)


class CPERecord(Base):
    __tablename__ = "cpe_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cpe_uri = Column(String(512), unique=True, nullable=False, index=True)
    part = Column(String(8), nullable=False, default="a")
    vendor = Column(String(128), nullable=False, default="", index=True)
    product = Column(String(256), nullable=False, default="", index=True)
    version = Column(String(128), nullable=False, default="*")
    title = Column(String(512), nullable=False, default="")
    source = Column(String(64), nullable=False, default="derived")
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_cpe_vendor_product", "vendor", "product"),)


class KEVEntry(Base):
    __tablename__ = "kev_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String(32), unique=True, nullable=False, index=True)
    vendor_project = Column(String(256), nullable=False, default="", index=True)
    product = Column(String(256), nullable=False, default="", index=True)
    vulnerability_name = Column(String(512), nullable=False, default="")
    date_added = Column(String(32), nullable=False, default="", index=True)
    short_description = Column(Text, nullable=False, default="")
    required_action = Column(Text, nullable=False, default="")
    due_date = Column(String(32), nullable=False, default="", index=True)
    known_ransomware_campaign_use = Column(String(64), nullable=False, default="Unknown", index=True)
    notes = Column(Text, nullable=False, default="")
    cwes_json = Column(Text, nullable=False, default="[]")
    synced_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AssessmentSession(Base):
    __tablename__ = "assessment_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(256), nullable=False)
    target = Column(String(256), nullable=False, default="")
    os_info = Column(String(256), nullable=False, default="")
    notes = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="completed", index=True)
    inventory_json = Column(Text, nullable=False, default="[]")
    summary_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    findings = relationship(
        "AssessmentFinding",
        back_populates="session",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    verifications = relationship(
        "VerificationResult",
        back_populates="session",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class AssessmentFinding(Base):
    __tablename__ = "assessment_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_id = Column(String(32), nullable=False, index=True)
    vendor = Column(String(128), nullable=False, default="")
    product = Column(String(256), nullable=False, default="")
    installed_version = Column(String(128), nullable=False, default="")
    cpe_uri = Column(String(512), nullable=False, default="")
    match_status = Column(String(48), nullable=False, default="insufficient_information", index=True)
    fixed_version = Column(String(256), nullable=False, default="")
    cvss_score = Column(Float, nullable=True, index=True)
    cvss_version = Column(String(16), nullable=True)
    cvss_vector = Column(String(256), nullable=True)
    severity = Column(String(24), nullable=False, default="UNKNOWN", index=True)
    is_kev = Column(Boolean, nullable=False, default=False)
    explanation = Column(Text, nullable=False, default="")
    remediation = Column(Text, nullable=False, default="")
    remediation_status = Column(String(32), nullable=False, default="open", index=True)
    verification_status = Column(String(32), nullable=False, default="not_tested")
    evidence_json = Column(Text, nullable=False, default="{}")
    notes = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    session = relationship("AssessmentSession", back_populates="findings")

    __table_args__ = (
        UniqueConstraint("session_id", "cve_id", "product", "installed_version", name="uq_finding_session_cve_prod"),
    )


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    finding_id = Column(
        Integer, ForeignKey("assessment_findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    target = Column(String(512), nullable=False, index=True)
    check_type = Column(String(64), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    expected_condition = Column(Text, nullable=False, default="")
    actual_observation = Column(Text, nullable=False, default="")
    result = Column(String(32), nullable=False, default="inconclusive", index=True)
    confidence = Column(String(16), nullable=False, default="medium")
    evidence_json = Column(Text, nullable=False, default="{}")
    authorized_confirmed = Column(Boolean, nullable=False, default=False)
    notes = Column(Text, nullable=False, default="")

    session = relationship("AssessmentSession", back_populates="verifications")


class ResearchReference(Base):
    __tablename__ = "research_references"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String(32), nullable=False, index=True)
    title = Column(String(512), nullable=False, default="")
    url = Column(String(1024), nullable=False)
    source = Column(String(128), nullable=False, default="NVD")
    source_type = Column(String(64), nullable=False, default="third_party", index=True)
    reliability = Column(String(32), nullable=False, default="unverified")
    description = Column(Text, nullable=False, default="")
    published_date = Column(String(64), nullable=True)
    repository = Column(String(256), nullable=True)
    unverified = Column(Boolean, nullable=False, default=True)
    bookmarked = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("cve_id", "url", name="uq_ref_cve_url"),)


class WatchlistItem(Base):
    __tablename__ = "watchlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    entry_type = Column(String(32), nullable=False, index=True)  # cve | vendor | product | severity | kev
    value = Column(String(256), nullable=False)
    min_severity = Column(String(24), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    notes = Column(Text, nullable=False, default="")
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    last_seen_signature = Column(String(256), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("entry_type", "value", name="uq_watch_type_value"),)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(256), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(24), nullable=False, default="INFO", index=True)
    category = Column(String(48), nullable=False, default="system", index=True)
    related_cve_id = Column(String(32), nullable=True, index=True)
    is_read = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class UserNote(Base):
    __tablename__ = "user_notes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    entity_type = Column(String(32), nullable=False, index=True)  # cve | assessment | finding | verification | cvss
    entity_id = Column(String(128), nullable=False, index=True)
    content = Column(Text, nullable=False, default="")
    tags = Column(String(256), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    __table_args__ = (Index("ix_note_entity", "entity_type", "entity_id"),)


class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, nullable=False, default="")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class APICache(Base):
    __tablename__ = "api_cache"

    cache_key = Column(String(512), primary_key=True)
    source = Column(String(64), nullable=False, index=True)
    payload_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class CVSSHistory(Base):
    __tablename__ = "cvss_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    label = Column(String(256), nullable=False, default="")
    cve_id = Column(String(32), nullable=True, index=True)
    cvss_version = Column(String(16), nullable=False)
    vector_string = Column(String(256), nullable=False)
    base_score = Column(Float, nullable=False)
    severity = Column(String(24), nullable=False)
    notes = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
