from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import utc_now


class FeedSyncRun(Base):
    """Tracks NVD 2.0, Google OSV, and FIRST.org EPSS threat feed sync jobs."""

    __tablename__ = "feed_sync_runs"
    __table_args__ = (
        Index("ix_feed_sync_runs_started_at", "started_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    feed_source: Mapped[str] = mapped_column(String(64), nullable=False)  # NVD_2_0, OSV, EPSS, FULL_SYNC
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="COMPLETED")
    components_checked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cves_ingested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    epss_enriched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class WebhookSubscription(Base):
    """Stores outbound webhook targets for real-time supply chain threat alerting."""

    __tablename__ = "webhook_subscriptions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    target_url: Mapped[str] = mapped_column(String(500), nullable=False)
    secret_token: Mapped[str | None] = mapped_column(String(255), nullable=True)
    min_trust_threshold: Mapped[float] = mapped_column(Float, nullable=False, default=70.0)
    alert_on_tamper: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    alert_on_critical_cve: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


class ThreatAlert(Base):
    """Immutable log of continuous monitoring security alerts & webhook dispatches."""

    __tablename__ = "threat_alerts"
    __table_args__ = (
        Index("ix_threat_alerts_severity", "severity"),
        Index("ix_threat_alerts_created_at", "created_at"),
        Index("ix_threat_alerts_supplier_id", "supplier_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False)  # TRUST_THRESHOLD_BREACH, CRITICAL_CVE, EVIDENCE_TAMPERED, KEV_DETECTED
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="HIGH")  # CRITICAL, HIGH, MEDIUM, LOW
    supplier_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("suppliers.id", ondelete="SET NULL"),
        nullable=True,
    )
    component_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("components.id", ondelete="SET NULL"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    webhook_delivery_status: Mapped[str] = mapped_column(String(32), nullable=False, default="RECORDED")  # DELIVERED, FAILED, NO_SUBSCRIBERS, RECORDED
    acknowledged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
