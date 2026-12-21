from datetime import datetime, timezone
from uuid import UUID, uuid4
from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RiskAuditSnapshot(Base):
    __tablename__ = "risk_audit_snapshots"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # "supplier" or "component"
    entity_id: Mapped[UUID] = mapped_column(nullable=False, index=True)

    risk_score: Mapped[float] = mapped_column(Float, nullable=False)  # 0.0 (safe) to 100.0 (critical threat)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)  # 0.0 (no evidence) to 100.0 (verified)
    freshness_score: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)  # 0.0 to 100.0

    quadrant: Mapped[str] = mapped_column(String(32), nullable=False)
    # VERIFIED_THREAT (High Risk, High Conf)
    # DECEPTIVE_BLIND_SPOT (Low Risk, Low Conf)
    # SUSPECTED_DANGER (High Risk, Low Conf)
    # VERIFIED_ASSURANCE (Low Risk, High Conf)

    trigger_event: Mapped[str] = mapped_column(String(64), nullable=False)  # "INITIAL_ASSESSMENT", "SBOM_INGESTION", "CVE_DETECTED", "EVIDENCE_EXPIRED", "PATCH_APPLIED"
    explanation_narrative: Mapped[str] = mapped_column(Text, nullable=False)

    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
