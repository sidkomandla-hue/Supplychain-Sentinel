import hashlib
import os
from datetime import datetime, timezone
from uuid import UUID, uuid4
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    supplier_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("suppliers.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    component_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("components.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)  # SBOM_CYCLONEDX, SBOM_SPDX, CVE_SCAN, HBOM_AUDIT, SECURITY_AUDIT
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    submitted_by: Mapped[str] = mapped_column(String(128), default="system")
    validity_days_ttl: Mapped[int] = mapped_column(Integer, default=90)  # Default 90-day review interval
    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    integrity_status: Mapped[str] = mapped_column(
        String(32),
        default="VERIFIED_AUTHENTIC",
        nullable=False,
    )  # VERIFIED_AUTHENTIC, TAMPERED_OR_CORRUPT, UNVERIFIED

    def calculate_freshness(self, as_of: datetime | None = None) -> float:
        """
        Calculate evidence freshness score (0.0 to 100.0) based on age vs. TTL.
        Linear decay: 100% on day 0, down to 0% when age >= validity_days_ttl.
        """
        now = as_of or datetime.now(timezone.utc)
        submitted = self.submitted_at
        if submitted.tzinfo is None:
            submitted = submitted.replace(tzinfo=timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        age_seconds = (now - submitted).total_seconds()
        age_days = max(0.0, age_seconds / 86400.0)

        if self.validity_days_ttl <= 0:
            return 100.0

        freshness = max(0.0, 100.0 * (1.0 - (age_days / float(self.validity_days_ttl))))
        return round(freshness, 1)

    @property
    def is_expired(self) -> bool:
        return self.calculate_freshness() <= 0.0

    def verify_disk_integrity(self) -> tuple[bool, str]:
        """Verify the physical file on disk matches its cryptographic SHA-256 fingerprint."""
        if not os.path.exists(self.file_path):
            self.integrity_status = "FILE_MISSING"
            return False, "File missing from disk"

        hasher = hashlib.sha256()
        try:
            with open(self.file_path, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            current_hash = hasher.hexdigest()
            if current_hash.lower() == self.sha256_checksum.lower():
                self.integrity_status = "VERIFIED_AUTHENTIC"
                self.last_verified_at = datetime.now(timezone.utc)
                return True, "Integrity verified: SHA-256 matches"
            else:
                self.integrity_status = "TAMPERED_OR_CORRUPT"
                self.last_verified_at = datetime.now(timezone.utc)
                return False, f"Hash mismatch: Expected {self.sha256_checksum[:8]}... got {current_hash[:8]}..."
        except Exception as exc:
            self.integrity_status = "VERIFY_ERROR"
            return False, str(exc)
