"""
SupplyChain Sentinel - Evidence Provenance, Freshness & Cryptographic Integrity Service.
Maintains tamper-evident chain of custody under NIST SP 800-161 and IT Act 2000 Section 65B.
"""

import hashlib
import os
from datetime import datetime, timezone
from uuid import UUID
import logging
from sqlalchemy.orm import Session

from app.models.evidence import EvidenceRecord
from app.schemas.evidence import (
    EvidenceRecordRead,
    EvidenceSummaryResponse,
    EvidenceVerificationResult,
)

logger = logging.getLogger(__name__)


def register_evidence(
    db: Session,
    title: str,
    file_path: str,
    evidence_type: str,
    supplier_id: UUID | None = None,
    component_id: UUID | None = None,
    submitted_by: str = "system",
    validity_days_ttl: int = 90,
) -> EvidenceRecord:
    """Calculate cryptographic SHA-256 and register non-repudiable evidence record."""
    sha256_hash = "0" * 64
    file_size = 0

    if os.path.exists(file_path):
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        sha256_hash = hasher.hexdigest()
        file_size = os.path.getsize(file_path)

    record = EvidenceRecord(
        supplier_id=supplier_id,
        component_id=component_id,
        evidence_type=evidence_type,
        title=title,
        file_path=file_path,
        sha256_checksum=sha256_hash,
        file_size_bytes=file_size,
        submitted_by=submitted_by,
        validity_days_ttl=validity_days_ttl,
        submitted_at=datetime.now(timezone.utc),
        last_verified_at=datetime.now(timezone.utc),
        integrity_status="VERIFIED_AUTHENTIC" if os.path.exists(file_path) else "FILE_MISSING",
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def verify_evidence_integrity(db: Session, evidence_id: UUID) -> EvidenceVerificationResult:
    """Perform real-time SHA-256 verification of evidence against on-disk artifact."""
    record = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not record:
        raise ValueError(f"Evidence with ID {evidence_id} not found")

    is_valid, message = record.verify_disk_integrity()
    db.commit()
    db.refresh(record)

    return EvidenceVerificationResult(
        evidence_id=record.id,
        title=record.title,
        sha256_checksum=record.sha256_checksum,
        is_valid=is_valid,
        integrity_status=record.integrity_status,
        message=message,
        verified_at=record.last_verified_at,
    )


def verify_all_evidence(db: Session) -> list[EvidenceVerificationResult]:
    """Audit all stored evidence files and report tampering or bit-rot."""
    records = db.query(EvidenceRecord).all()
    results: list[EvidenceVerificationResult] = []
    for r in records:
        is_valid, message = r.verify_disk_integrity()
        results.append(
            EvidenceVerificationResult(
                evidence_id=r.id,
                title=r.title,
                sha256_checksum=r.sha256_checksum,
                is_valid=is_valid,
                integrity_status=r.integrity_status,
                message=message,
                verified_at=r.last_verified_at,
            )
        )
    db.commit()
    return results


def get_evidence_summary(db: Session) -> EvidenceSummaryResponse:
    """Return platform-wide evidence metrics, freshness distribution, and integrity counts."""
    records = db.query(EvidenceRecord).order_by(EvidenceRecord.submitted_at.desc()).all()
    now = datetime.now(timezone.utc)

    authentic = 0
    tampered_or_missing = 0
    stale_count = 0
    total_freshness = 0.0

    items: list[EvidenceRecordRead] = []
    for r in records:
        freshness = r.calculate_freshness(now)
        total_freshness += freshness
        is_exp = r.is_expired

        if r.integrity_status == "VERIFIED_AUTHENTIC":
            authentic += 1
        else:
            tampered_or_missing += 1

        if is_exp or freshness < 30.0:
            stale_count += 1

        items.append(
            EvidenceRecordRead(
                id=r.id,
                supplier_id=r.supplier_id,
                component_id=r.component_id,
                evidence_type=r.evidence_type,
                title=r.title,
                file_path=r.file_path,
                sha256_checksum=r.sha256_checksum,
                file_size_bytes=r.file_size_bytes,
                submitted_by=r.submitted_by,
                validity_days_ttl=r.validity_days_ttl,
                submitted_at=r.submitted_at,
                last_verified_at=r.last_verified_at,
                integrity_status=r.integrity_status,
                freshness_score=freshness,
                is_expired=is_exp,
            )
        )

    avg_freshness = round(total_freshness / len(records), 1) if records else 100.0

    return EvidenceSummaryResponse(
        total_evidence_files=len(records),
        verified_authentic_count=authentic,
        tampered_or_missing_count=tampered_or_missing,
        average_freshness_score=avg_freshness,
        stale_or_expired_count=stale_count,
        items=items,
    )


def calculate_supplier_freshness(db: Session, supplier_id: UUID) -> float:
    """Calculate mean evidence freshness score for a specific supplier."""
    records = db.query(EvidenceRecord).filter(EvidenceRecord.supplier_id == supplier_id).all()
    if not records:
        return 0.0  # No evidence means 0% freshness

    now = datetime.now(timezone.utc)
    scores = [r.calculate_freshness(now) for r in records]
    return round(sum(scores) / len(scores), 1)
