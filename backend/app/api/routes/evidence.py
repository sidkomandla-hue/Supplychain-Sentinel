from uuid import UUID
from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.evidence import (
    EvidenceSummaryResponse,
    EvidenceVerificationResult,
)
from app.services import evidence_service

router = APIRouter(prefix="/api/v1/evidence", tags=["evidence-provenance-and-integrity"])


@router.get(
    "",
    response_model=EvidenceSummaryResponse,
    summary="Get platform evidence audit summary, freshness scores, and SHA-256 integrity logs",
)
def get_evidence_summary(db: Session = Depends(get_db)) -> EvidenceSummaryResponse:
    return evidence_service.get_evidence_summary(db)


@router.post(
    "/{evidence_id}/verify",
    response_model=EvidenceVerificationResult,
    summary="Recalculate SHA-256 checksum and verify disk file integrity for an evidence item",
)
def verify_single_evidence(evidence_id: UUID, db: Session = Depends(get_db)) -> EvidenceVerificationResult:
    try:
        return evidence_service.verify_evidence_integrity(db, evidence_id)
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))


@router.post(
    "/verify-all",
    response_model=list[EvidenceVerificationResult],
    summary="Audit cryptographic integrity across all stored evidence files in the vault",
)
def verify_all_evidence(db: Session = Depends(get_db)) -> list[EvidenceVerificationResult]:
    return evidence_service.verify_all_evidence(db)
