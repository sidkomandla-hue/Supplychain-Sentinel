from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class EvidenceRecordRead(BaseModel):
    id: UUID
    supplier_id: UUID | None = None
    component_id: UUID | None = None
    evidence_type: str
    title: str
    file_path: str
    sha256_checksum: str
    file_size_bytes: int
    submitted_by: str
    validity_days_ttl: int
    submitted_at: datetime
    last_verified_at: datetime
    integrity_status: str
    freshness_score: float = Field(ge=0.0, le=100.0)
    is_expired: bool

    model_config = {"from_attributes": True}


class EvidenceVerificationResult(BaseModel):
    evidence_id: UUID
    title: str
    sha256_checksum: str
    is_valid: bool
    integrity_status: str
    message: str
    verified_at: datetime


class EvidenceSummaryResponse(BaseModel):
    total_evidence_files: int
    verified_authentic_count: int
    tampered_or_missing_count: int
    average_freshness_score: float
    stale_or_expired_count: int
    items: list[EvidenceRecordRead]
