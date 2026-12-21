from datetime import datetime, timezone
from uuid import UUID
from pydantic import BaseModel, Field


class IngestedComponentSummary(BaseModel):
    id: UUID
    component_name: str
    component_type: str
    manufacturer: str | None = None
    part_number: str | None = None
    version: str | None = None
    status: str
    is_new: bool


class SBOMIngestResponse(BaseModel):
    filename: str
    sha256_checksum: str
    format_detected: str
    spec_version: str | None = None
    supplier_id: UUID
    supplier_code: str
    supplier_name: str
    total_components_detected: int
    components_created: int
    components_existing: int
    associations_created: int
    evidence_path: str
    ingested_components: list[IngestedComponentSummary]
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvidenceFileItem(BaseModel):
    filename: str
    sha256_checksum: str
    file_size_bytes: int
    stored_at: datetime


class EvidenceVerificationResult(BaseModel):
    filename: str
    sha256_checksum: str
    evidence_file: str | None = None
    file_size_bytes: int
    is_verified: bool
    verification_status: str
    verified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
