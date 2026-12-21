from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class VexStatementRead(BaseModel):
    id: UUID
    supplier_id: UUID | None = None
    component_id: UUID | None = None
    evidence_id: UUID | None = None
    cve_id: str
    product_name: str
    vex_format: str
    status: str
    justification: str | None = None
    impact_statement: str | None = None
    action_statement: str | None = None
    document_id: str | None = None
    author: str | None = None
    sha256_checksum: str | None = None
    stated_at: datetime
    created_at: datetime

    model_config = {"from_attributes": True}


class VexIngestResponse(BaseModel):
    vex_format: str
    document_id: str | None = None
    author: str | None = None
    sha256_checksum: str
    evidence_file_path: str
    statements_ingested: int
    components_matched: int
    mitigated_cves_count: int
    suppliers_reevaluated: list[UUID] = Field(default_factory=list)
    statements: list[VexStatementRead]
    ingested_at: datetime


class VexSummaryResponse(BaseModel):
    total_statements: int
    not_affected_count: int
    fixed_count: int
    affected_count: int
    under_investigation_count: int
    openvex_count: int
    cyclonedx_vex_count: int
    mitigated_cves_count: int
    evaluated_at: datetime
