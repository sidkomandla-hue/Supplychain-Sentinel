from datetime import datetime
from typing import Any
from uuid import UUID
from pydantic import BaseModel, Field


class ControlAlignmentItem(BaseModel):
    framework: str
    control_id: str
    control_name: str
    status: str  # PASS, WARN, FAIL
    evidence_note: str


class EvidenceDigestItem(BaseModel):
    evidence_id: UUID
    title: str
    evidence_type: str
    sha256_checksum: str
    integrity_status: str
    freshness_score: float
    submitted_at: datetime


class ComplianceCertificatePayload(BaseModel):
    certificate_id: str
    issued_at: datetime
    issuer: str = "SupplyChain Sentinel: TrustVerify Attestation Authority"
    issued_by_user: str = "system"
    supplier_id: UUID
    supplier_code: str
    supplier_name: str
    supplier_status: str
    country: str | None = None

    # Risk & Confidence Posture
    trust_score: float
    trust_grade: str
    security_risk_score: float
    evidence_confidence_score: float
    evidence_freshness_score: float
    dual_axis_quadrant: str
    explanation_narrative: str

    # Threat & VEX Summary
    total_components: int
    vulnerable_components: int
    active_critical_cves: int
    kev_vulnerabilities: int
    vex_mitigated_cves: int

    # Statutory & Regulatory Compliance Alignment
    overall_compliance_verdict: str  # COMPLIANT, CONDITIONALLY_COMPLIANT, NON_COMPLIANT
    section_65b_statement: str
    controls: list[ControlAlignmentItem]
    evidence_chain_of_custody: list[EvidenceDigestItem]


class SignedComplianceCertificate(BaseModel):
    attestation: ComplianceCertificatePayload
    signature_algorithm: str = "HMAC-SHA256"
    payload_sha256: str = Field(min_length=64, max_length=64)
    signature: str = Field(min_length=64, max_length=64)


class CertificateVerificationResponse(BaseModel):
    certificate_id: str
    is_authentic: bool
    status: str  # VALID_AUTHENTIC, TAMPERED_PAYLOAD, TAMPERED_SIGNATURE
    expected_payload_sha256: str
    provided_payload_sha256: str
    message: str
    verified_at: datetime
