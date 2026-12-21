from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class DualRiskAssessment(BaseModel):
    supplier_id: UUID
    supplier_code: str
    supplier_name: str
    status: str
    country: str | None = None

    # Dual Scores
    security_risk_score: float = Field(ge=0.0, le=100.0, description="0 (safe) to 100 (critical security threat)")
    evidence_confidence_score: float = Field(ge=0.0, le=100.0, description="0 (unverified/no data) to 100 (high assurance)")
    evidence_freshness_score: float = Field(ge=0.0, le=100.0, description="0 (expired) to 100 (freshly verified)")

    # 4-Quadrant Category
    quadrant: str = Field(description="VERIFIED_THREAT, DECEPTIVE_BLIND_SPOT, SUSPECTED_DANGER, or VERIFIED_ASSURANCE")
    quadrant_label: str
    quadrant_description: str

    # Decision Narrative / Explainability
    explanation_narrative: str
    action_recommendation: str

    # Evidence breakdown
    total_components: int
    vulnerable_components: int
    critical_cve_count: int
    vex_mitigated_cve_count: int = 0
    evidence_files_count: int
    expired_evidence_count: int
    evaluated_at: datetime


class RiskTimelinePoint(BaseModel):
    id: UUID
    risk_score: float
    confidence_score: float
    freshness_score: float
    quadrant: str
    trigger_event: str
    explanation_narrative: str
    recorded_at: datetime

    model_config = {"from_attributes": True}


class SupplierDualRiskResponse(BaseModel):
    current_assessment: DualRiskAssessment
    timeline: list[RiskTimelinePoint]
