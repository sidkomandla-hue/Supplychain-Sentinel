from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class HBOMInspectionResult(BaseModel):
    component_id: UUID
    component_name: str
    component_type: str
    manufacturer: str | None = None
    part_number: str | None = None
    version: str | None = None
    supplier_name: str | None = None
    supplier_country: str | None = None
    sourcing_channel: str = Field(description="AUTHORIZED_OEM, AUTHORIZED_DISTRIBUTOR, or SECONDARY_BROKER")
    counterfeit_risk_score: float = Field(ge=0.0, le=100.0, description="Counterfeit and hardware tampering risk (0 to 100)")
    counterfeit_risk_level: str = Field(description="MINIMAL, LOW, MEDIUM, or HIGH")
    provenance_integrity: str = Field(description="VERIFIED, PARTIAL, or UNVERIFIED")
    hardware_security_features: list[str] = Field(default_factory=list)
    tampering_safeguards_advice: str
    inspected_at: datetime = Field(default_factory=datetime.utcnow)


class HBOMPlatformAuditSummary(BaseModel):
    total_hardware_components: int
    total_firmware_components: int
    authorized_sourcing_ratio: float = Field(description="Percentage of hardware sourced through verified OEMs")
    high_counterfeit_risk_count: int
    inspected_at: datetime = Field(default_factory=datetime.utcnow)
