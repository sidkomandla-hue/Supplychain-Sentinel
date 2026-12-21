from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class WebhookSubscriptionCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    target_url: str = Field(min_length=8, max_length=500)
    secret_token: str | None = Field(default=None, max_length=255)
    min_trust_threshold: float = Field(default=70.0, ge=0.0, le=100.0)
    alert_on_tamper: bool = True
    alert_on_critical_cve: bool = True


class WebhookSubscriptionRead(BaseModel):
    id: UUID
    name: str
    target_url: str
    min_trust_threshold: float
    alert_on_tamper: bool
    alert_on_critical_cve: bool
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ThreatAlertRead(BaseModel):
    id: UUID
    alert_type: str
    severity: str
    supplier_id: UUID | None = None
    component_id: UUID | None = None
    title: str
    message: str
    webhook_delivery_status: str
    acknowledged: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class MonitoringCycleRequest(BaseModel):
    live_network: bool = False
    dispatch_webhooks: bool = True
    default_trust_threshold: float = Field(default=70.0, ge=0.0, le=100.0)


class MonitoringCycleResult(BaseModel):
    suppliers_evaluated: int
    components_scanned: int
    evidence_checked: int
    tampered_evidence_found: int
    alerts_generated: int
    webhooks_dispatched: int
    webhooks_failed: int
    alerts: list[ThreatAlertRead]
    executed_at: datetime
