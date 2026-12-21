from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field


class ThreatFeedSyncRequest(BaseModel):
    component_id: UUID | None = None
    include_nvd: bool = True
    include_osv: bool = True
    include_epss: bool = True
    live_network: bool = True


class FeedSyncRunRead(BaseModel):
    id: UUID
    feed_source: str
    status: str
    components_checked: int
    cves_ingested: int
    epss_enriched: int
    details: str | None = None
    started_at: datetime
    completed_at: datetime

    model_config = {"from_attributes": True}


class EpssEnrichmentResult(BaseModel):
    vulnerabilities_checked: int
    epss_enriched_count: int
    kev_flagged_count: int
    high_exploit_probability_count: int = Field(
        description="Vulnerabilities with EPSS >= 0.70 (70%+ 30-day exploitation probability)"
    )
    enriched_at: datetime
