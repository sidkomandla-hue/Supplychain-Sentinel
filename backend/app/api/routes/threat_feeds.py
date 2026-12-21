from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.schemas.threat_feeds import (
    EpssEnrichmentResult,
    FeedSyncRunRead,
    ThreatFeedSyncRequest,
)
from app.services import threat_feeds_service

router = APIRouter(prefix="/api/v1/threat-feeds", tags=["threat-feeds-nvd-epss"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "/sync",
    response_model=FeedSyncRunRead,
    status_code=status.HTTP_200_OK,
    summary="Trigger live NVD 2.0, Google OSV, and FIRST.org EPSS threat feed sync",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def trigger_feed_sync(
    payload: ThreatFeedSyncRequest | None = None,
    db: Session = Depends(get_db),
) -> FeedSyncRunRead:
    req = payload or ThreatFeedSyncRequest()
    return threat_feeds_service.sync_live_threat_feeds(
        db=db,
        component_id=req.component_id,
        include_nvd=req.include_nvd,
        include_osv=req.include_osv,
        include_epss=req.include_epss,
        live_network=req.live_network,
    )


@router.post(
    "/enrich-epss",
    response_model=EpssEnrichmentResult,
    status_code=status.HTTP_200_OK,
    summary="Enrich all cataloged CVEs with FIRST.org EPSS probabilities and CISA KEV flags",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def enrich_epss(
    live_network: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> EpssEnrichmentResult:
    return threat_feeds_service.enrich_vulnerabilities_with_epss(
        db=db,
        live_network=live_network,
    )


@router.get(
    "/history",
    response_model=list[FeedSyncRunRead],
    summary="List chronological threat intelligence feed sync runs",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_feed_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> list[FeedSyncRunRead]:
    return threat_feeds_service.list_feed_sync_history(db=db, limit=limit)
