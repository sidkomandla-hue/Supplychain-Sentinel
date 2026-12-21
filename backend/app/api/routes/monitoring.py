from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_admin, require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.schemas.monitoring import (
    MonitoringCycleRequest,
    MonitoringCycleResult,
    ThreatAlertRead,
    WebhookSubscriptionCreate,
    WebhookSubscriptionRead,
)
from app.services import monitoring_service

router = APIRouter(prefix="/api/v1/monitoring", tags=["continuous-monitoring-and-webhooks"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "/run-cycle",
    response_model=MonitoringCycleResult,
    status_code=status.HTTP_200_OK,
    summary="Execute continuous threat monitoring sweep (feeds + vault tamper audit + threshold alerts)",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def run_monitoring_cycle(
    payload: MonitoringCycleRequest | None = None,
    db: Session = Depends(get_db),
) -> MonitoringCycleResult:
    req = payload or MonitoringCycleRequest()
    return monitoring_service.run_monitoring_cycle(
        db=db,
        live_network=req.live_network,
        dispatch_webhooks=req.dispatch_webhooks,
        default_trust_threshold=req.default_trust_threshold,
    )


@router.get(
    "/alerts",
    response_model=list[ThreatAlertRead],
    summary="List continuous monitoring security alerts",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_alerts(
    unacknowledged_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[ThreatAlertRead]:
    return monitoring_service.list_alerts(
        db=db,
        unacknowledged_only=unacknowledged_only,
        limit=limit,
    )


@router.patch(
    "/alerts/{alert_id}/acknowledge",
    response_model=ThreatAlertRead,
    summary="Acknowledge a threat alert",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def acknowledge_alert(
    alert_id: UUID,
    db: Session = Depends(get_db),
) -> ThreatAlertRead:
    return monitoring_service.acknowledge_alert(db, alert_id)


@router.post(
    "/webhooks",
    response_model=WebhookSubscriptionRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register an HMAC-SHA256 signed outbound webhook subscription",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def create_webhook(
    payload: WebhookSubscriptionCreate,
    db: Session = Depends(get_db),
) -> WebhookSubscriptionRead:
    return monitoring_service.create_webhook_subscription(db, payload)


@router.get(
    "/webhooks",
    response_model=list[WebhookSubscriptionRead],
    summary="List registered webhook alert subscriptions",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_webhooks(
    db: Session = Depends(get_db),
) -> list[WebhookSubscriptionRead]:
    return monitoring_service.list_webhook_subscriptions(db)


@router.delete(
    "/webhooks/{subscription_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a webhook subscription",
    dependencies=[Depends(require_admin)],
)
def delete_webhook(
    subscription_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    monitoring_service.delete_webhook_subscription(db, subscription_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
