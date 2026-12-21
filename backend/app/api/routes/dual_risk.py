from uuid import UUID
from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.dual_risk import (
    DualRiskAssessment,
    RiskTimelinePoint,
    SupplierDualRiskResponse,
)
from app.services import dual_risk_service

router = APIRouter(prefix="/api/v1/dual-risk", tags=["dual-axis-risk-and-confidence"])


@router.get(
    "/supplier/{supplier_id}",
    response_model=SupplierDualRiskResponse,
    summary="Get dual-axis Risk vs. Confidence assessment and historical decision timeline for a supplier",
)
def get_supplier_dual_risk(
    supplier_id: UUID,
    db: Session = Depends(get_db),
) -> SupplierDualRiskResponse:
    try:
        return dual_risk_service.get_supplier_dual_risk_response(db, supplier_id)
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))


@router.post(
    "/supplier/{supplier_id}/reevaluate",
    response_model=DualRiskAssessment,
    summary="Trigger immediate re-evaluation and record an explainable audit snapshot",
)
def reevaluate_supplier(
    supplier_id: UUID,
    trigger_event: str = "MANUAL_RE_EVALUATION",
    db: Session = Depends(get_db),
) -> DualRiskAssessment:
    try:
        return dual_risk_service.evaluate_supplier_dual_risk(
            db,
            supplier_id,
            trigger_event=trigger_event,
            custom_narrative=None,
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))


@router.get(
    "/supplier/{supplier_id}/timeline",
    response_model=list[RiskTimelinePoint],
    summary="Get chronological explainable audit timeline of score changes",
)
def get_supplier_timeline(
    supplier_id: UUID,
    db: Session = Depends(get_db),
) -> list[RiskTimelinePoint]:
    return dual_risk_service.get_supplier_timeline(db, supplier_id)
