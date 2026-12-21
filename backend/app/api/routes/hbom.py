from uuid import UUID
from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.schemas.hbom import HBOMInspectionResult, HBOMPlatformAuditSummary
from app.services import hbom_service

router = APIRouter(prefix="/api/v1/hbom", tags=["hbom-hardware-integrity"])
READ_ROLES = (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)


@router.get(
    "/inspect/{component_id}",
    response_model=HBOMInspectionResult,
    status_code=status.HTTP_200_OK,
    summary="Inspect physical silicon hardware provenance, counterfeit risk, and tampering safeguards",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def inspect_hardware_component(
    component_id: UUID,
    db: Session = Depends(get_db),
) -> HBOMInspectionResult:
    try:
        return hbom_service.inspect_hardware_component(db, component_id)
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))


@router.get(
    "/summary",
    response_model=HBOMPlatformAuditSummary,
    status_code=status.HTTP_200_OK,
    summary="Get enterprise HBOM audit summary and verified sourcing ratio",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_hbom_summary(
    db: Session = Depends(get_db),
) -> HBOMPlatformAuditSummary:
    return hbom_service.get_hbom_audit_summary(db)
