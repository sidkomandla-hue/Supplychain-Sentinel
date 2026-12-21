from uuid import UUID
from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.schemas.vulnerability import (
    ComponentVulnerabilityScanResult,
    FullPlatformScanResult,
    SupplierRiskAssessment,
    VulnerabilitySummary,
)
from app.services import vulnerability_service

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["vulnerabilities-and-risk"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "/scan/{component_id}",
    response_model=ComponentVulnerabilityScanResult,
    status_code=status.HTTP_200_OK,
    summary="Scan a specific component for known CVEs and calculate risk score",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def scan_component(
    component_id: UUID,
    db: Session = Depends(get_db),
) -> ComponentVulnerabilityScanResult:
    return vulnerability_service.scan_component(db, component_id)


@router.post(
    "/scan-all",
    response_model=FullPlatformScanResult,
    status_code=status.HTTP_200_OK,
    summary="Scan all components in the platform and update threat telemetry",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def scan_all_components(
    db: Session = Depends(get_db),
) -> FullPlatformScanResult:
    return vulnerability_service.scan_all_components(db)


@router.get(
    "/summary",
    response_model=VulnerabilitySummary,
    summary="Get overall supply chain threat summary and trust score index",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_vulnerability_summary(
    db: Session = Depends(get_db),
) -> VulnerabilitySummary:
    return vulnerability_service.get_platform_vulnerability_summary(db)


@router.get(
    "/supplier/{supplier_id}",
    response_model=SupplierRiskAssessment,
    summary="Get dynamic Trust Score (0-100) and risk grade for a supplier",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_supplier_risk(
    supplier_id: UUID,
    db: Session = Depends(get_db),
) -> SupplierRiskAssessment:
    return vulnerability_service.get_supplier_risk_assessment(db, supplier_id)
