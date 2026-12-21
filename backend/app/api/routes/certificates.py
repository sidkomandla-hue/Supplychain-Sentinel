from uuid import UUID
from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.user import User, UserRole
from app.schemas.certificate import (
    CertificateVerificationResponse,
    SignedComplianceCertificate,
)
from app.services import certificate_service

router = APIRouter(prefix="/api/v1/certificates", tags=["compliance-certificates"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.get(
    "/supplier/{supplier_id}/json",
    response_model=SignedComplianceCertificate,
    status_code=status.HTTP_200_OK,
    summary="Generate a cryptographically signed IT Act §65B / NIST SSDF / EU CRA JSON compliance attestation",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_supplier_certificate_json(
    supplier_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SignedComplianceCertificate:
    return certificate_service.generate_supplier_certificate(
        db=db,
        supplier_id=supplier_id,
        issued_by_user=current_user.username,
    )


@router.get(
    "/supplier/{supplier_id}/pdf",
    status_code=status.HTTP_200_OK,
    summary="Download a cryptographically signed IT Act §65B / NIST SSDF / EU CRA PDF compliance certificate",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_supplier_certificate_pdf(
    supplier_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    signed_cert = certificate_service.generate_supplier_certificate(
        db=db,
        supplier_id=supplier_id,
        issued_by_user=current_user.username,
    )
    pdf_bytes = certificate_service.render_certificate_pdf(signed_cert)
    filename = f"TrustVerify_Compliance_65B_{signed_cert.attestation.supplier_code}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-TrustVerify-Certificate-Id": signed_cert.attestation.certificate_id,
            "X-TrustVerify-Payload-SHA256": signed_cert.payload_sha256,
        },
    )


@router.post(
    "/verify",
    response_model=CertificateVerificationResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify cryptographic SHA-256 digest and HMAC-SHA256 digital signature of a compliance attestation",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def verify_certificate(
    signed_cert: SignedComplianceCertificate,
) -> CertificateVerificationResponse:
    return certificate_service.verify_signed_certificate(signed_cert)
