from typing import Any
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.schemas.sbom import (
    EvidenceFileItem,
    EvidenceVerificationResult,
    SBOMIngestResponse,
)
from app.services import sbom_service

router = APIRouter(prefix="/api/v1/sbom", tags=["sbom-ingestion"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "/upload",
    response_model=SBOMIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and ingest a CycloneDX or SPDX SBOM file",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
async def upload_sbom_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> SBOMIngestResponse:
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    return sbom_service.ingest_sbom(db, raw_bytes, file.filename)


@router.post(
    "/ingest-json",
    response_model=SBOMIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest raw CycloneDX or SPDX JSON payload",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def ingest_sbom_json(
    payload: dict[str, Any],
    db: Session = Depends(get_db),
) -> SBOMIngestResponse:
    import json
    raw_bytes = json.dumps(payload).encode("utf-8")
    return sbom_service.ingest_sbom(db, raw_bytes, "api_payload_sbom.json")


@router.post(
    "/verify",
    response_model=EvidenceVerificationResult,
    status_code=status.HTTP_200_OK,
    summary="Verify an uploaded SBOM artifact against the cryptographic evidence vault",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
async def verify_sbom_file(
    file: UploadFile = File(...),
) -> EvidenceVerificationResult:
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    return sbom_service.verify_evidence_file(raw_bytes, file.filename)


@router.get(
    "/evidence",
    response_model=list[EvidenceFileItem],
    summary="List all cryptographically archived SBOM evidence artifacts",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_evidence_vault() -> list[EvidenceFileItem]:
    return sbom_service.list_evidence_vault()
