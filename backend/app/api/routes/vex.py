import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.user import User, UserRole
from app.schemas.vex import (
    VexIngestResponse,
    VexStatementRead,
    VexSummaryResponse,
)
from app.services import vex_service

router = APIRouter(prefix="/api/v1/vex", tags=["vex-exploitability"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "/upload",
    response_model=VexIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and ingest an OpenVEX or CycloneDX VEX JSON attestation",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
async def upload_vex_file(
    file: UploadFile = File(...),
    supplier_id: UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VexIngestResponse:
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded VEX file is empty.",
        )

    return vex_service.ingest_vex(
        db=db,
        raw_bytes=raw_bytes,
        filename=file.filename,
        supplier_id=supplier_id,
        submitted_by=current_user.username,
    )


@router.post(
    "/ingest-json",
    response_model=VexIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest raw OpenVEX or CycloneDX VEX JSON payload",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def ingest_vex_json(
    payload: dict[str, Any],
    supplier_id: UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VexIngestResponse:
    raw_bytes = json.dumps(payload).encode("utf-8")
    return vex_service.ingest_vex(
        db=db,
        raw_bytes=raw_bytes,
        filename="api_payload_vex.json",
        supplier_id=supplier_id,
        submitted_by=current_user.username,
    )


@router.get(
    "/statements",
    response_model=list[VexStatementRead],
    summary="List VEX exploitability attestations with optional filters",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_vex_statements(
    supplier_id: UUID | None = Query(default=None),
    component_id: UUID | None = Query(default=None),
    cve_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[VexStatementRead]:
    return vex_service.list_vex_statements(
        db=db,
        supplier_id=supplier_id,
        component_id=component_id,
        cve_id=cve_id,
        status_filter=status_filter,
    )


@router.get(
    "/summary",
    response_model=VexSummaryResponse,
    summary="Get VEX attestation coverage and mitigated CVE metrics",
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_vex_summary(
    db: Session = Depends(get_db),
) -> VexSummaryResponse:
    return vex_service.get_vex_summary(db)
