from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.user import UserRole
from app.models.supplier import SupplierStatus
from app.schemas.supplier import (
    SupplierCreate,
    SupplierList,
    SupplierRead,
    SupplierUpdate,
)
from app.schemas.supplier_component import (
    SupplierComponentCreate,
    SupplierComponentRead,
    SupplierComponentWithComponent,
)
from app.services import component_service, supplier_service

router = APIRouter(prefix="/api/v1/suppliers", tags=["suppliers"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "",
    response_model=SupplierRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def create_supplier(
    data: SupplierCreate,
    db: Session = Depends(get_db),
) -> SupplierRead:
    return supplier_service.create_supplier(db, data)


@router.get("", response_model=SupplierList, dependencies=[Depends(require_roles(*READ_ROLES))])
def list_suppliers(
    db: Session = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, min_length=1, max_length=255),
    status_filter: SupplierStatus | None = Query(default=None, alias="status"),
) -> SupplierList:
    items, total = supplier_service.list_suppliers(
        db,
        page=page,
        page_size=page_size,
        search=search,
        status=status_filter,
    )
    return SupplierList(items=items, page=page, page_size=page_size, total=total)


@router.get(
    "/{supplier_id}",
    response_model=SupplierRead,
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_supplier(
    supplier_id: UUID,
    db: Session = Depends(get_db),
) -> SupplierRead:
    return supplier_service.get_supplier(db, supplier_id)


@router.patch(
    "/{supplier_id}",
    response_model=SupplierRead,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def update_supplier(
    supplier_id: UUID,
    data: SupplierUpdate,
    db: Session = Depends(get_db),
) -> SupplierRead:
    return supplier_service.update_supplier(db, supplier_id, data)


@router.delete(
    "/{supplier_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def delete_supplier(
    supplier_id: UUID,
    cascade_orphans: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> Response:
    supplier_service.delete_supplier(db, supplier_id, cascade_orphans=cascade_orphans)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{supplier_id}/components",
    response_model=SupplierComponentRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def associate_component(
    supplier_id: UUID,
    data: SupplierComponentCreate,
    db: Session = Depends(get_db),
) -> SupplierComponentRead:
    return component_service.create_supplier_component(db, supplier_id, data)


@router.get(
    "/{supplier_id}/components",
    response_model=list[SupplierComponentWithComponent],
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_supplier_components(
    supplier_id: UUID,
    db: Session = Depends(get_db),
) -> list[SupplierComponentWithComponent]:
    return component_service.list_supplier_components(db, supplier_id)


@router.delete(
    "/{supplier_id}/components/{component_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def remove_component_association(
    supplier_id: UUID,
    component_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    component_service.delete_supplier_component(db, supplier_id, component_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
