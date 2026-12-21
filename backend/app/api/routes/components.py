from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db.session import get_db
from app.models.component import ComponentStatus
from app.models.user import UserRole
from app.schemas.component import (
    ComponentCreate,
    ComponentList,
    ComponentRead,
    ComponentUpdate,
)
from app.schemas.supplier_component import SupplierComponentWithSupplier
from app.services import component_service

router = APIRouter(prefix="/api/v1/components", tags=["components"])
EDIT_ROLES = (UserRole.ADMIN, UserRole.ANALYST)
READ_ROLES = (*EDIT_ROLES, UserRole.VIEWER)


@router.post(
    "",
    response_model=ComponentRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def create_component(
    data: ComponentCreate,
    db: Session = Depends(get_db),
) -> ComponentRead:
    return component_service.create_component(db, data)


@router.get("", response_model=ComponentList, dependencies=[Depends(require_roles(*READ_ROLES))])
def list_components(
    db: Session = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, min_length=1, max_length=255),
    component_type: str | None = Query(default=None, min_length=1, max_length=100),
    status_filter: ComponentStatus | None = Query(default=None, alias="status"),
) -> ComponentList:
    items, total = component_service.list_components(
        db,
        page=page,
        page_size=page_size,
        search=search,
        component_type=component_type,
        status=status_filter.value if status_filter is not None else None,
    )
    return ComponentList(items=items, page=page, page_size=page_size, total=total)


@router.delete(
    "/orphans",
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def delete_orphan_components(
    db: Session = Depends(get_db),
) -> dict[str, int]:
    deleted = component_service.delete_orphan_components(db)
    return {"deleted_count": deleted}


@router.get(
    "/{component_id}",
    response_model=ComponentRead,
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def get_component(
    component_id: UUID,
    db: Session = Depends(get_db),
) -> ComponentRead:
    return component_service.get_component(db, component_id)


@router.patch(
    "/{component_id}",
    response_model=ComponentRead,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def update_component(
    component_id: UUID,
    data: ComponentUpdate,
    db: Session = Depends(get_db),
) -> ComponentRead:
    return component_service.update_component(db, component_id, data)


@router.delete(
    "/{component_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(require_roles(*EDIT_ROLES))],
)
def delete_component(
    component_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    component_service.delete_component(db, component_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{component_id}/suppliers",
    response_model=list[SupplierComponentWithSupplier],
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def list_component_suppliers(
    component_id: UUID,
    db: Session = Depends(get_db),
) -> list[SupplierComponentWithSupplier]:
    return component_service.list_component_suppliers(db, component_id)
