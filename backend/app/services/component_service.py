from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.models.component import Component
from app.models.supplier import Supplier
from app.models.supplier_component import SupplierComponent
from app.schemas.component import ComponentCreate, ComponentUpdate
from app.schemas.supplier_component import SupplierComponentCreate
from app.services.exceptions import (
    InvalidAssociationReference,
    InvalidResourceInput,
    ResourceConflict,
    ResourceNotFound,
)


def create_component(db: Session, data: ComponentCreate) -> Component:
    component = Component(**data.model_dump())
    db.add(component)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict(
            "A component with this manufacturer and part number already exists"
        ) from exc
    db.refresh(component)
    return component


def list_components(
    db: Session,
    *,
    page: int,
    page_size: int,
    search: str | None,
    component_type: str | None,
    status: str | None,
) -> tuple[list[Component], int]:
    filters = []
    if search:
        pattern = f"%{search}%"
        filters.append(
            or_(
                Component.component_name.ilike(pattern),
                Component.component_type.ilike(pattern),
                Component.manufacturer.ilike(pattern),
                Component.part_number.ilike(pattern),
            )
        )
    if component_type is not None:
        filters.append(Component.component_type == component_type)
    if status is not None:
        filters.append(Component.status == status)

    total = db.scalar(select(func.count()).select_from(Component).where(*filters)) or 0
    items = list(
        db.scalars(
            select(Component)
            .where(*filters)
            .order_by(Component.created_at.desc(), Component.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return items, total


def get_component(db: Session, component_id: UUID) -> Component:
    component = db.get(Component, component_id)
    if component is None:
        raise ResourceNotFound("Component not found")
    return component


def update_component(
    db: Session,
    component_id: UUID,
    data: ComponentUpdate,
) -> Component:
    component = get_component(db, component_id)
    updates = data.model_dump(exclude_unset=True)
    identity = {
        "manufacturer": updates.get("manufacturer", component.manufacturer),
        "part_number": updates.get("part_number", component.part_number),
    }
    if (identity["manufacturer"] is None) != (identity["part_number"] is None):
        raise InvalidResourceInput(
            "manufacturer and part_number must be provided together"
        )

    for field, value in updates.items():
        setattr(component, field, value)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict(
            "A component with this manufacturer and part number already exists"
        ) from exc
    db.refresh(component)
    return component


def delete_component(db: Session, component_id: UUID) -> None:
    component = get_component(db, component_id)
    if db.scalar(
        select(SupplierComponent.id)
        .where(SupplierComponent.component_id == component_id)
        .limit(1)
    ):
        raise ResourceConflict("Component still has supplier associations")
    from sqlalchemy import delete as sa_delete
    from app.models.evidence import EvidenceRecord
    from app.models.monitoring import ThreatAlert
    from app.models.vex import VexStatement
    from app.models.vulnerability import Vulnerability

    db.execute(sa_delete(Vulnerability).where(Vulnerability.component_id == component_id))
    db.execute(sa_delete(VexStatement).where(VexStatement.component_id == component_id))
    db.execute(sa_delete(EvidenceRecord).where(EvidenceRecord.component_id == component_id))
    db.execute(sa_delete(ThreatAlert).where(ThreatAlert.component_id == component_id))
    db.delete(component)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict("Component still has supplier associations") from exc


def delete_orphan_components(db: Session) -> int:
    """Delete all components that have no linked suppliers (cascading their CVEs & VEX)."""
    from sqlalchemy import delete as sa_delete
    from app.models.evidence import EvidenceRecord
    from app.models.monitoring import ThreatAlert
    from app.models.vex import VexStatement
    from app.models.vulnerability import Vulnerability

    linked_subquery = select(SupplierComponent.component_id)
    orphans = list(
        db.scalars(select(Component).where(Component.id.notin_(linked_subquery)))
    )
    count = 0
    for comp in orphans:
        db.execute(sa_delete(Vulnerability).where(Vulnerability.component_id == comp.id))
        db.execute(sa_delete(VexStatement).where(VexStatement.component_id == comp.id))
        db.execute(sa_delete(EvidenceRecord).where(EvidenceRecord.component_id == comp.id))
        db.execute(sa_delete(ThreatAlert).where(ThreatAlert.component_id == comp.id))
        db.delete(comp)
        count += 1
    db.commit()
    return count


def create_supplier_component(
    db: Session,
    supplier_id: UUID,
    data: SupplierComponentCreate,
) -> SupplierComponent:
    if db.get(Supplier, supplier_id) is None:
        raise InvalidAssociationReference("Supplier not found")
    if db.get(Component, data.component_id) is None:
        raise InvalidAssociationReference("Component not found")

    association = SupplierComponent(
        supplier_id=supplier_id,
        **data.model_dump(),
    )
    db.add(association)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict(
            "This supplier-component association already exists"
        ) from exc
    db.refresh(association)
    return association


def list_supplier_components(
    db: Session,
    supplier_id: UUID,
) -> list[SupplierComponent]:
    if db.get(Supplier, supplier_id) is None:
        raise ResourceNotFound("Supplier not found")
    return list(
        db.scalars(
            select(SupplierComponent)
            .options(selectinload(SupplierComponent.component))
            .where(SupplierComponent.supplier_id == supplier_id)
            .order_by(SupplierComponent.created_at.desc(), SupplierComponent.id.asc())
        )
    )


def list_component_suppliers(
    db: Session,
    component_id: UUID,
) -> list[SupplierComponent]:
    if db.get(Component, component_id) is None:
        raise ResourceNotFound("Component not found")
    return list(
        db.scalars(
            select(SupplierComponent)
            .options(selectinload(SupplierComponent.supplier))
            .where(SupplierComponent.component_id == component_id)
            .order_by(SupplierComponent.created_at.desc(), SupplierComponent.id.asc())
        )
    )


def delete_supplier_component(
    db: Session,
    supplier_id: UUID,
    component_id: UUID,
) -> None:
    association = db.scalar(
        select(SupplierComponent).where(
            SupplierComponent.supplier_id == supplier_id,
            SupplierComponent.component_id == component_id,
        )
    )
    if association is None:
        raise ResourceNotFound("Supplier-component association not found")
    db.delete(association)
    db.commit()
