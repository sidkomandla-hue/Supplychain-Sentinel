from uuid import UUID

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.component import Component
from app.models.evidence import EvidenceRecord
from app.models.monitoring import ThreatAlert
from app.models.risk_snapshot import RiskAuditSnapshot
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent
from app.models.vex import VexStatement
from app.models.vulnerability import Vulnerability
from app.schemas.supplier import SupplierCreate, SupplierUpdate
from app.services.exceptions import ResourceConflict, ResourceNotFound


def create_supplier(db: Session, data: SupplierCreate) -> Supplier:
    supplier = Supplier(**data.model_dump())
    db.add(supplier)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict("A supplier with this code already exists") from exc
    db.refresh(supplier)
    return supplier


def list_suppliers(
    db: Session,
    *,
    page: int,
    page_size: int,
    search: str | None,
    status: SupplierStatus | None,
) -> tuple[list[Supplier], int]:
    filters = []
    if search:
        pattern = f"%{search}%"
        filters.append(
            or_(
                Supplier.legal_name.ilike(pattern),
                Supplier.supplier_code.ilike(pattern),
            )
        )
    if status is not None:
        filters.append(Supplier.status == status)

    total = db.scalar(select(func.count()).select_from(Supplier).where(*filters)) or 0
    items = list(
        db.scalars(
            select(Supplier)
            .where(*filters)
            .order_by(Supplier.created_at.desc(), Supplier.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return items, total


def get_supplier(db: Session, supplier_id: UUID) -> Supplier:
    supplier = db.get(Supplier, supplier_id)
    if supplier is None:
        raise ResourceNotFound("Supplier not found")
    return supplier


def update_supplier(
    db: Session,
    supplier_id: UUID,
    data: SupplierUpdate,
) -> Supplier:
    supplier = get_supplier(db, supplier_id)
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(supplier, field, value)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict("A supplier with this code already exists") from exc
    db.refresh(supplier)
    return supplier


def delete_supplier(
    db: Session,
    supplier_id: UUID,
    *,
    cascade_orphans: bool = False,
) -> int:
    """
    Delete a supplier.
    - Default (`cascade_orphans=False`): enforces referential protection (409 if linked components exist).
    - Smart Orphan Cleanup (`cascade_orphans=True`): removes supplier links and automatically deletes
      components that belonged *only* to this supplier (keeping components shared with other suppliers).
    Returns the number of orphan components removed.
    """
    supplier = get_supplier(db, supplier_id)
    linked_component_ids = list(
        db.scalars(
            select(SupplierComponent.component_id).where(
                SupplierComponent.supplier_id == supplier_id
            )
        )
    )

    if linked_component_ids and not cascade_orphans:
        raise ResourceConflict("Supplier still has component associations")

    orphans_deleted = 0
    if cascade_orphans:
        # Remove supplier-component associations first
        db.execute(
            delete(SupplierComponent).where(SupplierComponent.supplier_id == supplier_id)
        )
        # Clean up supplier-scoped evidence, snapshots, and alerts
        db.execute(delete(EvidenceRecord).where(EvidenceRecord.supplier_id == supplier_id))
        db.execute(
            delete(RiskAuditSnapshot).where(
                RiskAuditSnapshot.entity_type == "supplier",
                RiskAuditSnapshot.entity_id == supplier_id,
            )
        )
        db.execute(delete(ThreatAlert).where(ThreatAlert.supplier_id == supplier_id))
        db.flush()

        # Delete components that are no longer supplied by any remaining vendor
        for comp_id in set(linked_component_ids):
            still_linked = db.scalar(
                select(SupplierComponent.id)
                .where(SupplierComponent.component_id == comp_id)
                .limit(1)
            )
            if still_linked is None:
                comp = db.get(Component, comp_id)
                if comp is not None:
                    db.execute(delete(Vulnerability).where(Vulnerability.component_id == comp_id))
                    db.execute(delete(VexStatement).where(VexStatement.component_id == comp_id))
                    db.execute(delete(EvidenceRecord).where(EvidenceRecord.component_id == comp_id))
                    db.execute(delete(ThreatAlert).where(ThreatAlert.component_id == comp_id))
                    db.delete(comp)
                    orphans_deleted += 1

    db.delete(supplier)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ResourceConflict("Supplier still has component associations") from exc
    return orphans_deleted
