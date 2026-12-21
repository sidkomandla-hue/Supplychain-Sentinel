from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum as SQLAlchemyEnum
from sqlalchemy import ForeignKey, Index, String, Uuid, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.common import utc_now

if TYPE_CHECKING:
    from app.models.component import Component
    from app.models.supplier import Supplier


class SupplierComponentStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"


supplier_component_status_type = SQLAlchemyEnum(
    SupplierComponentStatus,
    name="supplier_component_status",
    native_enum=False,
    create_constraint=True,
    values_callable=lambda statuses: [status.value for status in statuses],
)


class SupplierComponent(Base):
    __tablename__ = "supplier_components"
    __table_args__ = (
        UniqueConstraint(
            "supplier_id",
            "component_id",
            name="uq_supplier_components_supplier_component",
        ),
        Index("ix_supplier_components_component_id", "component_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    supplier_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("suppliers.id", ondelete="RESTRICT"),
        nullable=False,
    )
    component_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("components.id", ondelete="RESTRICT"),
        nullable=False,
    )
    supplier_part_number: Mapped[str | None] = mapped_column(String(100))
    status: Mapped[SupplierComponentStatus] = mapped_column(
        supplier_component_status_type,
        default=SupplierComponentStatus.ACTIVE,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    supplier: Mapped[Supplier] = relationship(
        "Supplier",
        back_populates="supplier_components",
    )
    component: Mapped[Component] = relationship(
        "Component",
        back_populates="supplier_components",
    )
