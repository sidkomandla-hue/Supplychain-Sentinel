from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum as SQLAlchemyEnum
from sqlalchemy import Index, String, Text, Uuid, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.common import utc_now

if TYPE_CHECKING:
    from app.models.supplier_component import SupplierComponent


class ComponentStatus(str, Enum):
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    RETIRED = "retired"


component_status_type = SQLAlchemyEnum(
    ComponentStatus,
    name="component_status",
    native_enum=False,
    create_constraint=True,
    values_callable=lambda statuses: [status.value for status in statuses],
)


class Component(Base):
    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint(
            "manufacturer",
            "part_number",
            name="uq_components_manufacturer_part_number",
        ),
        Index("ix_components_component_type", "component_type"),
        Index("ix_components_status", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    component_name: Mapped[str] = mapped_column(String(255), nullable=False)
    component_type: Mapped[str] = mapped_column(String(100), nullable=False)
    manufacturer: Mapped[str | None] = mapped_column(String(255))
    part_number: Mapped[str | None] = mapped_column(String(100))
    version: Mapped[str | None] = mapped_column(String(100))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[ComponentStatus] = mapped_column(
        component_status_type,
        default=ComponentStatus.ACTIVE,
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

    supplier_components: Mapped[list[SupplierComponent]] = relationship(
        "SupplierComponent",
        back_populates="component",
        passive_deletes=True,
    )
