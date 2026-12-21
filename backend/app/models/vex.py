from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.common import utc_now

if TYPE_CHECKING:
    from app.models.component import Component
    from app.models.supplier import Supplier


class VexStatement(Base):
    """
    Stores normalized OpenVEX and CycloneDX VEX/VDR exploitability statements.
    Allows vendors/analysts to attest whether a cataloged CVE is actually
    exploitable (`affected`, `not_affected`, `fixed`, `under_investigation`)
    and drives explainable risk score adjustments.
    """

    __tablename__ = "vex_statements"
    __table_args__ = (
        Index("ix_vex_statements_cve_id", "cve_id"),
        Index("ix_vex_statements_component_id", "component_id"),
        Index("ix_vex_statements_supplier_id", "supplier_id"),
        Index("ix_vex_statements_status", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    supplier_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("suppliers.id", ondelete="SET NULL"),
        nullable=True,
    )
    component_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("components.id", ondelete="CASCADE"),
        nullable=True,
    )
    evidence_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="SET NULL"),
        nullable=True,
    )

    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    product_name: Mapped[str] = mapped_column(String(255), nullable=False)
    vex_format: Mapped[str] = mapped_column(String(32), nullable=False)  # OPENVEX | CYCLONEDX_VEX
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # not_affected | affected | fixed | under_investigation
    justification: Mapped[str | None] = mapped_column(String(128), nullable=True)
    impact_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    action_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    document_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    author: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sha256_checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)

    stated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    component: Mapped[Component | None] = relationship("Component")
    supplier: Mapped[Supplier | None] = relationship("Supplier")
