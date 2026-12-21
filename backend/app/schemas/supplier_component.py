from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.supplier_component import SupplierComponentStatus
from app.schemas.component import ComponentRead
from app.schemas.supplier import SupplierRead


class SupplierComponentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    component_id: UUID
    supplier_part_number: str | None = Field(default=None, min_length=1, max_length=100)
    status: SupplierComponentStatus = SupplierComponentStatus.ACTIVE


class SupplierComponentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    supplier_id: UUID
    component_id: UUID
    supplier_part_number: str | None
    status: SupplierComponentStatus
    created_at: datetime
    updated_at: datetime


class SupplierComponentWithComponent(SupplierComponentRead):
    component: ComponentRead


class SupplierComponentWithSupplier(SupplierComponentRead):
    supplier: SupplierRead
