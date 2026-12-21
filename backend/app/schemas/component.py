from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.component import ComponentStatus

ComponentName = Annotated[str, Field(min_length=1, max_length=255)]
ComponentType = Annotated[str, Field(min_length=1, max_length=100)]


class ComponentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    component_name: ComponentName
    component_type: ComponentType
    manufacturer: Annotated[str | None, Field(min_length=1, max_length=255)] = None
    part_number: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    version: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    description: str | None = None
    status: ComponentStatus = ComponentStatus.ACTIVE

    @model_validator(mode="after")
    def validate_identity(self) -> ComponentCreate:
        if (self.manufacturer is None) != (self.part_number is None):
            raise ValueError("manufacturer and part_number must be provided together")
        return self


class ComponentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    component_name: ComponentName | None = None
    component_type: ComponentType | None = None
    manufacturer: Annotated[str | None, Field(min_length=1, max_length=255)] = None
    part_number: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    version: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    description: str | None = None
    status: ComponentStatus | None = None

    @model_validator(mode="after")
    def validate_changes_and_identity(self) -> ComponentUpdate:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for field in ("component_name", "component_type", "status"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        identity_fields = {"manufacturer", "part_number"}
        if identity_fields <= self.model_fields_set:
            if (self.manufacturer is None) != (self.part_number is None):
                raise ValueError("manufacturer and part_number must be provided together")
        return self


class ComponentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    component_name: str
    component_type: str
    manufacturer: str | None
    part_number: str | None
    version: str | None
    description: str | None
    status: ComponentStatus
    created_at: datetime
    updated_at: datetime


class ComponentList(BaseModel):
    items: list[ComponentRead]
    page: int
    page_size: int
    total: int
