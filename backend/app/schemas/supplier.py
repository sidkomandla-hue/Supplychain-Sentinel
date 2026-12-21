from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    TypeAdapter,
    field_validator,
    model_validator,
)

from app.models.supplier import SupplierStatus

SupplierCode = Annotated[str, Field(min_length=1, max_length=50)]
SupplierName = Annotated[str, Field(min_length=1, max_length=255)]
_http_url_adapter = TypeAdapter(AnyHttpUrl)


class SupplierCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    supplier_code: SupplierCode
    legal_name: SupplierName
    description: str | None = None
    country: Annotated[str | None, Field(max_length=100)] = None
    website: Annotated[str | None, Field(max_length=2048)] = None
    contact_email: Annotated[EmailStr | None, Field(max_length=320)] = None
    status: SupplierStatus = SupplierStatus.ACTIVE

    @field_validator("supplier_code", "legal_name", "country", "description", mode="before")
    @classmethod
    def reject_blank_text(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            raise ValueError("must not be blank")
        return value

    @field_validator("website")
    @classmethod
    def validate_website(cls, value: str | None) -> str | None:
        if value is not None:
            _http_url_adapter.validate_python(value)
        return value

    @field_validator("contact_email", mode="after")
    @classmethod
    def store_email_as_string(cls, value: EmailStr | None) -> str | None:
        return str(value) if value is not None else None


class SupplierUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    supplier_code: SupplierCode | None = None
    legal_name: SupplierName | None = None
    description: str | None = None
    country: Annotated[str | None, Field(max_length=100)] = None
    website: Annotated[str | None, Field(max_length=2048)] = None
    contact_email: Annotated[EmailStr | None, Field(max_length=320)] = None
    status: SupplierStatus | None = None

    @model_validator(mode="after")
    def require_changes(self) -> SupplierUpdate:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for field in ("supplier_code", "legal_name", "status"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self

    @field_validator(
        "supplier_code",
        "legal_name",
        "country",
        "description",
        mode="before",
    )
    @classmethod
    def reject_blank_text(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            raise ValueError("must not be blank")
        return value

    @field_validator("website")
    @classmethod
    def validate_website(cls, value: str | None) -> str | None:
        if value is not None:
            _http_url_adapter.validate_python(value)
        return value

    @field_validator("contact_email", mode="after")
    @classmethod
    def store_email_as_string(cls, value: EmailStr | None) -> str | None:
        return str(value) if value is not None else None


class SupplierRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    supplier_code: str
    legal_name: str
    description: str | None
    country: str | None
    website: str | None
    contact_email: str | None
    status: SupplierStatus
    created_at: datetime
    updated_at: datetime


class SupplierList(BaseModel):
    items: list[SupplierRead]
    page: int
    page_size: int
    total: int

