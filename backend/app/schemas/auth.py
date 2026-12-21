from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.models.user import UserRole

Username = Annotated[
    str,
    Field(
        min_length=3,
        max_length=64,
        pattern=r"^[A-Za-z0-9._-]+$",
    ),
]
Password = Annotated[str, Field(min_length=12, max_length=128)]


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Username
    password: Password
    role: UserRole = UserRole.ANALYST
    is_admin: bool | None = None

    @model_validator(mode="after")
    def apply_legacy_admin_flag(self) -> "UserCreate":
        if self.is_admin is not None:
            if self.role != UserRole.ANALYST and self.is_admin != (
                self.role == UserRole.ADMIN
            ):
                raise ValueError("role conflicts with is_admin")
            if self.is_admin:
                self.role = UserRole.ADMIN
        return self


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    role: UserRole
    is_active: bool
    created_at: datetime

    @computed_field
    @property
    def is_admin(self) -> bool:
        return self.role == UserRole.ADMIN


class TokenRead(BaseModel):
    access_token: str
    token_type: str = "bearer"
