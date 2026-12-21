from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AuditEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    actor_id: UUID | None
    action: Literal["create", "update", "delete"]
    target_type: str
    target_id: str
    created_at: datetime


class AuditEventList(BaseModel):
    items: list[AuditEventRead]
    page: int
    page_size: int
    total: int
