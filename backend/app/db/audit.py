from uuid import uuid4

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from app.models.audit_event import AuditEvent

AUDITED_TABLES = frozenset(
    {
        "users",
        "suppliers",
        "components",
        "supplier_components",
        "vulnerabilities",
    }
)


@event.listens_for(Session, "before_flush")
def record_orm_changes(
    session: Session,
    _flush_context: object,
    _instances: object,
) -> None:
    actor_id = session.info.get("actor_id")
    if actor_id is None:
        return

    changes: list[tuple[str, object]] = []
    changes.extend(("create", instance) for instance in session.new)
    changes.extend(
        ("update", instance)
        for instance in session.dirty
        if session.is_modified(instance, include_collections=False)
    )
    changes.extend(("delete", instance) for instance in session.deleted)

    for action, instance in changes:
        if isinstance(instance, AuditEvent):
            continue
        table_name = getattr(type(instance), "__tablename__", None)
        if table_name not in AUDITED_TABLES:
            continue

        identity = inspect(instance).identity
        if action == "create":
            target_id = getattr(instance, "id", None)
            if target_id is None:
                target_id = uuid4()
                setattr(instance, "id", target_id)
        else:
            target_id = identity[0] if identity else getattr(instance, "id", None)
        if target_id is None:
            raise RuntimeError(f"Cannot audit {action} for {table_name} without an ID")

        session.add(
            AuditEvent(
                actor_id=actor_id,
                action=action,
                target_type=table_name,
                target_id=str(target_id),
            )
        )
