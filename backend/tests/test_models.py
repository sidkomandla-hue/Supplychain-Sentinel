import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection
from uuid import UUID

import pytest
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, configure_mappers

from app.db.base import Base
from app.models import (
    Component,
    Supplier,
    SupplierComponent,
    SupplierComponentStatus,
    SupplierStatus,
)
from app.models.common import utc_now


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection: SQLiteConnection, _: object) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db_session:
        yield db_session
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_model_imports_register_without_database_configuration() -> None:
    environment = os.environ.copy()
    for key in ("DB_USER", "DB_PASSWORD", "DB_NAME"):
        environment.pop(key, None)

    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from app.db.base import Base; "
                "import app.models; "
                "assert 'app.db.session' not in sys.modules; "
                "assert {'suppliers', 'components', 'supplier_components'} "
                "<= Base.metadata.tables.keys()"
            ),
        ],
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )


def test_uuid_primary_keys_required_fields_and_unique_codes() -> None:
    for model, code_field, code_constraint, required in (
        (Supplier, "supplier_code", "uq_suppliers_supplier_code", True),
        (
            Component,
            "manufacturer",
            "uq_components_manufacturer_part_number",
            False,
        ),
        (
            SupplierComponent,
            "supplier_id",
            "uq_supplier_components_supplier_component",
            True,
        ),
    ):
        table = model.__table__
        assert isinstance(table.c.id.type.python_type, type(UUID))
        assert table.c.id.primary_key
        assert table.c[code_field].nullable is (not required)
        assert code_constraint in {
            constraint.name for constraint in table.constraints
        }

    assert Supplier.__table__.c.legal_name.nullable is False
    assert Supplier.__table__.c.country.nullable is True
    assert Component.__table__.c.component_name.nullable is False
    assert Component.__table__.c.component_type.nullable is False
    assert Supplier.__table__.c.status.default.arg is SupplierStatus.ACTIVE
    assert (
        SupplierComponent.__table__.c.status.default.arg
        is SupplierComponentStatus.ACTIVE
    )
    assert Supplier.__table__.c.created_at.type.timezone
    assert Component.__table__.c.updated_at.type.timezone
    assert SupplierComponent.__table__.c.created_at.type.timezone
    assert utc_now().utcoffset().total_seconds() == 0


def test_relationships_are_back_populated_and_foreign_keyed(
    session: Session,
) -> None:
    configure_mappers()
    supplier_relationships = inspect(Supplier).relationships
    component_relationships = inspect(Component).relationships
    association_relationships = inspect(SupplierComponent).relationships

    assert supplier_relationships["supplier_components"].back_populates == "supplier"
    assert component_relationships["supplier_components"].back_populates == "component"
    assert association_relationships["supplier"].back_populates == "supplier_components"
    assert association_relationships["component"].back_populates == "supplier_components"
    assert {
        foreign_key.target_fullname
        for foreign_key in SupplierComponent.__table__.c.supplier_id.foreign_keys
    } == {"suppliers.id"}
    assert {
        foreign_key.target_fullname
        for foreign_key in SupplierComponent.__table__.c.component_id.foreign_keys
    } == {"components.id"}

    supplier = Supplier(
        supplier_code="SUP-001",
        legal_name="Example Supplier",
        country="Example Country",
    )
    component = Component(
        component_name="Example Component",
        component_type="hardware",
        manufacturer="Example Manufacturer",
        part_number="EX-001",
    )
    association = SupplierComponent(supplier=supplier, component=component)
    session.add(association)
    session.flush()

    assert isinstance(supplier.id, UUID)
    assert isinstance(component.id, UUID)
    assert isinstance(association.id, UUID)
    assert supplier.supplier_components == [association]
    assert component.supplier_components == [association]
    assert association.supplier is supplier
    assert association.component is component
    assert association.status is SupplierComponentStatus.ACTIVE


def test_duplicate_supplier_component_relationship_is_rejected(
    session: Session,
) -> None:
    supplier = Supplier(
        supplier_code="SUP-002",
        legal_name="Another Supplier",
        country="Example Country",
    )
    component = Component(
        component_name="Another Component",
        component_type="software",
        manufacturer="Example Manufacturer",
        part_number="EX-002",
    )
    session.add_all([supplier, component])
    session.flush()
    session.add(
        SupplierComponent(
            supplier_id=supplier.id,
            component_id=component.id,
        )
    )
    session.flush()

    session.add(
        SupplierComponent(
            supplier_id=supplier.id,
            component_id=component.id,
        )
    )
    with pytest.raises(IntegrityError):
        session.flush()
    session.rollback()


def test_supplier_code_and_component_identity_are_unique(session: Session) -> None:
    session.add(
        Supplier(
            supplier_code="SUP-003",
            legal_name="Unique Supplier",
            country="Example Country",
        )
    )
    session.flush()
    session.add(
        Supplier(
            supplier_code="SUP-003",
            legal_name="Duplicate Supplier",
            country="Example Country",
        )
    )
    with pytest.raises(IntegrityError):
        session.flush()
    session.rollback()

    session.add(
        Component(
            component_name="Unique Component",
            component_type="service",
            manufacturer="Example Manufacturer",
            part_number="EX-003",
        )
    )
    session.flush()
    session.add(
        Component(
            component_name="Duplicate Component",
            component_type="service",
            manufacturer="Example Manufacturer",
            part_number="EX-003",
        )
    )
    with pytest.raises(IntegrityError):
        session.flush()


def test_supplier_component_foreign_keys_are_enforced(session: Session) -> None:
    session.add(
        SupplierComponent(
            supplier_id=UUID(int=0),
            component_id=UUID(int=0),
        )
    )

    with pytest.raises(IntegrityError):
        session.flush()
