from collections.abc import Iterator
from sqlite3 import Connection as SQLiteConnection
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.services import hbom_service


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


def test_inspect_authorized_oem_hardware(session: Session) -> None:
    supp = Supplier(
        supplier_code="SUP-INFN-01",
        legal_name="Infineon Technologies AG",
        country="Germany",
        status=SupplierStatus.ACTIVE,
    )
    comp = Component(
        component_name="OPTIGA Trust M",
        component_type="hardware_chip",
        manufacturer="Infineon Technologies",
        part_number="SLB9670VQ2.0",
        version="1.2.0",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supp, comp])
    session.flush()

    assoc = SupplierComponent(
        supplier_id=supp.id,
        component_id=comp.id,
        status=SupplierComponentStatus.ACTIVE,
    )
    session.add(assoc)
    session.commit()

    result = hbom_service.inspect_hardware_component(session, comp.id)

    assert result.component_id == comp.id
    assert result.sourcing_channel == "AUTHORIZED_OEM"
    assert result.provenance_integrity == "VERIFIED"
    assert result.counterfeit_risk_level in ("MINIMAL", "LOW")
    assert any("TPM" in feat or "Root of Trust" in feat for feat in result.hardware_security_features)
    assert "NIST SP 800-161" in result.tampering_safeguards_advice


def test_inspect_unverified_broker_hardware(session: Session) -> None:
    supp = Supplier(
        supplier_code="SUP-BROKER-01",
        legal_name="Shenzhen GrayMarket Electronics",
        country="China",
        status=SupplierStatus.UNDER_REVIEW,
    )
    comp = Component(
        component_name="Generic Wi-Fi SoC",
        component_type="hardware_chip",
        manufacturer="Unknown Vendor",
        part_number=None,
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supp, comp])
    session.flush()

    assoc = SupplierComponent(
        supplier_id=supp.id,
        component_id=comp.id,
        status=SupplierComponentStatus.ACTIVE,
    )
    session.add(assoc)
    session.commit()

    result = hbom_service.inspect_hardware_component(session, comp.id)

    assert result.sourcing_channel == "SECONDARY_BROKER"
    assert result.counterfeit_risk_score >= 60.0
    assert result.counterfeit_risk_level == "HIGH"
    assert result.provenance_integrity == "UNVERIFIED"
    assert "MIL-STD-883" in result.tampering_safeguards_advice or "X-ray" in result.tampering_safeguards_advice


def test_hbom_audit_summary(session: Session) -> None:
    supp = Supplier(
        supplier_code="SUP-ST-01",
        legal_name="STMicroelectronics",
        country="Switzerland",
        status=SupplierStatus.ACTIVE,
    )
    comp1 = Component(
        component_name="STM32F407",
        component_type="hardware_chip",
        manufacturer="STMicroelectronics",
        part_number="STM32F407VGT6",
        status=ComponentStatus.ACTIVE,
    )
    comp2 = Component(
        component_name="Telemetry Firmware",
        component_type="firmware_binary",
        manufacturer="STMicroelectronics",
        part_number="FW-001",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supp, comp1, comp2])
    session.flush()

    session.add_all([
        SupplierComponent(supplier_id=supp.id, component_id=comp1.id, status=SupplierComponentStatus.ACTIVE),
        SupplierComponent(supplier_id=supp.id, component_id=comp2.id, status=SupplierComponentStatus.ACTIVE),
    ])
    session.commit()

    summary = hbom_service.get_hbom_audit_summary(session)

    assert summary.total_hardware_components == 1
    assert summary.total_firmware_components == 1
    assert summary.authorized_sourcing_ratio == 100.0
    assert summary.high_counterfeit_risk_count == 0
