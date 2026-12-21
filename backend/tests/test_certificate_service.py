from collections.abc import Iterator
from datetime import datetime, timezone
from sqlite3 import Connection as SQLiteConnection

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.services import certificate_service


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


def _seed_compliant_supplier(session: Session) -> Supplier:
    supplier = Supplier(
        supplier_code="SUP-CERT-01",
        legal_name="Infineon Technologies AG",
        status=SupplierStatus.ACTIVE,
        country="Germany",
    )
    comp = Component(
        component_name="optiga-trust-m",
        component_type="hardware_chip",
        manufacturer="Infineon",
        part_number="SLS32AIA010MK",
        version="2.0",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supplier, comp])
    session.flush()

    session.add(
        SupplierComponent(
            supplier_id=supplier.id,
            component_id=comp.id,
            status=SupplierComponentStatus.ACTIVE,
        )
    )
    session.add(
        EvidenceRecord(
            supplier_id=supplier.id,
            component_id=comp.id,
            evidence_type="SBOM_CYCLONEDX",
            title="Infineon Signed CycloneDX SBOM",
            file_path="/tmp/infineon_sbom.json",
            sha256_checksum="b" * 64,
            validity_days_ttl=180,
            integrity_status="VERIFIED_AUTHENTIC",
            submitted_at=datetime.now(timezone.utc),
        )
    )
    session.commit()
    return supplier


def test_generate_and_verify_signed_certificate_authentic_and_tampered(session: Session) -> None:
    supplier = _seed_compliant_supplier(session)

    signed = certificate_service.generate_supplier_certificate(
        db=session,
        supplier_id=supplier.id,
        issued_by_user="auditor_admin",
    )

    assert signed.attestation.supplier_code == "SUP-CERT-01"
    assert signed.attestation.overall_compliance_verdict == "COMPLIANT"
    assert signed.signature_algorithm == "HMAC-SHA256"
    assert len(signed.payload_sha256) == 64
    assert len(signed.signature) == 64
    assert "65B" in signed.attestation.section_65b_statement
    assert len(signed.attestation.controls) == 4
    assert len(signed.attestation.evidence_chain_of_custody) == 1

    # Authentic verification passes
    verify_ok = certificate_service.verify_signed_certificate(signed)
    assert verify_ok.is_authentic is True
    assert verify_ok.status == "VALID_AUTHENTIC"

    # Tampering with 1 field after signing MUST be detected
    tampered = signed.model_copy(deep=True)
    tampered.attestation.trust_score = 99.9
    verify_bad = certificate_service.verify_signed_certificate(tampered)
    assert verify_bad.is_authentic is False
    assert verify_bad.status == "TAMPERED_PAYLOAD"


def test_render_certificate_pdf_produces_valid_pdf_14_bytes(session: Session) -> None:
    supplier = _seed_compliant_supplier(session)
    signed = certificate_service.generate_supplier_certificate(
        db=session,
        supplier_id=supplier.id,
        issued_by_user="auditor_admin",
    )

    pdf_bytes = certificate_service.render_certificate_pdf(signed)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert b"%%EOF" in pdf_bytes
    assert b"SUPPLYCHAIN SENTINEL: TRUSTVERIFY" in pdf_bytes
    assert b"SUP-CERT-01" in pdf_bytes
    assert signed.payload_sha256.encode("ascii") in pdf_bytes
