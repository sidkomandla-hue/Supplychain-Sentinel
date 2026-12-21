from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from sqlite3 import Connection as SQLiteConnection
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.models.vulnerability import Vulnerability
from app.services import dual_risk_service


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


def test_deceptive_blind_spot_when_no_evidence(session: Session) -> None:
    """Supplier with zero cataloged vulnerabilities and zero evidence must NOT be marked safe."""
    supplier = Supplier(
        supplier_code="SUP-UNVERIFIED-01",
        legal_name="Unknown Microelectronics Ltd",
        status=SupplierStatus.ACTIVE,
    )
    comp = Component(
        component_name="generic-driver",
        component_type="firmware_binary",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supplier, comp])
    session.flush()

    assoc = SupplierComponent(
        supplier_id=supplier.id,
        component_id=comp.id,
        status=SupplierComponentStatus.ACTIVE,
    )
    session.add(assoc)
    session.commit()

    assessment = dual_risk_service.evaluate_supplier_dual_risk(session, supplier.id)

    # Security risk is low (no CVEs) but confidence MUST be low (< 60)
    assert assessment.security_risk_score < 45.0
    assert assessment.evidence_confidence_score < 55.0
    assert assessment.quadrant == "DECEPTIVE_BLIND_SPOT"
    assert "blind spot" in assessment.action_recommendation.lower() or "mitigation" in assessment.action_recommendation.lower()


def test_verified_threat_when_vulnerable_and_evidence_present(session: Session) -> None:
    """Supplier with Log4Shell and fresh verified evidence must be marked VERIFIED_THREAT."""
    supplier = Supplier(
        supplier_code="SUP-KNOWN-THREAT-01",
        legal_name="Enterprise Frameworks Inc",
        status=SupplierStatus.ACTIVE,
    )
    comp = Component(
        component_name="log4j-core",
        component_type="software_library",
        version="2.14.1",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supplier, comp])
    session.flush()

    session.add(SupplierComponent(supplier_id=supplier.id, component_id=comp.id, status=SupplierComponentStatus.ACTIVE))

    # Add critical vulnerability
    vuln = Vulnerability(
        component_id=comp.id,
        cve_id="CVE-2021-44228",
        summary="Log4Shell RCE",
        severity="CRITICAL",
        cvss_score=10.0,
    )
    session.add(vuln)

    # Add fresh verified evidence
    evidence = EvidenceRecord(
        supplier_id=supplier.id,
        component_id=comp.id,
        evidence_type="SBOM_CYCLONEDX",
        title="Verified CycloneDX SBOM",
        file_path="/tmp/verified_sbom.json",
        sha256_checksum="d" * 64,
        validity_days_ttl=90,
        integrity_status="VERIFIED_AUTHENTIC",
        submitted_at=datetime.now(timezone.utc),
    )
    session.add(evidence)
    session.commit()

    assessment = dual_risk_service.evaluate_supplier_dual_risk(session, supplier.id)

    assert assessment.security_risk_score >= 50.0
    assert assessment.evidence_confidence_score >= 55.0
    assert assessment.quadrant == "VERIFIED_THREAT"
    assert "critical" in assessment.explanation_narrative.lower()


def test_suspected_danger_when_vulnerable_and_stale_evidence(session: Session) -> None:
    """Critical CVE present but evidence is stale/expired -> SUSPECTED_DANGER."""
    supplier = Supplier(
        supplier_code="SUP-STALE-01",
        legal_name="Legacy Cloud Systems",
        status=SupplierStatus.ACTIVE,
    )
    comp = Component(
        component_name="vulnerable-web-app",
        component_type="software_library",
        status=ComponentStatus.ACTIVE,
    )
    session.add_all([supplier, comp])
    session.flush()

    session.add(SupplierComponent(supplier_id=supplier.id, component_id=comp.id, status=SupplierComponentStatus.ACTIVE))

    vuln = Vulnerability(
        component_id=comp.id,
        cve_id="CVE-2022-22965",
        summary="Spring4Shell RCE",
        severity="CRITICAL",
        cvss_score=9.8,
    )
    session.add(vuln)

    # Stale evidence submitted 120 days ago (TTL was 60 days)
    stale_evidence = EvidenceRecord(
        supplier_id=supplier.id,
        component_id=comp.id,
        evidence_type="SBOM_SPDX",
        title="Old SPDX Manifest",
        file_path="/tmp/old.json",
        sha256_checksum="e" * 64,
        validity_days_ttl=60,
        integrity_status="VERIFIED_AUTHENTIC",
        submitted_at=datetime.now(timezone.utc) - timedelta(days=120),
    )
    session.add(stale_evidence)
    session.commit()

    assessment = dual_risk_service.evaluate_supplier_dual_risk(session, supplier.id)

    assert assessment.security_risk_score >= 50.0
    assert assessment.evidence_confidence_score < 55.0
    assert assessment.quadrant == "SUSPECTED_DANGER"


def test_risk_timeline_and_explainable_narrative(session: Session) -> None:
    """Historical timeline snapshots must be recorded with causal narratives."""
    supplier = Supplier(
        supplier_code="SUP-CHRONO-01",
        legal_name="Chronological Vendor Ltd",
        status=SupplierStatus.ACTIVE,
    )
    session.add(supplier)
    session.commit()

    # Step 1: Initial evaluation
    dual_risk_service.evaluate_supplier_dual_risk(
        session,
        supplier.id,
        trigger_event="INITIAL_ONBOARDING",
        custom_narrative="Vendor onboarded with preliminary registration.",
    )

    # Step 2: Second evaluation with different trigger
    dual_risk_service.evaluate_supplier_dual_risk(
        session,
        supplier.id,
        trigger_event="SBOM_INGESTION",
        custom_narrative="CycloneDX SBOM ingested and cryptographically signed.",
    )

    timeline = dual_risk_service.get_supplier_timeline(session, supplier.id)

    assert len(timeline) >= 2
    assert timeline[0].trigger_event == "INITIAL_ONBOARDING"
    assert "onboarded" in timeline[0].explanation_narrative.lower()
    assert timeline[1].trigger_event == "SBOM_INGESTION"
    assert "cyclonedx" in timeline[1].explanation_narrative.lower()
