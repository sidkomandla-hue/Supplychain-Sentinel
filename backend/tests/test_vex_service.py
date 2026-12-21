from collections.abc import Iterator
from datetime import datetime, timezone
import json
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.models.vulnerability import Vulnerability
from app.services import dual_risk_service, vex_service, vulnerability_service
from app.services.exceptions import InvalidResourceInput


@pytest.fixture
def session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Session]:
    monkeypatch.setattr(vex_service, "VEX_EVIDENCE_DIR", tmp_path / "vex")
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


def _seed_vulnerable_supplier(session: Session) -> tuple[Supplier, Component]:
    supplier = Supplier(
        supplier_code="SUP-VEX-01",
        legal_name="Apache Software Foundation",
        status=SupplierStatus.ACTIVE,
        country="United States",
    )
    comp = Component(
        component_name="log4j-core",
        component_type="software_library",
        manufacturer="Apache",
        part_number="LOG4J-2.14.1",
        version="2.14.1",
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
        Vulnerability(
            component_id=comp.id,
            cve_id="CVE-2021-44228",
            summary="Log4Shell Remote Code Execution",
            severity="CRITICAL",
            cvss_score=10.0,
            fixed_version="2.17.1",
        )
    )
    session.add(
        EvidenceRecord(
            supplier_id=supplier.id,
            component_id=comp.id,
            evidence_type="SBOM_CYCLONEDX",
            title="Fresh CycloneDX SBOM",
            file_path="/tmp/fresh_sbom.json",
            sha256_checksum="a" * 64,
            validity_days_ttl=90,
            integrity_status="VERIFIED_AUTHENTIC",
            submitted_at=datetime.now(timezone.utc),
        )
    )
    session.commit()
    return supplier, comp


def test_openvex_not_affected_mitigates_risk_and_updates_xai(session: Session) -> None:
    supplier, comp = _seed_vulnerable_supplier(session)

    # Before VEX: VERIFIED_THREAT with high security risk
    before = dual_risk_service.evaluate_supplier_dual_risk(session, supplier.id)
    assert before.quadrant == "VERIFIED_THREAT"
    assert before.security_risk_score >= 50.0
    assert before.vex_mitigated_cve_count == 0

    openvex_payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://trustverify.local/vex/2026-001",
        "author": "Apache Software Foundation",
        "timestamp": "2026-12-01T05:30:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2021-44228"},
                "products": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "JndiLookup class stripped from deployment build artifact.",
            }
        ],
    }

    res = vex_service.ingest_vex(
        db=session,
        raw_bytes=json.dumps(openvex_payload).encode("utf-8"),
        filename="log4j_openvex.json",
        submitted_by="analyst",
    )

    assert res.vex_format == "OPENVEX"
    assert res.statements_ingested == 1
    assert res.components_matched == 1
    assert res.mitigated_cves_count == 1
    assert supplier.id in res.suppliers_reevaluated
    assert len(res.sha256_checksum) == 64

    # After VEX: threat risk drops, quadrant transitions to VERIFIED_ASSURANCE
    after = dual_risk_service.evaluate_supplier_dual_risk(session, supplier.id)
    assert after.security_risk_score < 45.0
    assert after.quadrant == "VERIFIED_ASSURANCE"
    assert after.vex_mitigated_cve_count == 1
    assert "vex attestation" in after.explanation_narrative.lower()
    assert "CVE-2021-44228" in after.explanation_narrative

    # Classic trust score also improves
    classic = vulnerability_service.get_supplier_risk_assessment(session, supplier.id)
    assert classic.critical_cve_count == 0
    assert classic.trust_grade == "A"


def test_cyclonedx_vex_ingestion_and_status_normalization(session: Session) -> None:
    supplier, comp = _seed_vulnerable_supplier(session)

    cdx_vex_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:cdx-vex-test-001",
        "metadata": {
            "timestamp": "2026-12-01T06:00:00Z",
            "authors": [{"name": "Apache Security Team"}],
        },
        "components": [
            {
                "bom-ref": "comp-log4j",
                "name": "log4j-core",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2021-44228",
                "analysis": {
                    "state": "resolved",
                    "justification": "code_not_reachable",
                    "response": ["update"],
                    "detail": "Patched via build pipeline override.",
                },
                "affects": [{"ref": "comp-log4j"}],
            },
            {
                "id": "CVE-2024-3094",
                "analysis": {
                    "state": "in_triage",
                    "detail": "Investigating transitive build dependency.",
                },
                "affects": [{"ref": "comp-log4j"}],
            },
        ],
    }

    res = vex_service.ingest_vex(
        db=session,
        raw_bytes=json.dumps(cdx_vex_payload).encode("utf-8"),
        filename="cyclonedx_vdr.json",
        supplier_id=supplier.id,
        submitted_by="admin",
    )

    assert res.vex_format == "CYCLONEDX_VEX"
    assert res.statements_ingested == 2
    assert res.mitigated_cves_count == 1

    statuses = {s.cve_id: s.status for s in res.statements}
    assert statuses["CVE-2021-44228"] == "fixed"
    assert statuses["CVE-2024-3094"] == "under_investigation"

    summary = vex_service.get_vex_summary(session)
    assert summary.total_statements == 2
    assert summary.fixed_count == 1
    assert summary.under_investigation_count == 1
    assert summary.cyclonedx_vex_count == 2


def test_invalid_vex_payload_raises_error(session: Session) -> None:
    with pytest.raises(InvalidResourceInput):
        vex_service.ingest_vex(
            db=session,
            raw_bytes=b'{"hello": "world"}',
            filename="bad.json",
        )
