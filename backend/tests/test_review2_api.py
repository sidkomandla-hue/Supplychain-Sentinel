from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.models.user import User, UserRole
from app.services.auth_service import create_access_token, hash_password


@pytest.fixture
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[TestClient, Session, dict[str, str]]]:
    monkeypatch.setenv("AUTH_SECRET_KEY", "test-secret-key-for-review2-api-tests-32bytes!")
    from app.services import vex_service
    monkeypatch.setattr(vex_service, "VEX_EVIDENCE_DIR", tmp_path / "vex")
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection: SQLiteConnection, _: object) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    db = TestingSessionLocal()
    admin_user = User(
        username="review2_admin",
        password_hash=hash_password("StrongPass123!"),
        role=UserRole.ADMIN,
        is_active=True,
    )
    db.add(admin_user)
    db.commit()
    db.refresh(admin_user)

    token = create_access_token(admin_user)
    headers = {"Authorization": f"Bearer {token}"}

    def override_get_db() -> Iterator[Session]:
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, db, headers

    app.dependency_overrides.clear()
    db.close()
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_review2_end_to_end_api_workflow(api_client: tuple[TestClient, Session, dict[str, str]]) -> None:
    client, db, headers = api_client

    # Seed supplier + vulnerable component
    supplier = Supplier(
        supplier_code="SUP-E2E-R2",
        legal_name="Global OSS Provider",
        status=SupplierStatus.ACTIVE,
        country="Germany",
    )
    comp = Component(
        component_name="log4j-core",
        component_type="software_library",
        manufacturer="Apache",
        part_number="LOG4J-CORE-214",
        version="2.14.1",
        status=ComponentStatus.ACTIVE,
    )
    db.add_all([supplier, comp])
    db.flush()
    db.add(SupplierComponent(supplier_id=supplier.id, component_id=comp.id, status=SupplierComponentStatus.ACTIVE))
    db.add(
        EvidenceRecord(
            supplier_id=supplier.id,
            component_id=comp.id,
            evidence_type="SBOM_CYCLONEDX",
            title="Signed SBOM",
            file_path="/tmp/e2e_sbom.json",
            sha256_checksum="c" * 64,
            validity_days_ttl=90,
            integrity_status="VERIFIED_AUTHENTIC",
            submitted_at=datetime.now(timezone.utc),
        )
    )
    db.commit()

    # 1. Sync Threat Feeds (NVD/OSV/EPSS offline mode)
    sync_resp = client.post(
        "/api/v1/threat-feeds/sync",
        json={"live_network": False, "include_nvd": True, "include_osv": True, "include_epss": True},
        headers=headers,
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["cves_ingested"] >= 1
    assert sync_resp.json()["epss_enriched"] >= 1

    # 2. Run Continuous Monitoring Cycle & check alerts
    mon_resp = client.post(
        "/api/v1/monitoring/run-cycle",
        json={"live_network": False, "dispatch_webhooks": False, "default_trust_threshold": 80.0},
        headers=headers,
    )
    assert mon_resp.status_code == 200
    assert mon_resp.json()["alerts_generated"] >= 1

    alerts_resp = client.get("/api/v1/monitoring/alerts", headers=headers)
    assert alerts_resp.status_code == 200
    assert len(alerts_resp.json()) >= 1

    # 3. Ingest OpenVEX attestation mitigating Log4Shell
    vex_resp = client.post(
        f"/api/v1/vex/ingest-json?supplier_id={supplier.id}",
        json={
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://trustverify.local/vex/e2e",
            "author": "Global OSS Provider",
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2021-44228"},
                    "products": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path",
                }
            ],
        },
        headers=headers,
    )
    assert vex_resp.status_code == 201
    assert vex_resp.json()["mitigated_cves_count"] == 1

    # 4. Generate Signed JSON & PDF Compliance Certificates + Verify
    cert_json_resp = client.get(f"/api/v1/certificates/supplier/{supplier.id}/json", headers=headers)
    assert cert_json_resp.status_code == 200
    cert_body = cert_json_resp.json()
    assert cert_body["attestation"]["vex_mitigated_cves"] == 1
    assert cert_body["attestation"]["active_critical_cves"] == 0

    verify_resp = client.post("/api/v1/certificates/verify", json=cert_body, headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_authentic"] is True

    cert_pdf_resp = client.get(f"/api/v1/certificates/supplier/{supplier.id}/pdf", headers=headers)
    assert cert_pdf_resp.status_code == 200
    assert cert_pdf_resp.headers["content-type"] == "application/pdf"
    assert cert_pdf_resp.content.startswith(b"%PDF-1.4\n")
