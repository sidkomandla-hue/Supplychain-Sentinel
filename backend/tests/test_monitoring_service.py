from collections.abc import Iterator
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.schemas.monitoring import WebhookSubscriptionCreate
from app.services import evidence_service, monitoring_service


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


def test_webhook_hmac_signature_format() -> None:
    sig = monitoring_service.compute_webhook_signature("super-secret", b'{"test":1}')
    assert sig.startswith("sha256=")
    assert len(sig) == len("sha256=") + 64


def test_monitoring_cycle_detects_threshold_breach_kev_and_tamper(
    session: Session,
    tmp_path: Path,
) -> None:
    supplier = Supplier(
        supplier_code="SUP-MON-01",
        legal_name="Vulnerable Upstream Corp",
        status=SupplierStatus.UNDER_REVIEW,
        country="Unknown",
    )
    comp = Component(
        component_name="log4j-core",
        component_type="software_library",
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
    session.commit()

    # Register an evidence file and then tamper with it on disk
    ev_file = tmp_path / "soc2_report.txt"
    ev_file.write_text("Original authentic SOC2 Type II attestation", encoding="utf-8")
    evidence_service.register_evidence(
        db=session,
        title="SOC2 Type II Certificate",
        file_path=str(ev_file),
        evidence_type="SECURITY_AUDIT",
        supplier_id=supplier.id,
    )
    # Tamper with 1 byte on disk
    ev_file.write_text("Original authentic SOC2 Type II attestation!", encoding="utf-8")

    # Register a webhook subscription
    sub = monitoring_service.create_webhook_subscription(
        session,
        WebhookSubscriptionCreate(
            name="SOC SIEM Receiver",
            target_url="https://siem.example.local/webhooks/trustverify",
            secret_token="soc-hmac-key-2026",
            min_trust_threshold=75.0,
            alert_on_tamper=True,
            alert_on_critical_cve=True,
        ),
    )
    assert sub.is_active is True

    with patch("app.services.monitoring_service._send_http_webhook", return_value=True) as mock_send:
        result = monitoring_service.run_monitoring_cycle(
            db=session,
            live_network=False,
            dispatch_webhooks=True,
            default_trust_threshold=75.0,
        )

    assert result.suppliers_evaluated == 1
    assert result.components_scanned == 1
    assert result.tampered_evidence_found == 1
    assert result.alerts_generated >= 3  # EVIDENCE_TAMPERED + TRUST_THRESHOLD_BREACH + KEV_DETECTED
    assert result.webhooks_dispatched >= 3
    assert result.webhooks_failed == 0
    assert mock_send.call_count >= 3

    alert_types = {a.alert_type for a in result.alerts}
    assert "EVIDENCE_TAMPERED" in alert_types
    assert "TRUST_THRESHOLD_BREACH" in alert_types
    assert "KEV_DETECTED" in alert_types

    # Test acknowledge
    first_alert = result.alerts[0]
    acked = monitoring_service.acknowledge_alert(session, first_alert.id)
    assert acked.acknowledged is True

    unacked = monitoring_service.list_alerts(session, unacknowledged_only=True)
    assert all(a.id != first_alert.id for a in unacked)
