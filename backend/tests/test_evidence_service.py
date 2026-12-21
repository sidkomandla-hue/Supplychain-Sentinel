import os
import tempfile
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from sqlite3 import Connection as SQLiteConnection
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.services import evidence_service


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


def test_evidence_freshness_decay() -> None:
    now = datetime.now(timezone.utc)
    rec = EvidenceRecord(
        evidence_type="SBOM_CYCLONEDX",
        title="Test SBOM",
        file_path="/tmp/test.json",
        sha256_checksum="a" * 64,
        validity_days_ttl=90,
        submitted_at=now,
    )

    # 1. Day 0 freshness
    assert rec.calculate_freshness(as_of=now) == 100.0
    assert not rec.is_expired

    # 2. Day 45 freshness (half-life)
    day_45 = now + timedelta(days=45)
    assert 49.0 <= rec.calculate_freshness(as_of=day_45) <= 51.0

    # 3. Day 90 freshness (expired)
    day_90 = now + timedelta(days=90)
    assert rec.calculate_freshness(as_of=day_90) == 0.0

    # 4. Day 100 freshness (capped at 0)
    day_100 = now + timedelta(days=100)
    assert rec.calculate_freshness(as_of=day_100) == 0.0


def test_evidence_cryptographic_integrity_and_tampering_detection(session: Session) -> None:
    with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
        tf.write('{"bomFormat": "CycloneDX", "version": 1}')
        temp_path = tf.name

    try:
        # Register evidence
        record = evidence_service.register_evidence(
            session,
            title="CycloneDX SBOM Ingestion",
            file_path=temp_path,
            evidence_type="SBOM_CYCLONEDX",
        )

        assert record.integrity_status == "VERIFIED_AUTHENTIC"
        assert len(record.sha256_checksum) == 64

        # Verify integrity when file is intact
        verify_res = evidence_service.verify_evidence_integrity(session, record.id)
        assert verify_res.is_valid is True
        assert verify_res.integrity_status == "VERIFIED_AUTHENTIC"

        # Simulate unauthorized file tampering / modification
        with open(temp_path, "a") as f:
            f.write("\n<!-- Malicious injection / altered content -->")

        # Verify integrity detects tampering
        tamper_res = evidence_service.verify_evidence_integrity(session, record.id)
        assert tamper_res.is_valid is False
        assert tamper_res.integrity_status == "TAMPERED_OR_CORRUPT"
        assert "mismatch" in tamper_res.message.lower()

    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def test_evidence_summary_reporting(session: Session) -> None:
    rec1 = EvidenceRecord(
        evidence_type="SBOM_SPDX",
        title="SPDX Manifest",
        file_path="/tmp/nonexistent1.json",
        sha256_checksum="b" * 64,
        validity_days_ttl=90,
        integrity_status="VERIFIED_AUTHENTIC",
        submitted_at=datetime.now(timezone.utc),
    )
    rec2 = EvidenceRecord(
        evidence_type="SECURITY_AUDIT",
        title="Expired SOC 2 Audit",
        file_path="/tmp/nonexistent2.json",
        sha256_checksum="c" * 64,
        validity_days_ttl=30,
        integrity_status="TAMPERED_OR_CORRUPT",
        submitted_at=datetime.now(timezone.utc) - timedelta(days=60),  # Stale
    )
    session.add_all([rec1, rec2])
    session.commit()

    summary = evidence_service.get_evidence_summary(session)

    assert summary.total_evidence_files == 2
    assert summary.verified_authentic_count == 1
    assert summary.tampered_or_missing_count == 1
    assert summary.stale_or_expired_count == 1
