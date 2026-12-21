from collections.abc import Iterator
from sqlite3 import Connection as SQLiteConnection

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from app.db.base import Base
from app.models.component import Component, ComponentStatus
from app.models.vulnerability import Vulnerability
from app.services import threat_feeds_service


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


def test_parse_nvd_v2_response_extracts_cvss31_and_severity() -> None:
    sample_nvd = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-3094",
                    "descriptions": [
                        {"lang": "es", "value": "Descripcion en espanol"},
                        {"lang": "en", "value": "Malicious backdoor discovered in upstream XZ Utils tarballs."},
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                }
            }
        ]
    }
    parsed = threat_feeds_service.parse_nvd_v2_response(sample_nvd)
    assert len(parsed) == 1
    assert parsed[0]["cve_id"] == "CVE-2024-3094"
    assert parsed[0]["cvss_score"] == 10.0
    assert parsed[0]["severity"] == "CRITICAL"
    assert parsed[0]["source"] == "NVD_2_0"


def test_sync_live_threat_feeds_ingests_and_enriches_epss_kev(session: Session) -> None:
    comp = Component(
        component_name="xz-utils",
        component_type="software_library",
        manufacturer="Tukaani",
        part_number="XZ-5.6.0",
        version="5.6.0",
        status=ComponentStatus.ACTIVE,
    )
    session.add(comp)
    session.commit()

    run = threat_feeds_service.sync_live_threat_feeds(
        db=session,
        component_id=comp.id,
        include_nvd=True,
        include_osv=True,
        include_epss=True,
        live_network=False,
    )

    assert run.status == "COMPLETED"
    assert run.components_checked == 1
    assert run.cves_ingested >= 1
    assert run.epss_enriched >= 1

    vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2024-3094"))
    assert vuln is not None
    assert vuln.is_kev is True
    assert vuln.epss_score is not None and vuln.epss_score >= 0.90

    history = threat_feeds_service.list_feed_sync_history(session)
    assert len(history) == 1
    assert history[0].id == run.id


def test_enrich_epss_counts_kev_and_high_probability(session: Session) -> None:
    comp = Component(
        component_name="log4j-core",
        component_type="software_library",
        version="2.14.1",
        status=ComponentStatus.ACTIVE,
    )
    session.add(comp)
    session.flush()
    session.add(
        Vulnerability(
            component_id=comp.id,
            cve_id="CVE-2021-44228",
            summary="Log4Shell",
            severity="CRITICAL",
            cvss_score=10.0,
        )
    )
    session.commit()

    result = threat_feeds_service.enrich_vulnerabilities_with_epss(session, live_network=False)
    assert result.vulnerabilities_checked == 1
    assert result.epss_enriched_count == 1
    assert result.kev_flagged_count == 1
    assert result.high_exploit_probability_count == 1
