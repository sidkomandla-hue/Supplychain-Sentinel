import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db.base import Base
from app.services import sbom_service
from app.services.exceptions import InvalidResourceInput


@pytest.fixture
def session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Session]:
    monkeypatch.setattr(sbom_service, "EVIDENCE_DIR", tmp_path / "sboms")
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


def test_detect_format_cyclonedx() -> None:
    data = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
    fmt, version = sbom_service.detect_sbom_format(data)
    assert fmt == "CycloneDX"
    assert version == "1.5"


def test_detect_format_spdx() -> None:
    data = {"spdxVersion": "SPDX-2.3", "packages": []}
    fmt, version = sbom_service.detect_sbom_format(data)
    assert fmt == "SPDX"
    assert version == "SPDX-2.3"


def test_detect_format_invalid() -> None:
    data = {"unknown": "document"}
    with pytest.raises(InvalidResourceInput):
        sbom_service.detect_sbom_format(data)


def test_ingest_cyclonedx_sbom(session: Session) -> None:
    sample_cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "supplier": {
                "name": "CloudScale Systems",
                "url": "https://cloudscale.com",
            }
        },
        "components": [
            {
                "name": "spring-boot-starter-web",
                "type": "library",
                "group": "org.springframework.boot",
                "version": "3.2.4",
                "purl": "pkg:maven/org.springframework.boot/spring-boot-starter-web@3.2.4",
            },
            {
                "name": "openssl-crypto",
                "type": "library",
                "group": "org.openssl",
                "version": "3.3.0",
                "purl": "pkg:generic/openssl@3.3.0",
            },
        ],
    }

    raw_bytes = json.dumps(sample_cyclonedx).encode("utf-8")
    result = sbom_service.ingest_sbom(session, raw_bytes, "test_cyclonedx.json")

    assert result.format_detected == "CycloneDX"
    assert result.supplier_name == "CloudScale Systems"
    assert result.total_components_detected == 2
    assert result.components_created == 2
    assert result.associations_created == 2
    assert len(result.ingested_components) == 2
    assert result.sha256_checksum is not None


def test_ingest_spdx_sbom(session: Session) -> None:
    sample_spdx = {
        "spdxVersion": "SPDX-2.3",
        "name": "Embedded-Gateway",
        "creationInfo": {
            "creatorComment": "Nordic Solutions"
        },
        "packages": [
            {
                "name": "FreeRTOS-Kernel",
                "versionInfo": "10.5.1",
                "supplier": "Organization: Amazon Web Services",
                "packageFileName": "freertos.tar.gz",
            }
        ],
    }

    raw_bytes = json.dumps(sample_spdx).encode("utf-8")
    result = sbom_service.ingest_sbom(session, raw_bytes, "test_spdx.json")

    assert result.format_detected == "SPDX"
    assert result.supplier_name == "Nordic Solutions"
    assert result.total_components_detected == 1
    assert result.components_created == 1
    assert result.associations_created == 1


def test_extract_spdx_data_uses_creator_organization_and_manufacturer_fallback() -> None:
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "name": "Conditional Platform",
        "creationInfo": {
            "creators": [
                "Tool: SPDX-Tools-2.3.0",
                "Organization: Secure Systems Lab",
            ]
        },
        "packages": [
            {
                "name": "openssl-crypto",
                "versionInfo": "3.3.0",
                "packageFileName": "openssl.tar.gz",
                "supplier": "Organization: OpenSSL Project",
            }
        ],
    }

    supplier_data, components = sbom_service.extract_spdx_data(spdx)

    assert supplier_data["legal_name"] == "Secure Systems Lab"
    assert components[0]["manufacturer"] == "OpenSSL Project"
    assert components[0]["component_type"] == "software_library"


def test_extract_cyclonedx_data_accepts_metadata_manufacturer_fallback() -> None:
    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "manufacturer": {"name": "Apex Embedded"},
            "component": {"name": "Apex Controller"},
        },
        "components": [{
            "name": "spring-boot-starter-web",
            "type": "application",
            "group": "org.springframework.boot",
            "version": "3.2.4",
            "purl": "pkg:maven/org.springframework.boot/spring-boot-starter-web@3.2.4",
        }],
    }

    supplier_data, components = sbom_service.extract_cyclonedx_data(cyclonedx)

    assert supplier_data["legal_name"] == "Apex Embedded"
    assert components[0]["component_type"] == "software_application"


def test_verify_evidence_file_matches_archive_and_rejects_mismatch() -> None:
    payload = b"supply-chain-evidence"
    digest = hashlib.sha256(payload).hexdigest()
    evidence_dir = sbom_service.ensure_evidence_dir()
    archive_path = evidence_dir / f"{digest[:12]}_archive.json"
    archive_path.write_bytes(payload)

    try:
        result = sbom_service.verify_evidence_file(payload, "archive.json")
        assert result.is_verified is True
        assert result.verification_status == "VERIFIED"
        assert result.evidence_file is not None
        assert result.sha256_checksum == digest

        mismatch = sbom_service.verify_evidence_file(b"different-payload", "archive.json")
        assert mismatch.is_verified is False
        assert mismatch.verification_status == "MISMATCHED_OR_NOT_FOUND"
    finally:
        if archive_path.exists():
            archive_path.unlink()


def test_ingest_package_json_manifest(session: Session) -> None:
    package_json = {
        "name": "payments-gateway-ui",
        "version": "1.2.0",
        "author": "FinTech Core Team",
        "dependencies": {
            "react": "^18.3.1",
            "axios": "~1.6.0",
        },
        "devDependencies": {
            "vite": "^6.1.0",
        },
    }
    raw_bytes = json.dumps(package_json).encode("utf-8")
    result = sbom_service.ingest_sbom(session, raw_bytes, "package.json")

    assert result.format_detected == "NPM_PACKAGE_JSON"
    assert result.supplier_name == "FinTech Core Team"
    assert result.total_components_detected == 3
    assert result.components_created == 3
    names_versions = {c.component_name: c.version for c in result.ingested_components}
    assert names_versions["react"] == "18.3.1"
    assert names_versions["axios"] == "1.6.0"


def test_ingest_requirements_txt_manifest(session: Session) -> None:
    req_txt = (
        "# Backend Python dependencies\n"
        "fastapi==0.162.0\n"
        "log4j-core==2.14.1\n"
        "pydantic>=2.14.1\n"
        "-r extra.txt\n"
    )
    result = sbom_service.ingest_sbom(session, req_txt.encode("utf-8"), "requirements.txt")

    assert result.format_detected == "PYTHON_REQUIREMENTS"
    assert result.total_components_detected == 3
    assert result.components_created == 3
    names_versions = {c.component_name: c.version for c in result.ingested_components}
    assert names_versions["fastapi"] == "0.162.0"
    assert names_versions["log4j-core"] == "2.14.1"
    assert names_versions["pydantic"] == "2.14.1"
