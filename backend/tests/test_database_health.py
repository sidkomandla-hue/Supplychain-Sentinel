from collections.abc import Iterator
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.db import session as database
from app.db.session import get_db
from app.main import app


@pytest.fixture
def client() -> Iterator[TestClient]:
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def test_application_starts_and_existing_routes_remain_compatible(
    client: TestClient,
) -> None:
    root_response = client.get("/")
    health_response = client.get("/health")

    assert root_response.status_code == 200
    assert "SupplyChain Sentinel" in root_response.json()["message"]
    assert health_response.status_code == 200
    assert health_response.json() == {
        "status": "ok",
        "service": "TrustVerify API",
    }


def test_liveness_endpoint_does_not_require_database(client: TestClient) -> None:
    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "TrustVerify API",
    }


def test_readiness_executes_select_one(client: TestClient) -> None:
    db = Mock(spec=Session)
    db.execute.return_value.scalar_one.return_value = 1

    def override_get_db() -> Iterator[Session]:
        yield db

    app.dependency_overrides[get_db] = override_get_db

    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected"}
    db.execute.assert_called_once()
    statement = db.execute.call_args.args[0]
    assert str(statement) == str(text("SELECT 1"))


def test_readiness_returns_service_unavailable_on_database_error(
    client: TestClient,
) -> None:
    db = Mock(spec=Session)
    db.execute.side_effect = OperationalError(
        "SELECT 1",
        {},
        OSError("database connection refused"),
    )

    def override_get_db() -> Iterator[Session]:
        yield db

    app.dependency_overrides[get_db] = override_get_db

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Database is unavailable"}
    assert "connection refused" not in response.text


def test_database_dependency_closes_session(monkeypatch: pytest.MonkeyPatch) -> None:
    db = Mock(spec=Session)
    monkeypatch.setattr(database, "SessionLocal", lambda: db)

    dependency = get_db()
    assert next(dependency) is db
    dependency.close()

    db.close.assert_called_once()


def test_documentation_includes_health_endpoints(client: TestClient) -> None:
    docs_response = client.get("/docs")
    openapi_response = client.get("/openapi.json")

    assert docs_response.status_code == 200
    assert openapi_response.status_code == 200
    paths = openapi_response.json()["paths"]
    assert "/health/live" in paths
    assert "/health/ready" in paths
