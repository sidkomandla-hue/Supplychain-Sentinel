from collections.abc import Iterator
from sqlite3 import Connection as SQLiteConnection

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.services.auth_service import create_user, hash_password, verify_password
from app.services.rate_limit import LoginRateLimiter
from app.api.routes import auth as auth_routes


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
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

    def override_get_db() -> Iterator[Session]:
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(auth_routes, "login_rate_limiter", LoginRateLimiter())
    monkeypatch.setenv("AUTH_SECRET_KEY", "test-only-secret-key-with-at-least-32-bytes")
    with Session(engine) as db:
        create_user(db, "admin", "correct-horse-battery-staple", is_admin=True)

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_password_hash_is_salted_and_verified() -> None:
    first_hash = hash_password("a-long-password")
    second_hash = hash_password("a-long-password")

    assert first_hash != second_hash
    assert verify_password("a-long-password", first_hash)
    assert not verify_password("wrong-password", first_hash)
    assert not verify_password("a-long-password", "invalid")


def test_business_routes_require_authentication(client: TestClient) -> None:
    assert client.get("/api/v1/suppliers").status_code == 401
    assert client.post("/api/v1/vulnerabilities/scan-all").status_code == 401
    assert client.get("/health/live").status_code == 200


def test_login_returns_bearer_token_and_current_user(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )

    assert response.status_code == 200
    token = response.json()["access_token"]
    profile = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert profile.status_code == 200
    assert profile.json()["username"] == "admin"
    assert profile.json()["is_admin"] is True
    assert "password_hash" not in profile.json()


def test_login_rejects_bad_credentials(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "not-the-password"},
    )
    unknown_user = client.post(
        "/api/v1/auth/token",
        data={"username": "unknown", "password": "not-the-password"},
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert unknown_user.status_code == response.status_code
    assert unknown_user.json() == response.json()


def test_login_is_rate_limited_after_five_attempts(client: TestClient) -> None:
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/token",
            data={"username": "admin", "password": "incorrect-password"},
        )
        assert response.status_code == 401

    limited = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "60"
    assert limited.json()["detail"] == "Too many sign-in attempts. Try again later."


def test_rate_limit_expires_and_bounds_client_state() -> None:
    limiter = LoginRateLimiter(attempts=2, window_seconds=10, max_clients=2)

    assert limiter.retry_after("first", now=0) is None
    assert limiter.retry_after("first", now=1) is None
    assert limiter.retry_after("first", now=2) == 8
    assert limiter.retry_after("first", now=10) is None
    assert limiter.retry_after("second", now=10) is None
    assert limiter.retry_after("third", now=10) == 10
    assert limiter.retry_after("third", now=20) is None


def test_login_requires_a_configured_signing_secret(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUTH_SECRET_KEY", "too-short")
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "Authentication is not configured"}


def test_only_admin_can_create_users(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    admin_headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }
    created = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"username": "analyst", "password": "a-strong-analyst-password"},
    )

    assert created.status_code == 201
    assert created.json()["is_admin"] is False
    assert "password_hash" not in created.json()

    analyst_login = client.post(
        "/api/v1/auth/token",
        data={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    analyst_headers = {
        "Authorization": f"Bearer {analyst_login.json()['access_token']}"
    }
    forbidden = client.post(
        "/api/v1/auth/users",
        headers=analyst_headers,
        json={"username": "other", "password": "a-strong-other-password"},
    )
    assert forbidden.status_code == 403


def test_analyst_and_viewer_have_distinct_permissions(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    admin_headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }

    for username, role in (("analyst", "analyst"), ("viewer", "viewer")):
        created = client.post(
            "/api/v1/auth/users",
            headers=admin_headers,
            json={
                "username": username,
                "password": f"a-strong-{username}-password",
                "role": role,
            },
        )
        assert created.status_code == 201
        assert created.json()["role"] == role

    analyst_login = client.post(
        "/api/v1/auth/token",
        data={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    analyst_headers = {
        "Authorization": f"Bearer {analyst_login.json()['access_token']}"
    }
    viewer_login = client.post(
        "/api/v1/auth/token",
        data={"username": "viewer", "password": "a-strong-viewer-password"},
    )
    viewer_headers = {
        "Authorization": f"Bearer {viewer_login.json()['access_token']}"
    }

    assert client.get("/api/v1/suppliers", headers=viewer_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/suppliers",
            headers=viewer_headers,
            json={"supplier_code": "VIEW", "legal_name": "Viewer cannot write"},
        ).status_code
        == 403
    )
    analyst_supplier = client.post(
        "/api/v1/suppliers",
        headers=analyst_headers,
        json={"supplier_code": "ANALYST", "legal_name": "Analyst can write"},
    )
    assert analyst_supplier.status_code == 201
    supplier_id = analyst_supplier.json()["id"]
    assert (
        client.get(f"/api/v1/suppliers/{supplier_id}", headers=viewer_headers).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/suppliers/{supplier_id}",
            headers=viewer_headers,
            json={"legal_name": "Viewer cannot edit"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/suppliers/{supplier_id}", headers=viewer_headers).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/sbom/ingest-json",
            headers=viewer_headers,
            json={},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/auth/users", headers=analyst_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/vulnerabilities/scan-all",
            headers=viewer_headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/vulnerabilities/scan-all",
            headers=analyst_headers,
        ).status_code
        == 200
    )


def test_admin_can_read_actor_attributed_audit_events(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    profile = client.get("/api/v1/auth/me", headers=admin_headers).json()
    created = client.post(
        "/api/v1/suppliers",
        headers=admin_headers,
        json={"supplier_code": "AUDIT", "legal_name": "Audited supplier"},
    )
    supplier_id = created.json()["id"]
    client.patch(
        f"/api/v1/suppliers/{supplier_id}",
        headers=admin_headers,
        json={"legal_name": "Updated audited supplier"},
    )

    events = client.get("/api/v1/audit?page=1&page_size=100", headers=admin_headers)
    assert events.status_code == 200
    supplier_events = [
        item
        for item in events.json()["items"]
        if item["target_type"] == "suppliers" and item["target_id"] == supplier_id
    ]
    assert {item["action"] for item in supplier_events} == {"create", "update"}
    assert all(item["actor_id"] == profile["id"] for item in supplier_events)
    assert all("Updated audited supplier" not in str(item) for item in supplier_events)

    client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"username": "auditor", "password": "a-strong-auditor-password"},
    )
    analyst_login = client.post(
        "/api/v1/auth/token",
        data={"username": "auditor", "password": "a-strong-auditor-password"},
    )
    assert client.get(
        "/api/v1/audit",
        headers={"Authorization": f"Bearer {analyst_login.json()['access_token']}"},
    ).status_code == 403


def test_user_creation_rejects_short_passwords(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }
    response = client.post(
        "/api/v1/auth/users",
        headers=headers,
        json={"username": "short-password-user", "password": "short"},
    )

    assert response.status_code == 422


def test_admin_can_list_and_deactivate_users(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }
    created = client.post(
        "/api/v1/auth/users",
        headers=headers,
        json={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    user_id = created.json()["id"]

    users = client.get("/api/v1/auth/users", headers=headers)
    assert users.status_code == 200
    assert [user["username"] for user in users.json()] == ["admin", "analyst"]
    assert "password_hash" not in str(users.json())

    analyst_login = client.post(
        "/api/v1/auth/token",
        data={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    analyst_token = analyst_login.json()["access_token"]
    deactivated = client.delete(f"/api/v1/auth/users/{user_id}", headers=headers)
    assert deactivated.status_code == 200
    assert deactivated.json()["is_active"] is False

    old_token_response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert old_token_response.status_code == 401


def test_admin_cannot_deactivate_self(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }
    profile = client.get("/api/v1/auth/me", headers=headers).json()

    self_deactivation = client.delete(
        f"/api/v1/auth/users/{profile['id']}",
        headers=headers,
    )
    assert self_deactivation.status_code == 409

    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200


def test_admin_can_deactivate_another_admin_without_disabling_self(
    client: TestClient,
) -> None:
    first_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    first_headers = {
        "Authorization": f"Bearer {first_login.json()['access_token']}"
    }
    second_admin = client.post(
        "/api/v1/auth/users",
        headers=first_headers,
        json={
            "username": "second-admin",
            "password": "a-strong-second-admin-password",
            "is_admin": True,
        },
    )
    response = client.delete(
        f"/api/v1/auth/users/{second_admin.json()['id']}",
        headers=first_headers,
    )

    assert response.status_code == 200
    assert response.json()["is_active"] is False
    assert client.get("/api/v1/auth/me", headers=first_headers).status_code == 200


def test_non_admin_cannot_list_or_deactivate_users(client: TestClient) -> None:
    admin_login = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
    )
    admin_headers = {
        "Authorization": f"Bearer {admin_login.json()['access_token']}"
    }
    created = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    analyst_login = client.post(
        "/api/v1/auth/token",
        data={"username": "analyst", "password": "a-strong-analyst-password"},
    )
    analyst_headers = {
        "Authorization": f"Bearer {analyst_login.json()['access_token']}"
    }

    assert client.get("/api/v1/auth/users", headers=analyst_headers).status_code == 403
    assert (
        client.delete(
            f"/api/v1/auth/users/{created.json()['id']}",
            headers=analyst_headers,
        ).status_code
        == 403
    )
