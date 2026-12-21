from fastapi.testclient import TestClient

from app.main import app


def test_owasp_security_headers_present_on_health_endpoint() -> None:
    with TestClient(app) as client:
        resp = client.get("/health/live")

    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "geolocation=()" in (resp.headers.get("permissions-policy") or "")


def test_api_responses_disable_intermediary_caching() -> None:
    with TestClient(app) as client:
        # Unauthenticated call to protected API route still returns 401 with no-store header
        resp = client.get("/api/v1/suppliers")

    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"
    assert resp.headers.get("x-content-type-options") == "nosniff"


def test_cors_allows_configured_local_frontend_origin() -> None:
    with TestClient(app) as client:
        resp = client.options(
            "/api/v1/suppliers",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )

    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:3000"
