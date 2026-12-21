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
from app.api.dependencies import get_current_user
from app.main import app
from app.models.user import User


@pytest.fixture
def db_engine() -> Iterator[Engine]:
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
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def client(db_engine: Engine) -> Iterator[TestClient]:
    def override_get_db() -> Iterator[Session]:
        with Session(db_engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: User(
        username="test-admin",
        password_hash="unused",
        is_admin=True,
    )
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def create_supplier(
    client: TestClient,
    *,
    code: str = "SUP-001",
    name: str = "Northwind Components",
) -> dict[str, object]:
    response = client.post(
        "/api/v1/suppliers",
        json={
            "supplier_code": code,
            "legal_name": name,
            "contact_email": "vendor@example.com",
            "website": "https://vendor.example.com",
        },
    )
    assert response.status_code == 201
    return response.json()


def create_component(
    client: TestClient,
    *,
    name: str = "Secure Module",
    manufacturer: str = "Example Manufacturing",
    part_number: str = "EM-001",
) -> dict[str, object]:
    response = client.post(
        "/api/v1/components",
        json={
            "component_name": name,
            "component_type": "hardware",
            "manufacturer": manufacturer,
            "part_number": part_number,
        },
    )
    assert response.status_code == 201
    return response.json()


def test_supplier_create_get_and_update(client: TestClient) -> None:
    created = create_supplier(client)

    retrieved = client.get(f"/api/v1/suppliers/{created['id']}")
    updated = client.patch(
        f"/api/v1/suppliers/{created['id']}",
        json={"legal_name": "Northwind Secure Components", "country": "NZ"},
    )

    assert retrieved.status_code == 200
    assert retrieved.json()["supplier_code"] == "SUP-001"
    assert updated.status_code == 200
    assert updated.json()["legal_name"] == "Northwind Secure Components"
    assert updated.json()["country"] == "NZ"


def test_supplier_duplicate_code_returns_conflict_and_keeps_transaction_usable(
    client: TestClient,
) -> None:
    create_supplier(client)

    duplicate = client.post(
        "/api/v1/suppliers",
        json={"supplier_code": "SUP-001", "legal_name": "Duplicate"},
    )
    listing = client.get("/api/v1/suppliers")

    assert duplicate.status_code == 409
    assert "UNIQUE" not in duplicate.text
    assert listing.status_code == 200
    assert listing.json()["total"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"supplier_code": "", "legal_name": "Valid Name"},
        {"supplier_code": "SUP-X", "legal_name": ""},
        {"supplier_code": "SUP-X", "legal_name": "Valid Name", "contact_email": "bad"},
        {"supplier_code": "SUP-X", "legal_name": "Valid Name", "website": "not a URL"},
        {"supplier_code": "SUP-X", "legal_name": "Valid Name", "unknown": "field"},
    ],
)
def test_invalid_supplier_input_returns_validation_error(
    client: TestClient,
    payload: dict[str, object],
) -> None:
    response = client.post("/api/v1/suppliers", json=payload)

    assert response.status_code == 422


def test_supplier_pagination_search_and_status_filter(client: TestClient) -> None:
    alpha = create_supplier(client, code="SUP-ALPHA", name="Alpha Services")
    create_supplier(client, code="SUP-BETA", name="Beta Devices")
    client.patch(
        f"/api/v1/suppliers/{alpha['id']}",
        json={"status": "inactive"},
    )
    beta = client.get("/api/v1/suppliers?search=beta&status=active&page=1&page_size=1")
    page = client.get("/api/v1/suppliers?page=2&page_size=1")

    assert beta.status_code == 200
    assert beta.json()["total"] == 1
    assert beta.json()["items"][0]["supplier_code"] == "SUP-BETA"
    assert page.status_code == 200
    assert page.json()["page"] == 2
    assert page.json()["page_size"] == 1
    assert len(page.json()["items"]) == 1


def test_component_create_get_and_update(client: TestClient) -> None:
    created = create_component(client)

    retrieved = client.get(f"/api/v1/components/{created['id']}")
    updated = client.patch(
        f"/api/v1/components/{created['id']}",
        json={"component_name": "Secure Hardware Module", "status": "deprecated"},
    )

    assert retrieved.status_code == 200
    assert retrieved.json()["component_type"] == "hardware"
    assert updated.status_code == 200
    assert updated.json()["component_name"] == "Secure Hardware Module"
    assert updated.json()["status"] == "deprecated"


def test_duplicate_component_identity_returns_conflict(client: TestClient) -> None:
    create_component(client)

    duplicate = client.post(
        "/api/v1/components",
        json={
            "component_name": "Duplicate Module",
            "component_type": "hardware",
            "manufacturer": "Example Manufacturing",
            "part_number": "EM-001",
        },
    )

    assert duplicate.status_code == 409
    assert "UNIQUE" not in duplicate.text


@pytest.mark.parametrize(
    "payload",
    [
        {"component_name": "", "component_type": "hardware"},
        {"component_name": "Valid", "component_type": ""},
        {
            "component_name": "Valid",
            "component_type": "hardware",
            "manufacturer": "Manufacturer without a part number",
        },
        {"component_name": "Valid", "component_type": "hardware", "status": "unknown"},
    ],
)
def test_invalid_component_input_returns_validation_error(
    client: TestClient,
    payload: dict[str, object],
) -> None:
    response = client.post("/api/v1/components", json=payload)

    assert response.status_code == 422


def test_component_pagination_search_and_filters(client: TestClient) -> None:
    create_component(client, name="Alpha Board", manufacturer="Maker A", part_number="A1")
    create_component(client, name="Beta Software", manufacturer="Maker B", part_number="B1")

    response = client.get(
        "/api/v1/components?search=beta&component_type=hardware&status=active"
    )
    page = client.get("/api/v1/components?page=2&page_size=1")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["component_name"] == "Beta Software"
    assert page.json()["total"] == 2
    assert len(page.json()["items"]) == 1


def test_component_search_includes_component_type(client: TestClient) -> None:
    create_component(
        client,
        name="Identity Provider",
        manufacturer="Example",
        part_number="IDP-1",
    )

    response = client.get("/api/v1/components?search=hardware")

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_supplier_component_association_and_reverse_listing(
    client: TestClient,
) -> None:
    supplier = create_supplier(client)
    component = create_component(client)

    associated = client.post(
        f"/api/v1/suppliers/{supplier['id']}/components",
        json={
            "component_id": component["id"],
            "supplier_part_number": "SUP-EM-001",
        },
    )
    supplier_components = client.get(
        f"/api/v1/suppliers/{supplier['id']}/components"
    )
    component_suppliers = client.get(
        f"/api/v1/components/{component['id']}/suppliers"
    )

    assert associated.status_code == 201
    assert associated.json()["supplier_id"] == supplier["id"]
    assert associated.json()["component_id"] == component["id"]
    assert supplier_components.status_code == 200
    assert supplier_components.json()[0]["component"]["component_name"] == "Secure Module"
    assert component_suppliers.status_code == 200
    assert component_suppliers.json()[0]["supplier"]["supplier_code"] == "SUP-001"


def test_association_invalid_ids_and_malformed_uuid(client: TestClient) -> None:
    missing_supplier = client.post(
        "/api/v1/suppliers/00000000-0000-0000-0000-000000000001/components",
        json={"component_id": "00000000-0000-0000-0000-000000000002"},
    )
    invalid_uuid = client.get("/api/v1/suppliers/not-a-uuid")
    supplier = create_supplier(client)
    missing_component = client.post(
        f"/api/v1/suppliers/{supplier['id']}/components",
        json={"component_id": "00000000-0000-0000-0000-000000000002"},
    )

    assert missing_supplier.status_code == 404
    assert missing_component.status_code == 404
    assert invalid_uuid.status_code == 422


def test_duplicate_association_returns_conflict(client: TestClient) -> None:
    supplier = create_supplier(client)
    component = create_component(client)
    path = f"/api/v1/suppliers/{supplier['id']}/components"
    payload = {"component_id": component["id"]}

    assert client.post(path, json=payload).status_code == 201
    duplicate = client.post(path, json=payload)

    assert duplicate.status_code == 409
    assert "UNIQUE" not in duplicate.text


def test_association_removal_and_protected_entity_deletion(
    client: TestClient,
) -> None:
    supplier = create_supplier(client)
    component = create_component(client)
    client.post(
        f"/api/v1/suppliers/{supplier['id']}/components",
        json={"component_id": component["id"]},
    )

    supplier_delete = client.delete(f"/api/v1/suppliers/{supplier['id']}")
    component_delete = client.delete(f"/api/v1/components/{component['id']}")
    remove_association = client.delete(
        f"/api/v1/suppliers/{supplier['id']}/components/{component['id']}"
    )
    supplier_delete_after = client.delete(f"/api/v1/suppliers/{supplier['id']}")
    component_delete_after = client.delete(f"/api/v1/components/{component['id']}")

    assert supplier_delete.status_code == 409
    assert component_delete.status_code == 409
    assert remove_association.status_code == 204
    assert supplier_delete_after.status_code == 204
    assert component_delete_after.status_code == 204


def test_unknown_resources_return_not_found(client: TestClient) -> None:
    missing = "00000000-0000-0000-0000-000000000099"

    assert client.get(f"/api/v1/suppliers/{missing}").status_code == 404
    assert client.patch(
        f"/api/v1/components/{missing}",
        json={"component_name": "Updated"},
    ).status_code == 404
    assert client.delete(f"/api/v1/components/{missing}").status_code == 404


def test_openapi_documents_supplier_component_routes(client: TestClient) -> None:
    response = client.get("/openapi.json")

    assert response.status_code == 200
    paths = response.json()["paths"]
    assert "/api/v1/suppliers" in paths
    assert "/api/v1/components" in paths
    assert "/api/v1/components/orphans" in paths
    assert "/api/v1/suppliers/{supplier_id}/components" in paths
    assert "/api/v1/components/{component_id}/suppliers" in paths


def test_smart_orphan_cleanup_on_supplier_delete_and_bulk_orphan_clear(
    client: TestClient,
) -> None:
    sup_a = create_supplier(client, code="SUP-A", name="Vendor A")
    sup_b = create_supplier(client, code="SUP-B", name="Vendor B")
    exclusive_comp = create_component(
        client, name="Exclusive Lib", manufacturer="MakerA", part_number="EX-1"
    )
    shared_comp = create_component(
        client, name="Shared Lib", manufacturer="MakerS", part_number="SH-1"
    )
    orphan_comp = create_component(
        client, name="Unlinked Lib", manufacturer="MakerU", part_number="OR-1"
    )

    client.post(f"/api/v1/suppliers/{sup_a['id']}/components", json={"component_id": exclusive_comp["id"]})
    client.post(f"/api/v1/suppliers/{sup_a['id']}/components", json={"component_id": shared_comp["id"]})
    client.post(f"/api/v1/suppliers/{sup_b['id']}/components", json={"component_id": shared_comp["id"]})

    # Deleting Vendor A with cascade_orphans=true deletes Exclusive Lib but preserves Shared Lib
    del_resp = client.delete(f"/api/v1/suppliers/{sup_a['id']}?cascade_orphans=true")
    assert del_resp.status_code == 204
    assert client.get(f"/api/v1/components/{exclusive_comp['id']}").status_code == 404
    assert client.get(f"/api/v1/components/{shared_comp['id']}").status_code == 200

    # Bulk clearing unlinked components removes Unlinked Lib but keeps Shared Lib
    orphan_resp = client.delete("/api/v1/components/orphans")
    assert orphan_resp.status_code == 200
    assert orphan_resp.json()["deleted_count"] == 1
    assert client.get(f"/api/v1/components/{orphan_comp['id']}").status_code == 404
    assert client.get(f"/api/v1/components/{shared_comp['id']}").status_code == 200
