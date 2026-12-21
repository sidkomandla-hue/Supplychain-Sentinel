# Supplier and component management

## Entities and relationships

- **Supplier** has a UUID identifier, unique supplier code, required legal name,
  optional description, country, website and contact email, one of `active`,
  `inactive` or `under_review`, and UTC creation/update timestamps.
- **Component** has a UUID identifier, required name and type, optional
  manufacturer, part number, version and description, one of `active`,
  `deprecated` or `retired`, and UTC creation/update timestamps.
- **SupplierComponent** is the many-to-many association. It records both
  foreign keys, optional supplier part number, `active`/`inactive` relationship
  status, and UTC timestamps.

Supplier codes are unique. A component's manufacturer/part-number pair is
unique when both are supplied (PostgreSQL permits multiple NULL values in this
unique constraint). Supplier-component pairs are unique. Association foreign
keys use `ON DELETE RESTRICT`; the API also returns `409 Conflict` when a
supplier or component is still associated. SQLAlchemy relationships are
bidirectionally back-populated.

## API

All management endpoints are under `/api/v1`.

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/suppliers` | Create a supplier (`201`) |
| `GET` | `/suppliers` | Paginate suppliers; `search` matches name/code, `status` filters |
| `GET` | `/suppliers/{supplier_id}` | Retrieve a supplier |
| `PATCH` | `/suppliers/{supplier_id}` | Update supplied fields |
| `DELETE` | `/suppliers/{supplier_id}` | Delete an unassociated supplier (`204`) |
| `POST` | `/suppliers/{supplier_id}/components` | Associate a component |
| `GET` | `/suppliers/{supplier_id}/components` | List a supplier's components |
| `DELETE` | `/suppliers/{supplier_id}/components/{component_id}` | Remove an association (`204`) |
| `POST` | `/components` | Create a component (`201`) |
| `GET` | `/components` | Paginate/search/filter components |
| `GET` | `/components/{component_id}` | Retrieve a component |
| `PATCH` | `/components/{component_id}` | Update supplied fields |
| `DELETE` | `/components/{component_id}` | Delete an unassociated component (`204`) |
| `GET` | `/components/{component_id}/suppliers` | List a component's suppliers |

List endpoints accept `page` (default `1`) and `page_size` (default `20`,
maximum `100`) and return `items`, `page`, `page_size` and `total`. Results are
ordered by newest creation time, then UUID for a stable tie-break.

Example supplier request:

```json
{
  "supplier_code": "<internal-code>",
  "legal_name": "<legal-name>",
  "country": "<country>",
  "website": "https://<supplier-domain>",
  "contact_email": "<business-email>"
}
```

Example component request:

```json
{
  "component_name": "<component-name>",
  "component_type": "<classification>",
  "manufacturer": "<manufacturer>",
  "part_number": "<manufacturer-part-number>",
  "version": "<version>"
}
```

Example association request:

```json
{
  "component_id": "<component-uuid>",
  "supplier_part_number": "<supplier-reference>"
}
```

Create and update responses contain the resource UUID, fields, status, and
timestamps. Association creation also returns its UUID and both foreign keys.
Nested relationship list responses include the association and its related
supplier or component. Invalid input returns `422`, missing resources return
`404`, uniqueness/reference conflicts return `409`, and database failures
return a generic `503` without exposing SQL or connection details.

## Migrations

Alembic reads the existing `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, and
`DB_NAME` settings from the root `.env`. From the repository root:

```powershell
.\.venv\Scripts\python.exe -m alembic -c alembic.ini current
.\.venv\Scripts\python.exe -m alembic -c alembic.ini revision --autogenerate -m "describe schema change"
.\.venv\Scripts\python.exe -m alembic -c alembic.ini upgrade head
```

Review every generated migration before applying it. Do not use
`Base.metadata.create_all()` to manage the production schema. The initial
revision creates the supplier, component, and association tables without
inserting business data or dropping existing tables.

## Run and test

Start the development API on port `8001` from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001
```

Run all tests:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests
```

The supplier/component API tests use an isolated in-memory SQLite database
with foreign-key enforcement. They do not read or modify project PostgreSQL
records.

## Limitations

Business API endpoints require a bearer token. See
[authentication setup](./authentication.md) for administrator provisioning
and account management. Deploy behind HTTPS and do not expose this service
directly to untrusted networks without additional operational controls such as
rate limiting and audit logging.
