# PostgreSQL database setup

## Architecture

The FastAPI application connects to PostgreSQL through SQLAlchemy 2.x and the
Psycopg 3 driver. `app.db.session` creates the engine from the database
environment variables and exposes `SessionLocal` for request-scoped sessions.
The ORM models share the declarative `Base` in `app.db.base`. Database schema
changes should be managed through reviewed Alembic migrations; application
startup does not create tables.

## Environment configuration

Create a root `.env` file using `.env.example` as a template. Set:

| Variable | Purpose |
| --- | --- |
| `DB_USER` | PostgreSQL application role |
| `DB_PASSWORD` | Password for the application role |
| `DB_HOST` | PostgreSQL host (defaults to `localhost`) |
| `DB_PORT` | PostgreSQL port (defaults to `5432`) |
| `DB_NAME` | Database name |
| `AUTH_SECRET_KEY` | Secret key used to sign access tokens; set a unique random value of at least 32 bytes |

Keep `.env` private and do not commit credentials. The example file contains
only placeholder values. Generate an authentication key with
`.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"`
and set it as `AUTH_SECRET_KEY` in `.env`.

## Engine and session lifecycle

The engine URL is built with SQLAlchemy's `URL.create()` and uses
`postgresql+psycopg`. `pool_pre_ping` checks pooled connections before use.
FastAPI routes that need the database should inject the `get_db` dependency.
It yields one `SessionLocal` session for the request and closes it in a
`finally` block after the request, including when an error occurs.

## Health checks

- `GET /health/live` reports that the API process is running without requiring
  a database connection.
- `GET /health/ready` runs `SELECT 1`. It returns `200` when PostgreSQL is
  reachable and `503` with a generic error message when it is unavailable.
- `GET /health` remains available for compatibility and reports API status.

Connection details and exception text are not returned by the health API.

## Run the application

Before the first run, apply database migrations and create an administrator
account as described in [authentication setup](./authentication.md).

From the repository root in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001
```

Open the interactive API documentation at `http://127.0.0.1:8001/docs`.

## Run tests

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests
```

Database health tests use mocked sessions, and model tests use an isolated
in-memory SQLite database. They do not require or modify project PostgreSQL
data.
