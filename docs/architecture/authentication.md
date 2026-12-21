# User authentication

## Overview

Business API routes require a signed bearer token. Authentication uses
30-minute HS256 JWTs, unique per-user salts with scrypt password hashes, and
inactive-account checks on every request. Passwords are never returned by the
API. Usernames are case-insensitive; passwords must be 12-128 characters.

## Roles and permissions

| Capability | Admin | Analyst | Viewer |
| --- | :---: | :---: | :---: |
| View suppliers, components, SBOM evidence, risk, and HBOM data | Yes | Yes | Yes |
| Create, update, and delete suppliers, components, and relationships | Yes | Yes | No |
| Ingest SBOMs and run vulnerability scans | Yes | Yes | No |
| Create, list, and deactivate user accounts | Yes | No | No |

These permissions are enforced by the API, not just by the frontend. The
`role` field is authoritative. The `is_admin` response field remains as a
read-only compatibility field for existing clients.

The public routes are:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/auth/token` | Exchange username/password for an access token |
| `GET` | `/api/v1/auth/me` | Return the authenticated user's profile |
| `POST` | `/api/v1/auth/users` | Create an account; administrators only |
| `GET` | `/api/v1/auth/users` | List accounts; administrators only |
| `DELETE` | `/api/v1/auth/users/{user_id}` | Deactivate an account; administrators only |
| `GET` | `/api/v1/audit` | Read the paginated change log; administrators only |
| `GET` | `/health`, `/health/live`, `/health/ready` | Operational health probes |

All supplier, component, SBOM, vulnerability, and hardware BOM routes require
`Authorization: Bearer <access_token>`. The first administrator is provisioned
through the local command line; there is no public signup endpoint.

## First-time setup

1. Generate a unique signing key and set `AUTH_SECRET_KEY` in the root `.env`:

   ```powershell
   .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

   Copy the generated value into `.env`. The application rejects signing keys
   shorter than 32 bytes. Never reuse the example value or commit `.env`.
2. Apply migrations from the repository root:

   ```powershell
   .\.venv\Scripts\python.exe -m alembic -c alembic.ini upgrade head
   ```
3. Create the first administrator. Enter the backend directory so Python can
   import the application package:

   ```powershell
   Set-Location backend
   ..\.venv\Scripts\python.exe -m app.auth_cli create-admin --username admin
   ```

   The command prompts for the password twice and does not accept a password
   argument, avoiding shell history exposure.
4. Start the API and frontend as described in the project run instructions,
   then sign in through the frontend:

   ```powershell
   # From the repository root, in one terminal
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001

   # From the frontend directory, in another terminal
   npm run dev
   ```

Administrators can create and review accounts through the **Users** control
in the frontend or the administrator-only API endpoints. Grant administrator
access only to trusted accounts. Deactivation is immediate, including for
unexpired access tokens. Administrators cannot deactivate their own account.
The user-management panel allows admins to assign any of the three roles.

The user-role migration maps existing administrator accounts to `admin` and
other existing accounts to `analyst`, preserving their former supply-chain
data access. New accounts default to `analyst` unless the administrator
selects another role.

## Audit log

Authenticated database changes to users, suppliers, components, supplier
relationships, and vulnerability records are recorded in the same database
transaction as the change. Each event stores the actor ID, action, entity
type, entity ID, and timestamp. Request bodies, passwords, bearer tokens,
SBOM contents, and other field values are not copied into the audit log.
Administrators can review events in the frontend **Audit** panel or through
`GET /api/v1/audit?page=1&page_size=50`.

The audit log is append-only through the application API. Restrict direct
database access and establish a retention/backup policy appropriate to the
deployment. Changes made outside this application are not captured.

## Sign-in throttling

The token endpoint allows five sign-in requests per peer IP address per
60-second rolling window. Further requests receive `429 Too Many Requests`
and a `Retry-After` header. The in-memory limiter is bounded and protects a
single application process; it is not shared across workers or instances.
For deployment, also enforce rate limits at the trusted ingress or API
gateway. Do not trust client-supplied forwarding headers unless a trusted
proxy is explicitly configured to set them.

## Security notes

The frontend stores access tokens in `sessionStorage` and clears them on
sign-out, expiration, or an unauthorized response. Use HTTPS in deployment.
Because browser storage is accessible to JavaScript, production deployments
should add a reviewed Content Security Policy and consider migrating to
HttpOnly secure cookies with CSRF protection. This initial implementation has
no refresh tokens, password-reset flow, or centralized token revocation; use
a trusted network until those operational controls are added.

Run the backend authentication tests with:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests\test_auth.py
```
