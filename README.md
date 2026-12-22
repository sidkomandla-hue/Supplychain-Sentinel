# SupplyChain Sentinel: TrustVerify

**M.Sc. Cyber Security & Cyber Law Capstone Project** - Marwadi University, Faculty of Computer Applications (FCA), Rajkot  
**Candidate:** Komandla Siddartha Reddy (`92500565046`)  
**Internal Guide:** Raviraj Sinh Padhiar | **External Guide:** Cheekiri Venkata Murali Krishna

SupplyChain Sentinel (**TrustVerify**) is a full-stack cybersecurity and cyber-law supply-chain assurance platform. It goes beyond static vendor PDFs by ingesting real software manifests and SBOMs, verifying hardware provenance (HBOM), querying live global vulnerability feeds, filtering false positives with VEX, enforcing SHA-256 tamper-evident evidence integrity, separating threat exposure from evidence confidence via a **Dual-Axis Risk Engine**, and generating cryptographically signed **IT Act 2000 Section 65B / Bharatiya Sakshya Adhiniyam 2023 Section 63** compliance attestation PDFs.

---

## Key Capabilities

- **Authentication, RBAC & Audit Trail** - Salted PBKDF2-SHA256 password hashing, HS256 JWT tokens, brute-force login rate limiting, 3-tier RBAC (`admin`, `analyst`, `viewer`), and immutable actor-attributed audit logs.
- **Direct Code Manifest & SBOM Ingestion** - Parses **CycloneDX JSON**, **SPDX JSON**, Python PEP-508 **`requirements.txt`**, and Node.js **`package.json`**. Automatically archives files and registers SHA-256 `EvidenceRecord` entries in PostgreSQL.
- **Live Global Threat Intelligence** - Correlates components live against **NIST NVD 2.0**, **Google OSV.dev**, **FIRST.org EPSS** (30-day exploitation probability), and **CISA KEV** (actively exploited vulnerabilities).
- **Automated VEX Parser** - Ingests **OpenVEX**, **CycloneDX VEX**, and **CSAF** statements (`not_affected` / `fixed`) so mitigated CVEs do not inflate active threat scores.
- **Hardware Bill of Materials (HBOM) Provenance** - Flags unverified broker sourcing, high-risk jurisdictions, and missing hardware root-of-trust controls (TPM 2.0, Secure Boot, hardware encryption).
- **Dual-Axis Risk Engine** - Decouples **Security Threat Risk (0–100)** from **Evidence Confidence (0–100)** with linear TTL freshness decay and a `-40` penalty for tampered artifacts, classifying every supplier into *Confirmed Threat*, *Suspected Threat*, *Deceptive Blind Spot*, or *Verified Safe*.
- **Blast Radius & Smart Cleanup** - Bidirectional many-to-many supplier–component dependency tracing, **Smart Orphan Cleanup** on supplier deletion (`?cascade_orphans=true` keeps shared components), and bulk orphan cleanup (`DELETE /api/v1/components/orphans`).
- **Continuous SOC Monitoring & HMAC Webhooks** - Automated sweeps raise `ThreatAlert` entries for threshold breaches, CISA KEV exposure, tampered artifacts, and expired evidence, with `sha256=<HMAC>` signed webhook dispatch.
- **Signed Legal Compliance Certificates** - Zero-dependency pure-Python PDF 1.4 generator mapped to **IT Act Sec. 65B**, **BSA Sec. 63**, **NIST SP 800-218 (SSDF)**, **NIST SP 800-161**, and **EU CRA**, with canonical SHA-256 + HMAC-SHA256 verification via `POST /api/v1/certificates/verify`.
- **OWASP Hardening** - Environment-configurable `CORS_ALLOWED_ORIGINS` and HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*`).

---

## Architecture & Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend API** | Python, FastAPI, Pydantic v2, OpenAPI 3.1, Uvicorn (13 REST route modules under `/api/v1/`) |
| **Database** | PostgreSQL 16, SQLAlchemy 2.0 ORM, Psycopg 3, Alembic migrations |
| **Frontend** | React 18, TypeScript 5.7, Vite 6, Lucide Icons (6-tab dark SOC dashboard) |
| **Threat Intel** | NIST NVD 2.0, Google OSV, FIRST.org EPSS, CISA KEV |
| **Deployment** | Docker, Docker Compose (`postgres`, `backend`, `frontend`), Nginx |
| **Testing** | Pytest 9.2 (89 automated tests across 15 suites) + 500-request concurrent load harness |

---

## Project Structure

```text
SupplyChain-Sentinel/
├── backend/
│   ├── alembic/                  # PostgreSQL schema migrations
│   ├── app/
│   │   ├── api/routes/           # 13 REST route modules (auth, audit, suppliers, components,
│   │   │                         # vulnerabilities, sbom, hbom, evidence, dual_risk, vex,
│   │   │                         # threat_feeds, monitoring, certificates)
│   │   ├── db/                   # Base, session, and audit hooks
│   │   ├── models/               # SQLAlchemy 2.0 ORM models
│   │   ├── schemas/              # Pydantic v2 request/response schemas
│   │   ├── services/             # Domain engines (risk, SBOM, HBOM, VEX, feeds, PDF certs)
│   │   ├── auth_cli.py           # CLI to create initial admin user
│   │   └── main.py               # FastAPI app, OWASP headers & CORS middleware
│   ├── tests/                    # 15 Pytest suites (89 tests) + load_benchmark.py
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/           # 13 React components across 6 operational tabs
│   │   ├── services/api.ts       # Typed API client with JWT injection
│   │   ├── types/                # TypeScript domain definitions
│   │   ├── App.tsx
│   │   └── index.css
│   ├── Dockerfile
│   └── nginx.conf
├── evidence/samples/             # Reference OpenVEX, CycloneDX, SPDX samples (not auto-seeded)
├── docs/architecture/            # Architecture, auth, database & module guides
├── alembic.ini
├── docker-compose.yml
└── .env.example
```

---

## Quick Start (Local Development)

### 1. Environment Variables
Copy `.env.example` to `.env` and set your PostgreSQL credentials plus a strong `AUTH_SECRET_KEY`:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 2. Backend Setup (PostgreSQL 16 + FastAPI)
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.venv\Scripts\python.exe -m alembic upgrade head
Push-Location backend; ..\.venv\Scripts\python.exe -m app.auth_cli create-admin --username admin; Pop-Location
.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001
```
- API Docs (Swagger UI): `http://127.0.0.1:8001/docs`
- Liveness / Readiness: `http://127.0.0.1:8001/health` and `http://127.0.0.1:8001/health/ready`

### 3. Frontend Setup (React 18 + Vite)
```powershell
npm --prefix frontend install
npm --prefix frontend run dev
```
- Dashboard URL: `http://localhost:3000` (proxies `/api` and `/health` to `http://127.0.0.1:8001`)

---

## Docker Compose Deployment

With `.env` configured (including `AUTH_SECRET_KEY`), launch the full 3-container stack (`postgres`, `backend`, `frontend`):

```powershell
docker compose up --build -d
```

- Frontend (Nginx): `http://localhost:3000`
- Backend API: `http://localhost:8001/docs`

---

## Testing & Benchmark Verification

Run the automated backend test suite and frontend production build:

```powershell
.venv\Scripts\python.exe -m pytest backend/tests -q
npm --prefix frontend run build
```

**Latest Verified Results:**
- **Backend Automated Tests:** `89 passed, 0 failed` across **15 test modules** (`10.21s`)
- **Frontend Production Build:** `tsc && vite build` clean (`1,602` modules, `4.27s`)
- **Concurrent Load Benchmark (`backend/tests/load_benchmark.py`):** `500/500 HTTP 200` (`0.0%` errors), `197.32 req/s`, `p50 = 224.82 ms`, `p95 = 344.93 ms`, `p99 = 396.45 ms` (50 concurrent workers)

---

## Reference Samples

Offline reference files are stored in `evidence/samples/` (`sample-cyclonedx.json`, `sample-spdx.json`, `sample-openvex.json`, `sample-cyclonedx-vex.json`) for manual testing. No mock or fabricated records are auto-seeded into the live PostgreSQL database.
