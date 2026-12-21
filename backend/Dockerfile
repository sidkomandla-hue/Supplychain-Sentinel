# SupplyChain Sentinel: TrustVerify — Backend Container (FastAPI + Python 3.14)
FROM python:3.14-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install minimal runtime dependencies for PostgreSQL & healthchecks
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --upgrade pip && pip install -r /app/backend/requirements.txt

# Copy Alembic configuration and backend source
COPY alembic.ini /app/alembic.ini
COPY backend /app/backend

# Create non-root runtime user and cryptographic evidence vault directory
RUN useradd --create-home --shell /bin/bash trustverify \
    && mkdir -p /app/evidence/sboms /app/evidence/vex \
    && chown -R trustverify:trustverify /app

USER trustverify

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8001/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8001"]
