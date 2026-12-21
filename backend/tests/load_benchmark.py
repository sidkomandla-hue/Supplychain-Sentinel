"""
SupplyChain Sentinel: TrustVerify — Concurrent API Load & Latency Benchmark Harness.

Measures throughput (req/s), error rate, and p50/p95/p99 latency across core API endpoints
using async concurrency (httpx.AsyncClient over ASGI or live HTTP target).

Usage:
  In-process ASGI benchmark (default, zero external server needed):
    python backend/tests/load_benchmark.py --requests 300 --concurrency 30

  Live server benchmark:
    python backend/tests/load_benchmark.py --url http://127.0.0.1:8001 --requests 500 --concurrency 50
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection

import httpx
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

# Allow running directly from workspace root
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * (len(sorted_values) - 1)))))
    return sorted_values[idx]


async def run_benchmark(
    total_requests: int = 300,
    concurrency: int = 30,
    base_url: str | None = None,
) -> dict[str, object]:
    os.environ.setdefault("AUTH_SECRET_KEY", "benchmark-ephemeral-secret-key-32bytes-minimum!")

    from app.db.base import Base
    from app.db.session import get_db
    from app.main import app
    from app.models.component import Component, ComponentStatus
    from app.models.supplier import Supplier, SupplierStatus
    from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
    from app.models.user import User, UserRole
    from app.services.auth_service import create_access_token, hash_password

    cleanup_engine = None
    temp_dir_obj = None
    headers: dict[str, str] = {}
    endpoints: list[str] = ["/health/live", "/health/ready"]

    if base_url is None:
        temp_dir_obj = tempfile.TemporaryDirectory(prefix="trustverify_bench_")
        db_file = Path(temp_dir_obj.name) / "benchmark.db"
        engine = create_engine(
            f"sqlite+pysqlite:///{db_file.as_posix()}",
            connect_args={"check_same_thread": False, "timeout": 30},
            pool_size=20,
            max_overflow=40,
        )

        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection: SQLiteConnection, _: object) -> None:
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

        Base.metadata.create_all(engine)
        SessionMaker = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        cleanup_engine = engine

        with SessionMaker() as db:
            admin = User(
                username="bench_admin",
                password_hash=hash_password("BenchStrongPass123!"),
                role=UserRole.ADMIN,
                is_active=True,
            )
            supplier = Supplier(
                supplier_code="SUP-BENCH-01",
                legal_name="Benchmark Semiconductor Corp",
                status=SupplierStatus.ACTIVE,
                country="Germany",
            )
            comp = Component(
                component_name="optiga-trust-m",
                component_type="hardware_chip",
                manufacturer="Infineon",
                part_number="BENCH-TPM-01",
                version="2.0",
                status=ComponentStatus.ACTIVE,
            )
            db.add_all([admin, supplier, comp])
            db.flush()
            db.add(
                SupplierComponent(
                    supplier_id=supplier.id,
                    component_id=comp.id,
                    status=SupplierComponentStatus.ACTIVE,
                )
            )
            db.commit()
            db.refresh(admin)
            db.refresh(supplier)
            token = create_access_token(admin)
            headers = {"Authorization": f"Bearer {token}"}
            endpoints = [
                "/health/ready",
                "/api/v1/suppliers",
                "/api/v1/components",
                "/api/v1/vulnerabilities/summary",
                f"/api/v1/certificates/supplier/{supplier.id}/json",
            ]

        def override_get_db():
            s = SessionMaker()
            try:
                yield s
            finally:
                s.close()

        app.dependency_overrides[get_db] = override_get_db
        transport = httpx.ASGITransport(app=app)
        client_kwargs = {"transport": transport, "base_url": "http://trustverify.bench"}
    else:
        client_kwargs = {"base_url": base_url.rstrip("/")}

    sem = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    status_counts: dict[int, int] = {}
    errors = 0

    async with httpx.AsyncClient(**client_kwargs, timeout=15.0) as client:
        async def worker(idx: int) -> None:
            nonlocal errors
            path = endpoints[idx % len(endpoints)]
            async with sem:
                t0 = time.perf_counter()
                try:
                    resp = await client.get(path, headers=headers)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    latencies_ms.append(elapsed_ms)
                    status_counts[resp.status_code] = status_counts.get(resp.status_code, 0) + 1
                    if resp.status_code >= 400:
                        errors += 1
                except Exception:
                    errors += 1

        wall_start = time.perf_counter()
        await asyncio.gather(*(worker(i) for i in range(total_requests)))
        wall_seconds = time.perf_counter() - wall_start

    if cleanup_engine is not None:
        app.dependency_overrides.clear()
        cleanup_engine.dispose()
    if temp_dir_obj is not None:
        temp_dir_obj.cleanup()

    latencies_ms.sort()
    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "ASGI_IN_PROCESS" if base_url is None else f"LIVE_HTTP({base_url})",
        "total_requests": total_requests,
        "concurrency": concurrency,
        "endpoints_tested": endpoints,
        "wall_time_seconds": round(wall_seconds, 3),
        "throughput_req_per_sec": round(total_requests / max(wall_seconds, 0.001), 2),
        "error_count": errors,
        "error_rate_pct": round((errors / max(total_requests, 1)) * 100.0, 2),
        "status_codes": status_counts,
        "latency_ms": {
            "min": round(latencies_ms[0], 2) if latencies_ms else 0.0,
            "mean": round(statistics.mean(latencies_ms), 2) if latencies_ms else 0.0,
            "p50": round(percentile(latencies_ms, 50), 2),
            "p95": round(percentile(latencies_ms, 95), 2),
            "p99": round(percentile(latencies_ms, 99), 2),
            "max": round(latencies_ms[-1], 2) if latencies_ms else 0.0,
        },
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SupplyChain Sentinel API load benchmark.")
    parser.add_argument("--requests", type=int, default=300, help="Total HTTP requests to execute.")
    parser.add_argument("--concurrency", type=int, default=30, help="Max concurrent in-flight requests.")
    parser.add_argument("--url", type=str, default=None, help="Optional live server base URL.")
    args = parser.parse_args()

    result = asyncio.run(
        run_benchmark(
            total_requests=args.requests,
            concurrency=args.concurrency,
            base_url=args.url,
        )
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
