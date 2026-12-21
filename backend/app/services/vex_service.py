"""
SupplyChain Sentinel - Automated VEX (Vulnerability Exploitability eXchange) Parser.

Supports OpenVEX (v0.2.0+) and CycloneDX VEX/VDR (v1.4 - v1.6) JSON attestations.
Cryptographically archives every ingested VEX document (SHA-256) in the Evidence Vault,
maps statements to cataloged components/suppliers, and triggers explainable dual-axis
risk re-evaluation so verified `not_affected` / `fixed` mitigations dynamically adjust
threat scores instead of relying blindly on raw CVE counts.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.component import Component
from app.models.supplier import Supplier
from app.models.supplier_component import SupplierComponent
from app.models.vex import VexStatement
from app.schemas.vex import (
    VexIngestResponse,
    VexStatementRead,
    VexSummaryResponse,
)
from app.services import evidence_service
from app.services.exceptions import InvalidResourceInput

logger = logging.getLogger(__name__)

VEX_EVIDENCE_DIR = Path(__file__).resolve().parents[3] / "evidence" / "vex"

MITIGATING_VEX_STATUSES = frozenset({"not_affected", "fixed"})

# Normalization map across OpenVEX and CycloneDX VEX/VDR states
CYCLONEDX_STATE_MAP: dict[str, str] = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "exploitable": "affected",
    "affected": "affected",
    "in_triage": "under_investigation",
    "under_investigation": "under_investigation",
}

OPENVEX_STATUS_MAP: dict[str, str] = {
    "not_affected": "not_affected",
    "fixed": "fixed",
    "affected": "affected",
    "under_investigation": "under_investigation",
}


def ensure_vex_evidence_dir() -> Path:
    VEX_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    return VEX_EVIDENCE_DIR


def detect_vex_format(payload: dict[str, Any]) -> str:
    """Detect whether JSON payload is OpenVEX or CycloneDX VEX/VDR."""
    if not isinstance(payload, dict):
        raise InvalidResourceInput("VEX payload must be a JSON object.")

    context = str(payload.get("@context", "")).lower()
    if "openvex" in context or (
        isinstance(payload.get("statements"), list) and len(payload["statements"]) > 0
    ):
        return "OPENVEX"

    bom_format = str(payload.get("bomFormat", "")).lower()
    if bom_format == "cyclonedx" and isinstance(payload.get("vulnerabilities"), list):
        return "CYCLONEDX_VEX"

    raise InvalidResourceInput(
        "Unrecognized VEX document format. Expected OpenVEX (@context/statements) "
        "or CycloneDX VEX (bomFormat='CycloneDX' with vulnerabilities)."
    )


def _parse_iso_timestamp(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return datetime.now(timezone.utc)


def _extract_product_token(product_ref: str) -> str:
    """
    Extract normalized component name from a PURL (e.g., pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1)
    or plain product string.
    """
    ref = product_ref.strip()
    if ref.startswith("pkg:"):
        # Strip qualifiers and subpath
        base = ref.split("?")[0].split("#")[0]
        without_version = base.split("@")[0]
        parts = [p for p in without_version.split("/") if p]
        if parts:
            return parts[-1].lower()
    # Strip version suffixes like "log4j-core@2.14.1" or "log4j-core:2.14.1"
    base = re.split(r"[@:]", ref)[0]
    return base.split("/")[-1].strip().lower()


def _match_component(db: Session, product_ref: str) -> Component | None:
    """Match a VEX product identifier/PURL to an existing cataloged Component."""
    token = _extract_product_token(product_ref)
    if not token:
        return None

    components = list(db.scalars(select(Component)))
    # 1. Exact case-insensitive match on component_name or part_number
    for comp in components:
        if comp.component_name.lower() == token or (
            comp.part_number and comp.part_number.lower() == token
        ):
            return comp

    # 2. Substring match on normalized names
    norm_token = token.replace("_", "-")
    for comp in components:
        norm_comp = comp.component_name.lower().replace("_", "-")
        if norm_token in norm_comp or norm_comp in norm_token:
            return comp

    return None


def _resolve_supplier_for_component(
    db: Session,
    component: Component | None,
    explicit_supplier_id: UUID | None,
    author: str | None,
) -> UUID | None:
    if explicit_supplier_id is not None:
        return explicit_supplier_id

    if component is not None:
        assoc = db.scalar(
            select(SupplierComponent).where(SupplierComponent.component_id == component.id)
        )
        if assoc:
            return assoc.supplier_id

    if author:
        norm_author = author.strip().lower()
        for sup in db.scalars(select(Supplier)):
            if norm_author in sup.legal_name.lower() or sup.legal_name.lower() in norm_author:
                return sup.id

    return None


def _parse_openvex(payload: dict[str, Any]) -> tuple[str | None, str | None, list[dict[str, Any]]]:
    doc_id = payload.get("@id")
    author = payload.get("author")
    doc_ts = _parse_iso_timestamp(payload.get("timestamp"))
    raw_statements = payload.get("statements") or []

    parsed: list[dict[str, Any]] = []
    for stmt in raw_statements:
        if not isinstance(stmt, dict):
            continue
        vuln = stmt.get("vulnerability")
        if isinstance(vuln, dict):
            cve_id = str(vuln.get("name") or vuln.get("@id") or "").strip().upper()
        else:
            cve_id = str(vuln or "").strip().upper()
        if not cve_id:
            continue

        raw_status = str(stmt.get("status", "")).strip().lower()
        norm_status = OPENVEX_STATUS_MAP.get(raw_status)
        if not norm_status:
            raise InvalidResourceInput(
                f"Invalid OpenVEX status '{raw_status}' for {cve_id}. "
                "Allowed: not_affected, affected, fixed, under_investigation."
            )

        products = stmt.get("products") or []
        product_refs: list[str] = []
        for prod in products:
            if isinstance(prod, dict):
                ref = prod.get("@id") or prod.get("identifiers", {}).get("purl") or ""
                if ref:
                    product_refs.append(str(ref))
            elif isinstance(prod, str) and prod.strip():
                product_refs.append(prod.strip())

        if not product_refs:
            product_refs = ["unspecified-product"]

        stmt_ts = _parse_iso_timestamp(stmt.get("timestamp")) if stmt.get("timestamp") else doc_ts

        for ref in product_refs:
            parsed.append(
                {
                    "cve_id": cve_id,
                    "product_name": ref,
                    "status": norm_status,
                    "justification": stmt.get("justification"),
                    "impact_statement": stmt.get("impact_statement"),
                    "action_statement": stmt.get("action_statement"),
                    "stated_at": stmt_ts,
                }
            )

    return doc_id, author, parsed


def _parse_cyclonedx_vex(payload: dict[str, Any]) -> tuple[str | None, str | None, list[dict[str, Any]]]:
    doc_id = payload.get("serialNumber")
    metadata = payload.get("metadata") or {}
    doc_ts = _parse_iso_timestamp(metadata.get("timestamp"))

    author: str | None = None
    authors = metadata.get("authors") or []
    if authors and isinstance(authors[0], dict):
        author = authors[0].get("name")
    if not author and isinstance(metadata.get("supplier"), dict):
        author = metadata["supplier"].get("name")

    # Map bom-ref -> component name/purl for resolving affects[].ref
    ref_lookup: dict[str, str] = {}
    for comp in payload.get("components") or []:
        if isinstance(comp, dict):
            bom_ref = comp.get("bom-ref")
            label = comp.get("purl") or comp.get("name")
            if bom_ref and label:
                ref_lookup[str(bom_ref)] = str(label)

    parsed: list[dict[str, Any]] = []
    for vuln in payload.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id:
            continue

        analysis = vuln.get("analysis") or {}
        raw_state = str(analysis.get("state", "in_triage")).strip().lower()
        norm_status = CYCLONEDX_STATE_MAP.get(raw_state)
        if not norm_status:
            raise InvalidResourceInput(
                f"Invalid CycloneDX VEX analysis.state '{raw_state}' for {cve_id}."
            )

        justification = analysis.get("justification")
        detail = analysis.get("detail")
        responses = analysis.get("response") or []
        action_statement = ", ".join(str(r) for r in responses) if responses else None
        stmt_ts = _parse_iso_timestamp(vuln.get("updated") or vuln.get("published")) if (
            vuln.get("updated") or vuln.get("published")
        ) else doc_ts

        affects = vuln.get("affects") or []
        product_refs: list[str] = []
        for aff in affects:
            if isinstance(aff, dict) and aff.get("ref"):
                raw_ref = str(aff["ref"])
                product_refs.append(ref_lookup.get(raw_ref, raw_ref))

        if not product_refs:
            product_refs = ["unspecified-product"]

        for ref in product_refs:
            parsed.append(
                {
                    "cve_id": cve_id,
                    "product_name": ref,
                    "status": norm_status,
                    "justification": justification,
                    "impact_statement": detail,
                    "action_statement": action_statement,
                    "stated_at": stmt_ts,
                }
            )

    return doc_id, author, parsed


def ingest_vex(
    db: Session,
    raw_bytes: bytes,
    filename: str,
    supplier_id: UUID | None = None,
    submitted_by: str = "system",
) -> VexIngestResponse:
    """
    Parse, cryptographically archive, persist, and apply an OpenVEX or CycloneDX VEX document.
    Triggers dual-axis risk re-evaluation on every affected supplier.
    """
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidResourceInput(f"Invalid UTF-8 JSON in VEX file: {exc}") from exc

    vex_format = detect_vex_format(payload)
    if vex_format == "OPENVEX":
        doc_id, author, parsed_items = _parse_openvex(payload)
    else:
        doc_id, author, parsed_items = _parse_cyclonedx_vex(payload)

    if not parsed_items:
        raise InvalidResourceInput("VEX document contains no valid vulnerability statements.")

    # Archive file on disk with SHA-256 checksum
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    evidence_dir = ensure_vex_evidence_dir()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename))
    archive_path = evidence_dir / f"{sha256_hash[:16]}_{safe_name}"
    archive_path.write_bytes(raw_bytes)

    # Match components & determine primary supplier for evidence vault registration
    matched_components: set[UUID] = set()
    affected_suppliers: set[UUID] = set()
    first_supplier_id: UUID | None = supplier_id
    first_component_id: UUID | None = None

    resolved_rows: list[tuple[dict[str, Any], Component | None, UUID | None]] = []
    for item in parsed_items:
        comp = _match_component(db, item["product_name"])
        sup_id = _resolve_supplier_for_component(db, comp, supplier_id, author)
        if comp:
            matched_components.add(comp.id)
            if first_component_id is None:
                first_component_id = comp.id
        if sup_id:
            affected_suppliers.add(sup_id)
            if first_supplier_id is None:
                first_supplier_id = sup_id
        resolved_rows.append((item, comp, sup_id))

    # Register VEX document in Cryptographic Evidence Vault (IT Act §65B provenance)
    evidence_record = evidence_service.register_evidence(
        db=db,
        title=f"{vex_format} Attestation: {safe_name}",
        file_path=str(archive_path),
        evidence_type=f"VEX_{vex_format}",
        supplier_id=first_supplier_id,
        component_id=first_component_id,
        submitted_by=submitted_by,
        validity_days_ttl=90,
    )

    persisted_statements: list[VexStatement] = []
    mitigated_count = 0

    for item, comp, sup_id in resolved_rows:
        # Upsert by (component_id, cve_id) when matched, or (product_name, cve_id)
        if comp is not None:
            existing = db.scalar(
                select(VexStatement).where(
                    VexStatement.component_id == comp.id,
                    VexStatement.cve_id == item["cve_id"],
                )
            )
        else:
            existing = db.scalar(
                select(VexStatement).where(
                    VexStatement.component_id.is_(None),
                    VexStatement.product_name == item["product_name"],
                    VexStatement.cve_id == item["cve_id"],
                )
            )

        if existing:
            existing.status = item["status"]
            existing.justification = item["justification"]
            existing.impact_statement = item["impact_statement"]
            existing.action_statement = item["action_statement"]
            existing.vex_format = vex_format
            existing.document_id = doc_id
            existing.author = author
            existing.supplier_id = sup_id or existing.supplier_id
            existing.evidence_id = evidence_record.id
            existing.sha256_checksum = sha256_hash
            existing.stated_at = item["stated_at"]
            stmt_obj = existing
        else:
            stmt_obj = VexStatement(
                supplier_id=sup_id,
                component_id=comp.id if comp else None,
                evidence_id=evidence_record.id,
                cve_id=item["cve_id"],
                product_name=item["product_name"],
                vex_format=vex_format,
                status=item["status"],
                justification=item["justification"],
                impact_statement=item["impact_statement"],
                action_statement=item["action_statement"],
                document_id=doc_id,
                author=author,
                sha256_checksum=sha256_hash,
                stated_at=item["stated_at"],
            )
            db.add(stmt_obj)

        if item["status"] in MITIGATING_VEX_STATUSES:
            mitigated_count += 1
        persisted_statements.append(stmt_obj)

    db.commit()
    for stmt_obj in persisted_statements:
        db.refresh(stmt_obj)

    # Trigger dual-axis risk re-evaluation on every affected supplier
    from app.services import dual_risk_service

    reevaluated_ids: list[UUID] = []
    for sup_id in sorted(affected_suppliers, key=str):
        try:
            dual_risk_service.evaluate_supplier_dual_risk(
                db=db,
                supplier_id=sup_id,
                trigger_event="VEX_INGESTION",
            )
            reevaluated_ids.append(sup_id)
        except ValueError:
            continue

    return VexIngestResponse(
        vex_format=vex_format,
        document_id=doc_id,
        author=author,
        sha256_checksum=sha256_hash,
        evidence_file_path=str(archive_path),
        statements_ingested=len(persisted_statements),
        components_matched=len(matched_components),
        mitigated_cves_count=mitigated_count,
        suppliers_reevaluated=reevaluated_ids,
        statements=[VexStatementRead.model_validate(s) for s in persisted_statements],
        ingested_at=datetime.now(timezone.utc),
    )


def get_mitigated_cves_map(
    db: Session,
    component_ids: list[UUID],
) -> dict[tuple[UUID, str], VexStatement]:
    """
    Return lookup of (component_id, CVE_ID) -> VexStatement for all statements
    attesting `not_affected` or `fixed`.
    """
    if not component_ids:
        return {}
    rows = list(
        db.scalars(
            select(VexStatement).where(
                VexStatement.component_id.in_(component_ids),
                VexStatement.status.in_(list(MITIGATING_VEX_STATUSES)),
            )
        )
    )
    return {(r.component_id, r.cve_id.upper()): r for r in rows if r.component_id is not None}


def list_vex_statements(
    db: Session,
    supplier_id: UUID | None = None,
    component_id: UUID | None = None,
    cve_id: str | None = None,
    status_filter: str | None = None,
) -> list[VexStatementRead]:
    stmt = select(VexStatement)
    if supplier_id:
        stmt = stmt.where(VexStatement.supplier_id == supplier_id)
    if component_id:
        stmt = stmt.where(VexStatement.component_id == component_id)
    if cve_id:
        stmt = stmt.where(VexStatement.cve_id == cve_id.strip().upper())
    if status_filter:
        stmt = stmt.where(VexStatement.status == status_filter.strip().lower())

    rows = list(db.scalars(stmt.order_by(VexStatement.created_at.desc())))
    return [VexStatementRead.model_validate(r) for r in rows]


def get_vex_summary(db: Session) -> VexSummaryResponse:
    rows = list(db.scalars(select(VexStatement)))
    not_affected = sum(1 for r in rows if r.status == "not_affected")
    fixed = sum(1 for r in rows if r.status == "fixed")
    affected = sum(1 for r in rows if r.status == "affected")
    under_inv = sum(1 for r in rows if r.status == "under_investigation")
    openvex = sum(1 for r in rows if r.vex_format == "OPENVEX")
    cdx = sum(1 for r in rows if r.vex_format == "CYCLONEDX_VEX")

    return VexSummaryResponse(
        total_statements=len(rows),
        not_affected_count=not_affected,
        fixed_count=fixed,
        affected_count=affected,
        under_investigation_count=under_inv,
        openvex_count=openvex,
        cyclonedx_vex_count=cdx,
        mitigated_cves_count=not_affected + fixed,
        evaluated_at=datetime.now(timezone.utc),
    )
