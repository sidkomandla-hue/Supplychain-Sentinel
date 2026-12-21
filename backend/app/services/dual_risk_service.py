"""
SupplyChain Sentinel - Dual-Axis Risk & Evidence Confidence Scoring Service.
Decouples Aleatoric Threat Risk from Epistemic Evidence Confidence and logs
explainable historical decision audit trails.
"""

from datetime import datetime, timezone
from uuid import UUID
import logging
from sqlalchemy.orm import Session

from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.risk_snapshot import RiskAuditSnapshot
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent
from app.models.vulnerability import Vulnerability
from app.schemas.dual_risk import (
    DualRiskAssessment,
    RiskTimelinePoint,
    SupplierDualRiskResponse,
)
from app.services import evidence_service, vex_service

logger = logging.getLogger(__name__)


def evaluate_supplier_dual_risk(
    db: Session,
    supplier_id: UUID,
    trigger_event: str = "AUDIT_EVALUATION",
    custom_narrative: str | None = None,
) -> DualRiskAssessment:
    """
    Evaluate supplier producing two orthogonal outputs:
    1. security_risk_score (0-100): How severe is the security threat / vulnerability concern?
    2. evidence_confidence_score (0-100): How complete, verified, and fresh is the evidence?
    """
    supplier = db.query(Supplier).filter(Supplier.id == supplier_id).first()
    if not supplier:
        raise ValueError(f"Supplier with ID {supplier_id} not found.")

    # 1. Fetch linked components and vulnerabilities
    assocs = db.query(SupplierComponent).filter(SupplierComponent.supplier_id == supplier_id).all()
    comp_ids = [a.component_id for a in assocs]
    components = db.query(Component).filter(Component.id.in_(comp_ids)).all() if comp_ids else []

    vulns = db.query(Vulnerability).filter(Vulnerability.component_id.in_(comp_ids)).all() if comp_ids else []

    # Apply verified VEX attestations (`not_affected` / `fixed`) so mitigated CVEs
    # do not falsely inflate active security threat risk
    mitigated_vex_map = vex_service.get_mitigated_cves_map(db, comp_ids)
    active_vulns: list[Vulnerability] = []
    mitigated_vulns: list[tuple[Vulnerability, str]] = []
    for v in vulns:
        vex_stmt = mitigated_vex_map.get((v.component_id, v.cve_id.upper()))
        if vex_stmt is not None:
            mitigated_vulns.append((v, vex_stmt.status))
        else:
            active_vulns.append(v)

    critical_cves = [v for v in active_vulns if v.severity == "CRITICAL" or v.cvss_score >= 9.0]
    high_cves = [v for v in active_vulns if v.severity == "HIGH" or (7.0 <= v.cvss_score < 9.0)]
    medium_cves = [v for v in active_vulns if v.severity == "MEDIUM"]

    # ----------------------------------------------------
    # Calculate Security Threat Risk (0.0 to 100.0)
    # ----------------------------------------------------
    threat_risk = 0.0

    # Vulnerability impact
    if critical_cves:
        threat_risk += 50.0 + min(30.0, (len(critical_cves) - 1) * 15.0)
    elif high_cves:
        threat_risk += 35.0 + min(25.0, (len(high_cves) - 1) * 10.0)
    elif medium_cves:
        threat_risk += 15.0

    # Operational status penalty
    if supplier.status == SupplierStatus.UNDER_REVIEW:
        threat_risk += 20.0
    elif supplier.status == SupplierStatus.INACTIVE:
        threat_risk += 35.0

    # High-risk jurisdiction penalty
    high_risk_countries = {"north korea", "iran", "russia", "syria"}
    if supplier.country and supplier.country.strip().lower() in high_risk_countries:
        threat_risk += 25.0

    # Component lifecycle penalty
    retired_count = sum(1 for c in components if c.status == ComponentStatus.RETIRED)
    if retired_count > 0:
        threat_risk += min(20.0, retired_count * 10.0)

    threat_risk = max(0.0, min(100.0, threat_risk))

    # ----------------------------------------------------
    # Calculate Evidence Confidence (0.0 to 100.0)
    # ----------------------------------------------------
    # Based on evidence presence, cryptographic verification, and freshness
    evidence_records = db.query(EvidenceRecord).filter(EvidenceRecord.supplier_id == supplier_id).all()
    evidence_count = len(evidence_records)

    now = datetime.now(timezone.utc)
    freshness_score = 0.0
    expired_evidence_count = 0
    tampered_evidence_count = 0

    if evidence_count > 0:
        freshness_list = [e.calculate_freshness(now) for e in evidence_records]
        freshness_score = sum(freshness_list) / float(evidence_count)
        expired_evidence_count = sum(1 for e in evidence_records if e.is_expired)
        tampered_evidence_count = sum(1 for e in evidence_records if e.integrity_status == "TAMPERED_OR_CORRUPT")
    else:
        # Default baseline freshness if no formal files attached
        freshness_score = 20.0 if components else 0.0

    # Confidence components:
    # 1. Telemetry coverage: up to 30 points
    coverage_score = 0.0
    if components:
        has_active_sbom = any("SBOM" in e.evidence_type and not e.is_expired for e in evidence_records)
        coverage_score = 30.0 if has_active_sbom else 15.0

    # 2. Evidence Freshness factor: up to 40 points
    freshness_factor = (freshness_score / 100.0) * 40.0

    # 3. Cryptographic Integrity: up to 30 points
    integrity_factor = 0.0
    if evidence_count > 0:
        if tampered_evidence_count > 0:
            integrity_factor = -40.0
        else:
            valid_ratio = (evidence_count - expired_evidence_count) / float(evidence_count)
            integrity_factor = 30.0 * valid_ratio
    elif components:
        integrity_factor = 5.0

    confidence_score = max(0.0, min(100.0, coverage_score + freshness_factor + integrity_factor))

    # ----------------------------------------------------
    # Determine Quadrant (Dual-Axis Matrix)
    # ----------------------------------------------------
    is_high_risk = threat_risk >= 45.0
    is_high_confidence = confidence_score >= 55.0

    if is_high_risk and is_high_confidence:
        quadrant = "VERIFIED_THREAT"
        quadrant_label = "Confirmed Threat (High Risk, High Confidence)"
        quadrant_desc = "Active critical security vulnerabilities confirmed by fresh, cryptographically authentic evidence."
        action = "CRITICAL ACTION: Mandate immediate patch rotation or supplier isolation under NIST SSDF PW.1.1."
    elif is_high_risk and not is_high_confidence:
        quadrant = "SUSPECTED_DANGER"
        quadrant_label = "Suspected Threat (High Risk, Low Confidence)"
        quadrant_desc = "High-risk indicators observed, but supporting evidence is stale or incomplete. Telemetry is insufficiently reliable."
        action = "URGENT INVESTIGATION: Demand refreshed SBOM/HBOM and supplier security attestation within 7 days."
    elif not is_high_risk and not is_high_confidence:
        quadrant = "DECEPTIVE_BLIND_SPOT"
        quadrant_label = "Deceptive Blind Spot (Low Risk, Low Confidence)"
        quadrant_desc = "Low threat score exists only because of missing or stale telemetry. Lack of evidence must not be mistaken for safety."
        action = "BLIND SPOT MITIGATION: Vendor cannot be approved until formal CycloneDX/SPDX SBOM and provenance proof are ingested."
    else:
        quadrant = "VERIFIED_ASSURANCE"
        quadrant_label = "Verified Assurance (Low Risk, High Confidence)"
        quadrant_desc = "Low security threat supported by fresh, complete, and cryptographically verified supply chain telemetry."
        action = "ROUTINE MONITORING: Maintain automated periodic re-scan schedule."

    # ----------------------------------------------------
    # Explainable Narrative (XAI)
    # ----------------------------------------------------
    if custom_narrative:
        narrative = custom_narrative
    else:
        reasons: list[str] = []
        if critical_cves:
            cve_names = ", ".join([v.cve_id for v in critical_cves[:2]])
            reasons.append(f"Identified {len(critical_cves)} critical CVE(s) ({cve_names})")
        elif high_cves:
            reasons.append(f"Identified {len(high_cves)} high-severity CVE(s)")
        else:
            reasons.append("Zero unpatched high-severity CVEs cataloged")

        if mitigated_vulns:
            mit_summary = ", ".join([f"{v.cve_id} ({st})" for v, st in mitigated_vulns[:2]])
            reasons.append(f"{len(mitigated_vulns)} CVE(s) mitigated via verified VEX attestation ({mit_summary})")

        if evidence_count == 0:
            reasons.append("No independent cryptographic evidence or SBOM submitted")
        elif expired_evidence_count > 0:
            reasons.append(f"{expired_evidence_count} evidence file(s) expired past validity TTL")
        else:
            reasons.append(f"Evidence freshness is {freshness_score:.1f}% with SHA-256 integrity intact")

        if supplier.status == SupplierStatus.UNDER_REVIEW:
            reasons.append("Vendor is currently under administrative compliance review")

        narrative = f"Assessment outcome [{quadrant_label}]: " + "; ".join(reasons) + "."

    # ----------------------------------------------------
    # Record Historical Snapshot (Audit Delta Log)
    # ----------------------------------------------------
    # Avoid recording duplicate identical snapshots within 5 minutes unless trigger is explicit
    latest_snapshot = (
        db.query(RiskAuditSnapshot)
        .filter(RiskAuditSnapshot.entity_id == supplier_id)
        .order_by(RiskAuditSnapshot.recorded_at.desc())
        .first()
    )

    should_record = True
    if latest_snapshot:
        score_diff = abs(latest_snapshot.risk_score - threat_risk) + abs(latest_snapshot.confidence_score - confidence_score)
        if score_diff < 0.5 and trigger_event == "PERIODIC_CHECK":
            should_record = False

    if should_record:
        snapshot = RiskAuditSnapshot(
            entity_type="supplier",
            entity_id=supplier_id,
            risk_score=round(threat_risk, 1),
            confidence_score=round(confidence_score, 1),
            freshness_score=round(freshness_score, 1),
            quadrant=quadrant,
            trigger_event=trigger_event,
            explanation_narrative=narrative,
            recorded_at=datetime.now(timezone.utc),
        )
        db.add(snapshot)
        db.commit()

    return DualRiskAssessment(
        supplier_id=supplier.id,
        supplier_code=supplier.supplier_code,
        supplier_name=supplier.legal_name,
        status=supplier.status,
        country=supplier.country,
        security_risk_score=round(threat_risk, 1),
        evidence_confidence_score=round(confidence_score, 1),
        evidence_freshness_score=round(freshness_score, 1),
        quadrant=quadrant,
        quadrant_label=quadrant_label,
        quadrant_description=quadrant_desc,
        explanation_narrative=narrative,
        action_recommendation=action,
        total_components=len(components),
        vulnerable_components=len(set(v.component_id for v in active_vulns)),
        critical_cve_count=len(critical_cves),
        vex_mitigated_cve_count=len(mitigated_vulns),
        evidence_files_count=evidence_count,
        expired_evidence_count=expired_evidence_count,
        evaluated_at=datetime.now(timezone.utc),
    )


def get_supplier_timeline(db: Session, supplier_id: UUID) -> list[RiskTimelinePoint]:
    """Retrieve chronological audit points explaining historical score changes over time."""
    snapshots = (
        db.query(RiskAuditSnapshot)
        .filter(RiskAuditSnapshot.entity_id == supplier_id)
        .order_by(RiskAuditSnapshot.recorded_at.asc())
        .all()
    )
    return [RiskTimelinePoint.model_validate(s) for s in snapshots]


def get_supplier_dual_risk_response(db: Session, supplier_id: UUID) -> SupplierDualRiskResponse:
    """Return both current assessment and full chronological timeline."""
    current = evaluate_supplier_dual_risk(db, supplier_id)
    timeline = get_supplier_timeline(db, supplier_id)
    return SupplierDualRiskResponse(current_assessment=current, timeline=timeline)
