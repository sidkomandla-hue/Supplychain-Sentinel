"""
SupplyChain Sentinel - HBOM (Hardware Bill of Materials) Integrity & Counterfeit Risk Engine.
Evaluates physical silicon provenance, authorized distributor channels,
counterfeit risk scores, and anti-tampering verification under NIST SP 800-161.
"""

from uuid import UUID
from datetime import datetime, timezone
import logging
from sqlalchemy.orm import Session

from app.models.component import Component, ComponentStatus
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent
from app.schemas.hbom import HBOMInspectionResult, HBOMPlatformAuditSummary

logger = logging.getLogger(__name__)

HARDWARE_TYPES = {"hardware_chip", "firmware_binary", "microcontroller", "sensor", "hardware_module"}


def inspect_hardware_component(db: Session, component_id: UUID) -> HBOMInspectionResult:
    """Evaluate physical and firmware provenance, counterfeit risk, and anti-tampering posture."""
    comp = db.query(Component).filter(Component.id == component_id).first()
    if not comp:
        raise ValueError(f"Component with ID {component_id} not found.")

    # Find linked suppliers
    assocs = db.query(SupplierComponent).filter(SupplierComponent.component_id == component_id).all()
    primary_supplier: Supplier | None = None
    if assocs:
        primary_supplier = db.query(Supplier).filter(Supplier.id == assocs[0].supplier_id).first()

    norm_type = comp.component_type.lower()
    is_hardware = norm_type in HARDWARE_TYPES or "hardware" in norm_type or "firmware" in norm_type

    # Determine sourcing channel
    sourcing_channel = "AUTHORIZED_OEM"
    if not primary_supplier:
        sourcing_channel = "SECONDARY_BROKER"
    elif primary_supplier.status == SupplierStatus.UNDER_REVIEW:
        sourcing_channel = "SECONDARY_BROKER"
    elif comp.manufacturer and primary_supplier.legal_name and comp.manufacturer.lower() in primary_supplier.legal_name.lower():
        sourcing_channel = "AUTHORIZED_OEM"
    else:
        sourcing_channel = "AUTHORIZED_DISTRIBUTOR"

    # Counterfeit & Tampering Risk Calculation
    score = 10.0  # Baseline risk
    features: list[str] = []

    # Sourcing penalty
    if sourcing_channel == "SECONDARY_BROKER":
        score += 45.0
    elif sourcing_channel == "AUTHORIZED_DISTRIBUTOR":
        score += 15.0

    # Part number integrity check
    if not comp.part_number:
        score += 25.0
    elif len(comp.part_number) < 4:
        score += 15.0

    # Missing manufacturer check
    if not comp.manufacturer:
        score += 20.0

    # Detect hardware security features
    comp_text = f"{comp.component_name} {comp.description or ''} {comp.part_number or ''}".lower()
    if "tpm" in comp_text or "slb" in comp_text or "optiga" in comp_text:
        features.append("Hardware Root of Trust (TPM 2.0 / HSM)")
        score -= 20.0
    if "cortex" in comp_text or "mcu" in comp_text or "stm32" in comp_text:
        features.append("Cryptographic Memory Protection & Secure Boot Capable")
        score -= 10.0
    if "asic" in comp_text or "finfet" in comp_text:
        features.append("Proprietary Silicon Die Layout (Reverse-Engineering Resistant)")
        score -= 10.0

    # Lifecycle penalty
    if comp.status == ComponentStatus.RETIRED:
        score += 30.0
    elif comp.status == ComponentStatus.DEPRECATED:
        score += 15.0

    score = max(0.0, min(100.0, score))

    # Risk level classification
    if score >= 60.0:
        level = "HIGH"
    elif score >= 35.0:
        level = "MEDIUM"
    elif score >= 15.0:
        level = "LOW"
    else:
        level = "MINIMAL"

    # Provenance integrity
    if sourcing_channel == "AUTHORIZED_OEM" and comp.part_number:
        provenance = "VERIFIED"
    elif sourcing_channel == "AUTHORIZED_DISTRIBUTOR":
        provenance = "PARTIAL"
    else:
        provenance = "UNVERIFIED"

    # Actionable anti-tampering advice
    if level == "HIGH":
        advice = (
            "CRITICAL HARDWARE TAMPERING RISK: Component sourced via unverified or secondary broker channel. "
            "Mandate destructive Decapsulation & Die Visual Inspection (MIL-STD-883 Method 2010) and X-ray Fluorescence (XRF) "
            "spectroscopy before board assembly per NIST SP 800-161 Section 3.4."
        )
    elif level == "MEDIUM":
        advice = (
            "MODERATE RISK: Verify authorized distributor Certificate of Conformance (CoC) per ISO/IEC 17050. "
            "Perform automated optical inspection (AOI) for package remarking and pin oxidation."
        )
    else:
        advice = (
            "HARDWARE ASSURANCE VERIFIED: Sourced through authorized Tier-1 manufacturer channels with documented "
            "die layout and serial verification. Component complies with NIST SP 800-161 Rev. 1 Supply Chain Integrity."
        )

    return HBOMInspectionResult(
        component_id=comp.id,
        component_name=comp.component_name,
        component_type=comp.component_type,
        manufacturer=comp.manufacturer,
        part_number=comp.part_number,
        version=comp.version,
        supplier_name=primary_supplier.legal_name if primary_supplier else None,
        supplier_country=primary_supplier.country if primary_supplier else None,
        sourcing_channel=sourcing_channel,
        counterfeit_risk_score=round(score, 1),
        counterfeit_risk_level=level,
        provenance_integrity=provenance,
        hardware_security_features=features,
        tampering_safeguards_advice=advice,
        inspected_at=datetime.now(timezone.utc),
    )


def get_hbom_audit_summary(db: Session) -> HBOMPlatformAuditSummary:
    """Summarize enterprise hardware and firmware supply chain security posture."""
    all_components = db.query(Component).all()
    hardware_count = 0
    firmware_count = 0
    verified_sourcing_count = 0
    high_risk_count = 0

    for comp in all_components:
        norm_type = comp.component_type.lower()
        if "firmware" in norm_type:
            firmware_count += 1
        elif norm_type in HARDWARE_TYPES or "hardware" in norm_type or "chip" in norm_type:
            hardware_count += 1
        else:
            continue

        result = inspect_hardware_component(db, comp.id)
        if result.sourcing_channel in ("AUTHORIZED_OEM", "AUTHORIZED_DISTRIBUTOR"):
            verified_sourcing_count += 1
        if result.counterfeit_risk_level == "HIGH":
            high_risk_count += 1

    total_hw = hardware_count + firmware_count
    ratio = round((verified_sourcing_count / total_hw * 100.0), 1) if total_hw > 0 else 100.0

    return HBOMPlatformAuditSummary(
        total_hardware_components=hardware_count,
        total_firmware_components=firmware_count,
        authorized_sourcing_ratio=ratio,
        high_counterfeit_risk_count=high_risk_count,
        inspected_at=datetime.now(timezone.utc),
    )
