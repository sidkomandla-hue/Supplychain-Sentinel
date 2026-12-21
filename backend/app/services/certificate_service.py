"""
SupplyChain Sentinel - Cryptographically Signed Compliance & IT Act §65B Audit Certificate Generator.

Generates tamper-evident compliance attestations (both Signed JSON and downloadable PDF)
certifying supplier alignment with:
- Indian Information Technology Act 2000 Section 65B / Bharatiya Sakshya Adhiniyam 2023 Section 63
- NIST SP 800-218 (SSDF - Secure Software Development Framework)
- NIST SP 800-161 (Cyber Supply Chain Risk Management)
- EU Cyber Resilience Act (CRA) & CERT-In 6-Hour Incident Readiness
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier
from app.models.supplier_component import SupplierComponent
from app.models.vulnerability import Vulnerability
from app.schemas.certificate import (
    CertificateVerificationResponse,
    ComplianceCertificatePayload,
    ControlAlignmentItem,
    EvidenceDigestItem,
    SignedComplianceCertificate,
)
from app.services import dual_risk_service, vulnerability_service
from app.services.exceptions import ResourceNotFound


def _get_signing_key() -> bytes:
    key = (
        os.getenv("ATTESTATION_SIGNING_KEY")
        or os.getenv("AUTH_SECRET_KEY")
        or "trustverify-dev-attestation-signing-key-2026"
    )
    return key.encode("utf-8")


def _canonical_json_bytes(payload: ComplianceCertificatePayload) -> bytes:
    data = payload.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_certificate_payload(
    payload: ComplianceCertificatePayload,
) -> SignedComplianceCertificate:
    canonical = _canonical_json_bytes(payload)
    payload_hash = hashlib.sha256(canonical).hexdigest()
    signature = hmac.new(_get_signing_key(), canonical, hashlib.sha256).hexdigest()
    return SignedComplianceCertificate(
        attestation=payload,
        signature_algorithm="HMAC-SHA256",
        payload_sha256=payload_hash,
        signature=signature,
    )


def verify_signed_certificate(
    signed_cert: SignedComplianceCertificate,
) -> CertificateVerificationResponse:
    canonical = _canonical_json_bytes(signed_cert.attestation)
    expected_hash = hashlib.sha256(canonical).hexdigest()
    expected_sig = hmac.new(_get_signing_key(), canonical, hashlib.sha256).hexdigest()

    hash_matches = hmac.compare_digest(expected_hash, signed_cert.payload_sha256.lower())
    sig_matches = hmac.compare_digest(expected_sig, signed_cert.signature.lower())

    if hash_matches and sig_matches:
        return CertificateVerificationResponse(
            certificate_id=signed_cert.attestation.certificate_id,
            is_authentic=True,
            status="VALID_AUTHENTIC",
            expected_payload_sha256=expected_hash,
            provided_payload_sha256=signed_cert.payload_sha256,
            message="Cryptographic SHA-256 digest and HMAC-SHA256 attestation signature verified intact.",
            verified_at=datetime.now(timezone.utc),
        )

    status_code = "TAMPERED_PAYLOAD" if not hash_matches else "TAMPERED_SIGNATURE"
    return CertificateVerificationResponse(
        certificate_id=signed_cert.attestation.certificate_id,
        is_authentic=False,
        status=status_code,
        expected_payload_sha256=expected_hash,
        provided_payload_sha256=signed_cert.payload_sha256,
        message="INTEGRITY FAILURE: Certificate contents or digital signature have been altered after issuance.",
        verified_at=datetime.now(timezone.utc),
    )


def generate_supplier_certificate(
    db: Session,
    supplier_id: UUID,
    issued_by_user: str = "system",
) -> SignedComplianceCertificate:
    supplier = db.get(Supplier, supplier_id)
    if not supplier:
        raise ResourceNotFound(f"Supplier with ID '{supplier_id}' not found.")

    classic = vulnerability_service.get_supplier_risk_assessment(db, supplier_id)
    dual = dual_risk_service.evaluate_supplier_dual_risk(
        db,
        supplier_id,
        trigger_event="CERTIFICATE_GENERATION",
    )

    assocs = list(
        db.scalars(select(SupplierComponent).where(SupplierComponent.supplier_id == supplier_id))
    )
    comp_ids = [a.component_id for a in assocs]
    kev_count = 0
    if comp_ids:
        kev_count = sum(
            1
            for v in db.scalars(select(Vulnerability).where(Vulnerability.component_id.in_(comp_ids)))
            if v.is_kev
        )

    evidence_rows = list(
        db.scalars(select(EvidenceRecord).where(EvidenceRecord.supplier_id == supplier_id))
    )
    now = datetime.now(timezone.utc)
    tampered_count = sum(1 for e in evidence_rows if e.integrity_status == "TAMPERED_OR_CORRUPT")
    valid_evidence = [e for e in evidence_rows if e.integrity_status == "VERIFIED_AUTHENTIC" and not e.is_expired]

    evidence_chain = [
        EvidenceDigestItem(
            evidence_id=e.id,
            title=e.title,
            evidence_type=e.evidence_type,
            sha256_checksum=e.sha256_checksum,
            integrity_status=e.integrity_status,
            freshness_score=e.calculate_freshness(now),
            submitted_at=e.submitted_at,
        )
        for e in evidence_rows
    ]

    # Evaluate Control Alignment across NIST SSDF, NIST 800-161, EU CRA, and IT Act §65B
    controls = [
        ControlAlignmentItem(
            framework="IT Act 2000 Sec. 65B / BSA Sec. 63",
            control_id="EVD-65B",
            control_name="Cryptographic Electronic Record Integrity & Chain of Custody",
            status="FAIL" if tampered_count > 0 else ("PASS" if len(valid_evidence) > 0 else "WARN"),
            evidence_note=(
                f"{tampered_count} artifact(s) FAILED SHA-256 verification (TAMPERED)."
                if tampered_count > 0
                else (
                    f"{len(valid_evidence)}/{len(evidence_rows)} vaulted artifacts verified authentic with intact SHA-256 digests."
                    if evidence_rows
                    else "No cryptographic evidence artifacts submitted yet."
                )
            ),
        ),
        ControlAlignmentItem(
            framework="NIST SP 800-218 (SSDF)",
            control_id="PW.1.1 / RV.1",
            control_name="Vulnerability Identification & Critical CVE Remediation",
            status="FAIL" if classic.critical_cve_count > 0 else ("WARN" if classic.high_cve_count > 0 else "PASS"),
            evidence_note=(
                f"Active Critical CVEs: {classic.critical_cve_count}, High CVEs: {classic.high_cve_count}, "
                f"CISA KEVs: {kev_count}, VEX Mitigated: {dual.vex_mitigated_cve_count}."
            ),
        ),
        ControlAlignmentItem(
            framework="EU Cyber Resilience Act (CRA)",
            control_id="Art. 10 / Annex I",
            control_name="Machine-Readable SBOM/VEX Disclosure & Freshness",
            status="PASS" if dual.evidence_freshness_score >= 60.0 and len(valid_evidence) > 0 else (
                "WARN" if len(evidence_rows) > 0 else "FAIL"
            ),
            evidence_note=f"Average evidence freshness score: {dual.evidence_freshness_score:.1f}% (linear TTL decay).",
        ),
        ControlAlignmentItem(
            framework="NIST SP 800-161 (C-SCRM)",
            control_id="SR-6 / RA-3",
            control_name="Dual-Axis Supplier Risk & Blind-Spot Elimination",
            status="PASS" if dual.quadrant == "VERIFIED_ASSURANCE" else (
                "WARN" if dual.quadrant == "DECEPTIVE_BLIND_SPOT" else "FAIL"
            ),
            evidence_note=f"Dual-Axis Quadrant: {dual.quadrant_label}.",
        ),
    ]

    fail_count = sum(1 for c in controls if c.status == "FAIL")
    warn_count = sum(1 for c in controls if c.status == "WARN")
    if fail_count > 0:
        verdict = "NON_COMPLIANT"
    elif warn_count > 0:
        verdict = "CONDITIONALLY_COMPLIANT"
    else:
        verdict = "COMPLIANT"

    cert_id = f"TV-CERT-{now.strftime('%Y%m%d')}-{str(uuid4())[:8].upper()}"

    sec_65b_statement = (
        f"Certified under Section 65B of the Indian Information Technology Act, 2000 "
        f"(and Section 63 of the Bharatiya Sakshya Adhiniyam, 2023): This electronic attestation "
        f"({cert_id}) was automatically generated by SupplyChain Sentinel: TrustVerify from "
        f"PostgreSQL/SQLAlchemy ACID records operating under normal conditions, with {len(evidence_rows)} "
        f"SHA-256 fingerprinted artifact(s) ({tampered_count} integrity violation(s) detected)."
    )

    payload = ComplianceCertificatePayload(
        certificate_id=cert_id,
        issued_at=now,
        issued_by_user=issued_by_user,
        supplier_id=supplier.id,
        supplier_code=supplier.supplier_code,
        supplier_name=supplier.legal_name,
        supplier_status=supplier.status.value,
        country=supplier.country,
        trust_score=classic.trust_score,
        trust_grade=classic.trust_grade,
        security_risk_score=dual.security_risk_score,
        evidence_confidence_score=dual.evidence_confidence_score,
        evidence_freshness_score=dual.evidence_freshness_score,
        dual_axis_quadrant=dual.quadrant,
        explanation_narrative=dual.explanation_narrative,
        total_components=dual.total_components,
        vulnerable_components=dual.vulnerable_components,
        active_critical_cves=classic.critical_cve_count,
        kev_vulnerabilities=kev_count,
        vex_mitigated_cves=dual.vex_mitigated_cve_count,
        overall_compliance_verdict=verdict,
        section_65b_statement=sec_65b_statement,
        controls=controls,
        evidence_chain_of_custody=evidence_chain,
    )

    return sign_certificate_payload(payload)


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings and normalize non-ASCII characters safely."""
    normalized = (
        text.replace("§", "Sec. ")
        .replace("—", " - ")
        .replace("–", "-")
        .replace("•", "*")
        .replace("’", "'")
        .replace("“", '"')
        .replace("”", '"')
    )
    safe = normalized.encode("ascii", errors="replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, max_chars: int = 86) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        if len(current) + len(word) + 1 <= max_chars:
            current = f"{current} {word}".strip()
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3].rstrip() + "..."


def render_certificate_pdf(signed_cert: SignedComplianceCertificate) -> bytes:
    """
    Generate an executive, audit-grade PDF 1.4 Compliance Attestation Certificate
    with clean, consistent typography and zero external binary dependencies.
    """
    att = signed_cert.attestation
    cmds: list[str] = []

    def rect_fill(x: float, y: float, w: float, h: float, rgb: str) -> None:
        cmds.append(f"{rgb} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def rect_stroke(x: float, y: float, w: float, h: float, rgb: str, lw: float = 0.7) -> None:
        cmds.append(f"{rgb} RG {lw:.2f} w {x:.2f} {y:.2f} {w:.2f} {h:.2f} re S")

    def rect_box(
        x: float,
        y: float,
        w: float,
        h: float,
        fill_rgb: str,
        stroke_rgb: str,
        lw: float = 0.7,
    ) -> None:
        cmds.append(
            f"{fill_rgb} rg {stroke_rgb} RG {lw:.2f} w {x:.2f} {y:.2f} {w:.2f} {h:.2f} re B"
        )

    def line(x1: float, y1: float, x2: float, y2: float, rgb: str, lw: float = 0.7) -> None:
        cmds.append(f"{rgb} RG {lw:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def draw_text(
        text: str,
        x: float,
        y: float,
        size: float = 8.5,
        font: str = "/F1",
        rgb: str = "0.10 0.14 0.22",
        char_space: float = 0.0,
    ) -> None:
        tc_prefix = f"{char_space:.2f} Tc " if char_space else ""
        tc_reset = " 0 Tc" if char_space else ""
        cmds.append(
            f"{rgb} rg BT {tc_prefix}{font} {size:.2f} Tf {x:.2f} {y:.2f} Td ({_pdf_escape(text)}) Tj{tc_reset} ET"
        )

    def approx_width(text: str, size: float, font: str = "/F1", char_space: float = 0.0) -> float:
        factor = 0.60 if font == "/F3" else (0.55 if font == "/F2" else 0.50)
        return len(text) * (size * factor + char_space)

    def draw_text_right(
        text: str,
        right_x: float,
        y: float,
        size: float = 8.5,
        font: str = "/F1",
        rgb: str = "0.10 0.14 0.22",
        char_space: float = 0.0,
    ) -> None:
        w = approx_width(text, size, font, char_space)
        draw_text(text, max(34.0, right_x - w), y, size=size, font=font, rgb=rgb, char_space=char_space)

    # Palette constants
    NAVY = "0.05 0.13 0.25"
    GOLD = "0.82 0.64 0.20"
    SLATE_DARK = "0.10 0.15 0.23"
    SLATE_BODY = "0.18 0.23 0.32"
    SLATE_MUTED = "0.38 0.44 0.54"
    BORDER_LIGHT = "0.83 0.87 0.92"
    BG_SOFT = "0.97 0.98 0.99"
    BG_ALT = "0.95 0.97 0.99"
    EMERALD = "0.05 0.54 0.36"
    AMBER = "0.80 0.48 0.05"
    CRIMSON = "0.78 0.14 0.18"
    BLUE = "0.13 0.37 0.82"

    # ------------------------------------------------------------------
    # 0. Official Double-Line Certificate Page Frame
    # ------------------------------------------------------------------
    rect_stroke(18, 18, 576, 756, "0.75 0.80 0.88", 1.1)
    rect_stroke(22, 22, 568, 748, BORDER_LIGHT, 0.5)

    # ------------------------------------------------------------------
    # 1. Executive Header Banner + Vector Shield Emblem + Verdict Badge
    # ------------------------------------------------------------------
    rect_fill(22, 700, 568, 70, NAVY)
    rect_fill(22, 697, 568, 3, GOLD)

    # Vector Shield Crest
    cmds.append(
        "0.12 0.25 0.44 rg 0.82 0.64 0.20 RG 1.2 w "
        "47 754 m 59 750 l 59 736 l 47 726 l 35 736 l 35 750 l h B"
    )
    cmds.append("1 1 1 RG 1.6 w 42 740 m 45.8 736.2 l 53 744.5 l S")

    draw_text("SUPPLYCHAIN SENTINEL: TRUSTVERIFY", 70, 747, size=15.0, font="/F2", rgb="1 1 1", char_space=0.25)
    draw_text(
        "Cryptographic Supply Chain Compliance & IT Act Sec. 65B Attestation Certificate",
        70,
        732,
        size=8.6,
        font="/F1",
        rgb="0.82 0.90 1.0",
    )
    draw_text(
        "IT Act 2000 Sec. 65B  |  BSA 2023 Sec. 63  |  NIST SP 800-218 (SSDF)  |  NIST SP 800-161  |  EU CRA",
        70,
        717,
        size=7.4,
        font="/F1",
        rgb="0.65 0.76 0.90",
    )

    # Right-side Verdict Badge (clean sans-serif typography)
    verdict = att.overall_compliance_verdict.upper()
    verdict_display = verdict.replace("_", " ")
    if verdict == "COMPLIANT":
        verdict_rgb = EMERALD
    elif verdict == "NON_COMPLIANT":
        verdict_rgb = CRIMSON
    else:
        verdict_rgb = AMBER

    rect_fill(446, 735, 130, 22, verdict_rgb)
    rect_stroke(446, 735, 130, 22, "1 1 1", 0.5)
    v_w = approx_width(verdict_display, 8.8, "/F2", 0.35)
    draw_text(
        verdict_display,
        446 + max(6.0, (130.0 - v_w) / 2.0),
        742.5,
        size=8.8,
        font="/F2",
        rgb="1 1 1",
        char_space=0.35,
    )
    draw_text_right(att.certificate_id, 566, 719, size=7.6, font="/F2", rgb="0.86 0.92 1.0")
    draw_text_right("ATTESTATION RECORD ID", 564, 709, size=6.3, font="/F1", rgb="0.60 0.72 0.86", char_space=0.4)

    # ------------------------------------------------------------------
    # 2. Supplier & Issuance Metadata Summary Bar
    # ------------------------------------------------------------------
    rect_box(34, 634, 544, 54, BG_SOFT, BORDER_LIGHT, 0.7)
    line(34, 661, 578, 661, "0.89 0.92 0.95", 0.5)
    line(252, 634, 252, 688, "0.89 0.92 0.95", 0.5)
    line(426, 634, 426, 688, "0.89 0.92 0.95", 0.5)

    # Row 1
    draw_text("SUPPLIER LEGAL ENTITY", 43, 678, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(_truncate(att.supplier_name, 34), 43, 666.5, size=9.0, font="/F2", rgb=SLATE_DARK)

    draw_text("SUPPLIER CODE & STATUS", 261, 678, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(
        f"{_truncate(att.supplier_code, 22)} ({att.supplier_status.upper()})",
        261,
        666.5,
        size=8.3,
        font="/F2",
        rgb=SLATE_DARK,
    )

    draw_text("JURISDICTION / COUNTRY", 435, 678, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(_truncate(att.country or "Unspecified", 22), 435, 666.5, size=8.8, font="/F2", rgb=SLATE_DARK)

    # Row 2 (consistent Helvetica-Bold values across all cells)
    draw_text("ISSUED TIMESTAMP (UTC)", 43, 651, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(
        att.issued_at.strftime("%Y-%m-%d  %H:%M:%S UTC"),
        43,
        640,
        size=8.6,
        font="/F2",
        rgb=SLATE_DARK,
    )

    draw_text("ISSUED BY (RBAC PRINCIPAL)", 261, 651, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(_truncate(att.issued_by_user, 24), 261, 640, size=8.8, font="/F2", rgb=SLATE_DARK)

    draw_text("INVENTORY TELEMETRY", 435, 651, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.4)
    draw_text(
        f"{att.total_components} Components  |  {att.vulnerable_components} Vulnerable",
        435,
        640,
        size=8.4,
        font="/F2",
        rgb=CRIMSON if att.vulnerable_components > 0 else EMERALD,
    )

    # ------------------------------------------------------------------
    # 3. Executive KPI Metric Cards (4 Columns with Progress Bars)
    # ------------------------------------------------------------------
    trust_color = EMERALD if att.trust_score >= 75 else (AMBER if att.trust_score >= 50 else CRIMSON)
    risk_color = CRIMSON if att.security_risk_score >= 45 else (AMBER if att.security_risk_score >= 20 else EMERALD)
    conf_color = EMERALD if att.evidence_confidence_score >= 55 else (AMBER if att.evidence_confidence_score >= 30 else CRIMSON)
    cve_color = CRIMSON if (att.active_critical_cves > 0 or att.kev_vulnerabilities > 0) else EMERALD

    kpi_cards = [
        (
            "COMPOSITE TRUST SCORE",
            f"{att.trust_score:.1f} / 100",
            f"Grade {att.trust_grade}  (Risk Weighted)",
            att.trust_score,
            trust_color,
        ),
        (
            "SECURITY THREAT RISK",
            f"{att.security_risk_score:.1f} / 100",
            "High Threat Exposure" if att.security_risk_score >= 45 else "Controlled Exposure",
            att.security_risk_score,
            risk_color,
        ),
        (
            "EVIDENCE CONFIDENCE",
            f"{att.evidence_confidence_score:.1f} / 100",
            f"Freshness: {att.evidence_freshness_score:.0f}% (TTL)",
            att.evidence_confidence_score,
            conf_color,
        ),
        (
            "ACTIVE CRITICAL THREATS",
            f"{att.active_critical_cves} Critical",
            f"CISA KEV: {att.kev_vulnerabilities}  |  VEX: {att.vex_mitigated_cves}",
            min(100.0, att.active_critical_cves * 12.5) if att.active_critical_cves > 0 else 0.0,
            cve_color,
        ),
    ]

    card_w = 130.0
    card_gap = 8.0
    for idx, (label, big_val, sub, pct, accent) in enumerate(kpi_cards):
        cx = 34.0 + idx * (card_w + card_gap)
        cy = 556.0
        rect_box(cx, cy, card_w, 68, "1 1 1", BORDER_LIGHT, 0.7)
        rect_fill(cx, cy + 65, card_w, 3, accent)
        draw_text(label, cx + 9, cy + 53, size=6.6, font="/F2", rgb=SLATE_MUTED, char_space=0.35)
        draw_text(big_val, cx + 9, cy + 33, size=14.2, font="/F2", rgb=accent)
        draw_text(_truncate(sub, 26), cx + 9, cy + 20, size=7.5, font="/F1", rgb=SLATE_BODY)
        # Mini horizontal score bar
        bar_w = card_w - 18.0
        rect_fill(cx + 9, cy + 8.5, bar_w, 4.5, "0.90 0.93 0.96")
        fill_w = max(0.0, min(bar_w, bar_w * (pct / 100.0)))
        if fill_w > 0:
            rect_fill(cx + 9, cy + 8.5, fill_w, 4.5, accent)

    # ------------------------------------------------------------------
    # 4. Dual-Axis Quadrant & XAI Causal Analysis Callout Box
    # ------------------------------------------------------------------
    quad_map = {
        "VERIFIED_THREAT": ("CONFIRMED THREAT (HIGH RISK, HIGH CONFIDENCE)", CRIMSON, "0.99 0.95 0.95"),
        "SUSPECTED_DANGER": ("SUSPECTED THREAT (HIGH RISK, LOW CONFIDENCE)", CRIMSON, "0.99 0.95 0.95"),
        "DECEPTIVE_BLIND_SPOT": ("DECEPTIVE BLIND SPOT (LOW RISK, LOW CONFIDENCE)", AMBER, "0.99 0.97 0.92"),
        "VERIFIED_SAFE": ("VERIFIED SAFE (LOW RISK, HIGH CONFIDENCE)", EMERALD, "0.94 0.99 0.96"),
    }
    quad_title, quad_accent, quad_bg = quad_map.get(
        att.dual_axis_quadrant,
        (att.dual_axis_quadrant.replace("_", " "), BLUE, BG_SOFT),
    )

    rect_box(34, 494, 544, 53, quad_bg, BORDER_LIGHT, 0.7)
    rect_fill(34, 494, 4, 53, quad_accent)
    draw_text(
        f"DUAL-AXIS RISK QUADRANT:  {quad_title}",
        46,
        534,
        size=8.4,
        font="/F2",
        rgb=quad_accent,
        char_space=0.2,
    )
    xai_lines = _wrap_text(f"XAI Causal Summary: {att.explanation_narrative}", 100)[:3]
    for li, xline in enumerate(xai_lines):
        draw_text(xline, 46, 521 - li * 10.6, size=8.0, font="/F1", rgb=SLATE_BODY)

    # ------------------------------------------------------------------
    # 5. Section 1: Regulatory & Standards Alignment Matrix Table
    # ------------------------------------------------------------------
    def draw_section_heading(title: str, y_pos: float) -> None:
        rect_fill(34, y_pos + 1, 5, 9, NAVY)
        draw_text(title, 44, y_pos + 1.5, size=9.1, font="/F2", rgb=NAVY, char_space=0.25)
        line(34, y_pos - 3, 578, y_pos - 3, BORDER_LIGHT, 0.6)

    draw_section_heading(
        "1. REGULATORY & STANDARDS ALIGNMENT MATRIX (IT ACT 65B / NIST SSDF / NIST 800-161 / EU CRA)",
        473,
    )

    # Table Header
    rect_fill(34, 450, 544, 17, NAVY)
    draw_text("STATUS", 43, 455.5, size=7.2, font="/F2", rgb="1 1 1", char_space=0.4)
    draw_text("FRAMEWORK & CONTROL REFERENCE", 96, 455.5, size=7.2, font="/F2", rgb="1 1 1", char_space=0.4)
    draw_text("AUDIT EVIDENCE & VERIFICATION FINDING", 304, 455.5, size=7.2, font="/F2", rgb="1 1 1", char_space=0.4)

    row_top = 450.0
    row_h = 31.5
    for idx, ctrl in enumerate(att.controls[:4]):
        row_bottom = row_top - row_h
        bg = "1 1 1" if idx % 2 == 0 else BG_SOFT
        rect_fill(34, row_bottom, 544, row_h, bg)
        rect_stroke(34, row_bottom, 544, row_h, "0.88 0.91 0.94", 0.5)

        st = ctrl.status.upper()
        badge_rgb = EMERALD if st == "PASS" else (AMBER if st == "WARN" else CRIMSON)
        rect_fill(42, row_bottom + 9, 43, 14, badge_rgb)
        bw = approx_width(st, 7.4, "/F2", 0.3)
        draw_text(
            st,
            42 + max(4.0, (43.0 - bw) / 2.0),
            row_bottom + 13,
            size=7.4,
            font="/F2",
            rgb="1 1 1",
            char_space=0.3,
        )

        draw_text(_truncate(ctrl.framework, 36), 96, row_top - 12, size=8.3, font="/F2", rgb=SLATE_DARK)
        draw_text(
            _truncate(f"{ctrl.control_id} - {ctrl.control_name}", 46),
            96,
            row_top - 23.5,
            size=7.3,
            font="/F1",
            rgb=SLATE_MUTED,
        )

        note_lines = _wrap_text(ctrl.evidence_note, 52)[:2]
        for ni, nline in enumerate(note_lines):
            draw_text(nline, 304, row_top - 12 - ni * 10.6, size=7.9, font="/F1", rgb=SLATE_BODY)

        row_top = row_bottom

    # ------------------------------------------------------------------
    # 6. Section 2: Cryptographic Evidence Chain of Custody (SHA-256 Vault)
    # ------------------------------------------------------------------
    draw_section_heading("2. CRYPTOGRAPHIC EVIDENCE CHAIN OF CUSTODY (SHA-256 VAULT)", 304)

    rect_fill(34, 281, 544, 17, "0.14 0.22 0.34")
    draw_text("EVIDENCE ARTIFACT & TYPE", 43, 286.5, size=7.1, font="/F2", rgb="1 1 1", char_space=0.4)
    draw_text("INTEGRITY", 232, 286.5, size=7.1, font="/F2", rgb="1 1 1", char_space=0.4)
    draw_text("FRESHNESS", 306, 286.5, size=7.1, font="/F2", rgb="1 1 1", char_space=0.4)
    draw_text("SHA-256 CRYPTOGRAPHIC DIGEST", 374, 286.5, size=7.1, font="/F2", rgb="1 1 1", char_space=0.4)

    ev_top = 281.0
    if not att.evidence_chain_of_custody:
        rect_box(34, ev_top - 26, 544, 26, BG_SOFT, "0.88 0.91 0.94", 0.5)
        draw_text(
            "No cryptographic evidence artifacts currently vaulted for this supplier.",
            44,
            ev_top - 16,
            size=8.0,
            font="/F4",
            rgb=SLATE_MUTED,
        )
    else:
        shown_ev = att.evidence_chain_of_custody[:3]
        ev_h = 26.0 if len(shown_ev) <= 2 else 22.0
        for idx, ev in enumerate(shown_ev):
            ev_bottom = ev_top - ev_h
            bg = "1 1 1" if idx % 2 == 0 else BG_SOFT
            rect_fill(34, ev_bottom, 544, ev_h, bg)
            rect_stroke(34, ev_bottom, 544, ev_h, "0.88 0.91 0.94", 0.5)

            draw_text(_truncate(ev.title, 36), 43, ev_top - 10.5, size=7.8, font="/F2", rgb=SLATE_DARK)
            draw_text(_truncate(ev.evidence_type, 34), 43, ev_top - 20.5, size=6.9, font="/F1", rgb=SLATE_MUTED)

            ev_status_ok = ev.integrity_status == "VERIFIED_AUTHENTIC"
            st_label = "AUTHENTIC" if ev_status_ok else _truncate(ev.integrity_status, 12)
            st_color = EMERALD if ev_status_ok else CRIMSON
            draw_text(st_label, 232, ev_top - 15.5, size=7.7, font="/F2", rgb=st_color)

            draw_text(f"{ev.freshness_score:.0f}%", 320, ev_top - 15.5, size=8.0, font="/F2", rgb=SLATE_DARK)

            # Display full 64-char SHA-256 cleanly across 2 balanced 32-char monospace lines
            digest = ev.sha256_checksum
            draw_text(digest[:32], 374, ev_top - 10.2, size=7.3, font="/F3", rgb=SLATE_DARK)
            draw_text(digest[32:], 374, ev_top - 20.2, size=7.3, font="/F3", rgb=SLATE_DARK)
            ev_top = ev_bottom

        if len(att.evidence_chain_of_custody) > 3:
            extra = len(att.evidence_chain_of_custody) - 3
            draw_text(
                f"+ {extra} additional vaulted SHA-256 artifact(s) included in signed canonical JSON payload.",
                43,
                ev_top - 10,
                size=7.2,
                font="/F4",
                rgb=SLATE_MUTED,
            )

    # ------------------------------------------------------------------
    # 7. Section 3: Statutory Attestation (IT Act 65B) & Digital Signature
    # ------------------------------------------------------------------
    draw_section_heading("3. STATUTORY STATEMENT (IT ACT SEC. 65B / BSA SEC. 63) & DIGITAL SIGNATURE SEAL", 198)

    # Legal Declaration Box (clean legal oblique styling)
    rect_box(34, 136, 544, 54, BG_SOFT, BORDER_LIGHT, 0.7)
    draw_text(
        "STATUTORY ELECTRONIC RECORD CERTIFICATE - IT ACT 2000 (SEC. 65B) & BHARATIYA SAKSHYA ADHINIYAM 2023 (SEC. 63)",
        44,
        179.5,
        size=7.0,
        font="/F2",
        rgb=NAVY,
        char_space=0.2,
    )
    stat_lines = _wrap_text(att.section_65b_statement, 108)[:4]
    for si, sline in enumerate(stat_lines):
        draw_text(sline, 44, 168.5 - si * 9.8, size=7.7, font="/F4", rgb=SLATE_BODY)

    # Cryptographic Seal Block (crisp sans-serif labels + aligned Courier hex digests)
    rect_box(34, 54, 544, 74, BG_ALT, "0.68 0.75 0.84", 0.9)
    rect_fill(34, 54, 4.5, 74, NAVY)
    draw_text(
        "CRYPTOGRAPHIC SEAL & TAMPER-EVIDENT VERIFICATION PROOF",
        47,
        115,
        size=8.2,
        font="/F2",
        rgb=NAVY,
        char_space=0.25,
    )
    rect_fill(460, 111.5, 108, 13.5, NAVY)
    draw_text("HMAC-SHA256 SIGNED", 468, 115.3, size=6.9, font="/F2", rgb="1 1 1", char_space=0.3)

    seal_rows = [
        ("Signature Algorithm", signed_cert.signature_algorithm, "/F2", SLATE_DARK),
        ("Canonical SHA-256", signed_cert.payload_sha256, "/F3", SLATE_DARK),
        ("Digital Signature", signed_cert.signature, "/F3", SLATE_DARK),
        ("Verification Endpoint", "POST /api/v1/certificates/verify  (Independent Integrity Check)", "/F1", BLUE),
    ]
    for ri, (s_label, s_val, s_font, s_rgb) in enumerate(seal_rows):
        ry = 100.0 - ri * 12.2
        draw_text(f"{s_label}:", 47, ry, size=7.8, font="/F2", rgb=SLATE_MUTED)
        draw_text(s_val, 152, ry, size=7.7 if s_font == "/F3" else 8.0, font=s_font, rgb=s_rgb)

    # ------------------------------------------------------------------
    # 8. Executive Footer (Unified Clean Sans-Serif Typography)
    # ------------------------------------------------------------------
    line(34, 42, 578, 42, BORDER_LIGHT, 0.6)
    draw_text(
        "SupplyChain Sentinel: TrustVerify Platform  |  Tamper-Evident Cryptographic Supply Chain Attestation",
        34,
        30,
        size=7.4,
        font="/F1",
        rgb=SLATE_MUTED,
    )
    draw_text_right(
        f"Page 1 of 1  |  {att.certificate_id}",
        578,
        30,
        size=7.4,
        font="/F2",
        rgb=SLATE_MUTED,
    )

    stream_bytes = "\n".join(cmds).encode("ascii")

    # Assemble valid PDF 1.4 objects with exact xref offsets
    # Fonts: /F1 Helvetica, /F2 Helvetica-Bold, /F3 Courier, /F4 Helvetica-Oblique
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R /F4 7 0 R >> >> /Contents 8 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        b"7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique >>\nendobj\n",
        f"8 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)
