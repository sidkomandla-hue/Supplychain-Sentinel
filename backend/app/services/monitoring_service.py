"""
SupplyChain Sentinel - Automated Continuous Threat Monitoring & Real-Time Webhook Alerting Engine.

Periodically (or on-demand) executes a full security posture sweep:
1. Refreshes component CVEs & EPSS/KEV threat intelligence.
2. Runs cryptographic SHA-256 disk integrity audits across the Evidence Vault.
3. Re-evaluates vendor Trust Scores and Dual-Axis Risk quadrants.
4. Generates immutable ThreatAlert entries when thresholds are breached or tampering occurs.
5. Dispatches HMAC-SHA256 signed JSON webhook payloads to subscribed SOC/SIEM endpoints.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.monitoring import ThreatAlert, WebhookSubscription
from app.models.supplier import Supplier
from app.models.vulnerability import Vulnerability
from app.schemas.monitoring import (
    MonitoringCycleResult,
    ThreatAlertRead,
    WebhookSubscriptionCreate,
    WebhookSubscriptionRead,
)
from app.services import (
    dual_risk_service,
    evidence_service,
    threat_feeds_service,
    vulnerability_service,
)
from app.services.exceptions import InvalidResourceInput, ResourceNotFound

logger = logging.getLogger(__name__)


def compute_webhook_signature(secret: str, payload_bytes: bytes) -> str:
    """Compute HMAC-SHA256 signature header value for outbound webhook verification."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def create_webhook_subscription(
    db: Session,
    payload: WebhookSubscriptionCreate,
) -> WebhookSubscriptionRead:
    url = payload.target_url.strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        raise InvalidResourceInput("Webhook target_url must start with http:// or https://")

    sub = WebhookSubscription(
        name=payload.name.strip(),
        target_url=url,
        secret_token=payload.secret_token,
        min_trust_threshold=payload.min_trust_threshold,
        alert_on_tamper=payload.alert_on_tamper,
        alert_on_critical_cve=payload.alert_on_critical_cve,
        is_active=True,
    )
    db.add(sub)
    db.commit()
    db.refresh(sub)
    return WebhookSubscriptionRead.model_validate(sub)


def list_webhook_subscriptions(db: Session) -> list[WebhookSubscriptionRead]:
    rows = list(
        db.scalars(
            select(WebhookSubscription).order_by(WebhookSubscription.created_at.desc())
        )
    )
    return [WebhookSubscriptionRead.model_validate(r) for r in rows]


def delete_webhook_subscription(db: Session, subscription_id: UUID) -> None:
    sub = db.get(WebhookSubscription, subscription_id)
    if not sub:
        raise ResourceNotFound(f"Webhook subscription '{subscription_id}' not found.")
    db.delete(sub)
    db.commit()


def _send_http_webhook(
    target_url: str,
    payload_bytes: bytes,
    secret_token: str | None = None,
    timeout: float = 2.0,
) -> bool:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SupplyChainSentinel-AlertDispatcher/2.0",
        "X-TrustVerify-Event": "supply_chain_threat_alert",
    }
    if secret_token:
        headers["X-TrustVerify-Signature"] = compute_webhook_signature(secret_token, payload_bytes)

    req = Request(target_url, data=payload_bytes, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (URLError, TimeoutError, Exception) as exc:
        logger.warning("Webhook delivery to %s failed: %s", target_url, exc)
        return False


def _record_and_dispatch_alert(
    db: Session,
    *,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    payload_dict: dict[str, Any],
    subscriptions: list[WebhookSubscription],
    supplier_id: UUID | None = None,
    component_id: UUID | None = None,
    dispatch_webhooks: bool = True,
) -> tuple[ThreatAlert, int, int]:
    serialized = json.dumps(payload_dict, default=str)
    payload_bytes = serialized.encode("utf-8")

    # Determine matching active subscriptions
    matching_subs: list[WebhookSubscription] = []
    for sub in subscriptions:
        if not sub.is_active:
            continue
        if alert_type == "EVIDENCE_TAMPERED" and sub.alert_on_tamper:
            matching_subs.append(sub)
        elif alert_type in ("CRITICAL_CVE", "KEV_DETECTED") and sub.alert_on_critical_cve:
            matching_subs.append(sub)
        elif alert_type == "TRUST_THRESHOLD_BREACH":
            score = float(payload_dict.get("trust_score", 100.0))
            if score < sub.min_trust_threshold:
                matching_subs.append(sub)

    dispatched = 0
    failed = 0
    if not dispatch_webhooks:
        delivery_status = "RECORDED"
    elif not matching_subs:
        delivery_status = "NO_SUBSCRIBERS"
    else:
        for sub in matching_subs:
            ok = _send_http_webhook(sub.target_url, payload_bytes, sub.secret_token)
            if ok:
                dispatched += 1
            else:
                failed += 1
        delivery_status = "DELIVERED" if dispatched > 0 and failed == 0 else (
            "PARTIAL" if dispatched > 0 else "FAILED"
        )

    alert = ThreatAlert(
        alert_type=alert_type,
        severity=severity,
        supplier_id=supplier_id,
        component_id=component_id,
        title=title,
        message=message,
        payload_json=serialized,
        webhook_delivery_status=delivery_status,
        acknowledged=False,
        created_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    return alert, dispatched, failed


def run_monitoring_cycle(
    db: Session,
    live_network: bool = False,
    dispatch_webhooks: bool = True,
    default_trust_threshold: float = 70.0,
) -> MonitoringCycleResult:
    """
    Execute an end-to-end automated supply chain threat monitoring sweep:
    - Sync threat intelligence feeds (KB + optional live NVD/OSV + EPSS/KEV)
    - Verify cryptographic integrity of all vaulted evidence files
    - Re-evaluate all suppliers and fire alerts on threshold breach, KEV, or tampering
    """
    # 1. Sync threat feeds across cataloged components
    feed_run = threat_feeds_service.sync_live_threat_feeds(
        db=db,
        include_nvd=True,
        include_osv=True,
        include_epss=True,
        live_network=live_network,
    )

    # 2. Verify cryptographic SHA-256 evidence vault integrity
    ev_results = evidence_service.verify_all_evidence(db)
    tampered_results = [r for r in ev_results if not r.is_valid]

    active_subs = list(
        db.scalars(select(WebhookSubscription).where(WebhookSubscription.is_active.is_(True)))
    )
    effective_threshold = max(
        [default_trust_threshold] + [s.min_trust_threshold for s in active_subs]
    )

    created_alerts: list[ThreatAlert] = []
    total_dispatched = 0
    total_failed = 0

    # 3. Fire CRITICAL alerts for any tampered/corrupted evidence artifacts (IT Act §65B breach)
    for res in tampered_results:
        alert, d, f = _record_and_dispatch_alert(
            db,
            alert_type="EVIDENCE_TAMPERED",
            severity="CRITICAL",
            title=f"Cryptographic Integrity Breach: {res.title}",
            message=f"Evidence file failed SHA-256 verification ({res.integrity_status}): {res.message}",
            payload_dict={
                "alert_type": "EVIDENCE_TAMPERED",
                "evidence_id": str(res.evidence_id),
                "title": res.title,
                "status": res.integrity_status,
                "expected_hash": res.sha256_checksum,
                "detail": res.message,
            },
            subscriptions=active_subs,
            dispatch_webhooks=dispatch_webhooks,
        )
        created_alerts.append(alert)
        total_dispatched += d
        total_failed += f

    # 4. Evaluate all suppliers for Trust Score drops, Dual-Axis threats & KEV exposure
    suppliers = list(db.scalars(select(Supplier)))
    for supplier in suppliers:
        classic = vulnerability_service.get_supplier_risk_assessment(db, supplier.id)
        dual = dual_risk_service.evaluate_supplier_dual_risk(
            db,
            supplier.id,
            trigger_event="CONTINUOUS_MONITORING",
        )

        if classic.trust_score < effective_threshold:
            sev = "CRITICAL" if classic.trust_score < 45.0 else "HIGH"
            alert, d, f = _record_and_dispatch_alert(
                db,
                alert_type="TRUST_THRESHOLD_BREACH",
                severity=sev,
                supplier_id=supplier.id,
                title=f"Trust Score Drop: {supplier.legal_name} ({classic.trust_score}/100 - Grade {classic.trust_grade})",
                message=(
                    f"Supplier '{supplier.legal_name}' dropped to Trust Score {classic.trust_score} "
                    f"(threshold {effective_threshold:.1f}). Dual-Axis Quadrant: {dual.quadrant}. "
                    f"{dual.action_recommendation}"
                ),
                payload_dict={
                    "alert_type": "TRUST_THRESHOLD_BREACH",
                    "supplier_id": str(supplier.id),
                    "supplier_code": supplier.supplier_code,
                    "supplier_name": supplier.legal_name,
                    "trust_score": classic.trust_score,
                    "trust_grade": classic.trust_grade,
                    "quadrant": dual.quadrant,
                    "critical_cve_count": classic.critical_cve_count,
                },
                subscriptions=active_subs,
                dispatch_webhooks=dispatch_webhooks,
            )
            created_alerts.append(alert)
            total_dispatched += d
            total_failed += f

    # 5. Fire KEV_DETECTED alerts for cataloged CISA Known Exploited Vulnerabilities
    kev_vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.is_kev.is_(True))))
    for kv in kev_vulns:
        epss_pct = f"{kv.epss_score * 100:.1f}%" if kv.epss_score is not None else "N/A"
        alert, d, f = _record_and_dispatch_alert(
            db,
            alert_type="KEV_DETECTED",
            severity="CRITICAL",
            component_id=kv.component_id,
            title=f"CISA KEV Active Threat: {kv.cve_id} (CVSS {kv.cvss_score}, EPSS {epss_pct})",
            message=(
                f"Component carries actively exploited CISA KEV vulnerability {kv.cve_id} "
                f"(30-day exploit probability: {epss_pct}). Immediate remediation required."
            ),
            payload_dict={
                "alert_type": "KEV_DETECTED",
                "component_id": str(kv.component_id),
                "cve_id": kv.cve_id,
                "cvss_score": kv.cvss_score,
                "epss_score": kv.epss_score,
                "is_kev": True,
            },
            subscriptions=active_subs,
            dispatch_webhooks=dispatch_webhooks,
        )
        created_alerts.append(alert)
        total_dispatched += d
        total_failed += f

    db.commit()
    for a in created_alerts:
        db.refresh(a)

    return MonitoringCycleResult(
        suppliers_evaluated=len(suppliers),
        components_scanned=feed_run.components_checked,
        evidence_checked=len(ev_results),
        tampered_evidence_found=len(tampered_results),
        alerts_generated=len(created_alerts),
        webhooks_dispatched=total_dispatched,
        webhooks_failed=total_failed,
        alerts=[ThreatAlertRead.model_validate(a) for a in created_alerts],
        executed_at=datetime.now(timezone.utc),
    )


def list_alerts(
    db: Session,
    unacknowledged_only: bool = False,
    limit: int = 50,
) -> list[ThreatAlertRead]:
    stmt = select(ThreatAlert)
    if unacknowledged_only:
        stmt = stmt.where(ThreatAlert.acknowledged.is_(False))
    rows = list(db.scalars(stmt.order_by(ThreatAlert.created_at.desc()).limit(limit)))
    return [ThreatAlertRead.model_validate(r) for r in rows]


def acknowledge_alert(db: Session, alert_id: UUID) -> ThreatAlertRead:
    alert = db.get(ThreatAlert, alert_id)
    if not alert:
        raise ResourceNotFound(f"Threat alert '{alert_id}' not found.")
    alert.acknowledged = True
    db.commit()
    db.refresh(alert)
    return ThreatAlertRead.model_validate(alert)
