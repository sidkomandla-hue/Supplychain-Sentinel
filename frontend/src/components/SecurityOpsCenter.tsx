import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Download,
  FileCheck2,
  FileWarning,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  Webhook,
} from 'lucide-react';
import {
  CertificateVerificationResponse,
  FeedSyncRun,
  SignedComplianceCertificate,
  Supplier,
  ThreatAlert,
  VexStatement,
  VexSummaryResponse,
  WebhookSubscription,
} from '../types';
import {
  acknowledgeThreatAlert,
  createWebhook,
  deleteWebhook,
  downloadSupplierCertificatePdf,
  enrichEpssVectors,
  fetchFeedSyncHistory,
  fetchSupplierCertificateJson,
  fetchThreatAlerts,
  fetchVexStatements,
  fetchVexSummary,
  fetchWebhooks,
  runMonitoringCycle,
  syncThreatFeeds,
  uploadVexFile,
  verifyComplianceCertificate,
} from '../services/api';

interface SecurityOpsCenterProps {
  suppliers: Supplier[];
  canWrite: boolean;
  isAdmin: boolean;
  onDataUpdated: () => void;
}

export const SecurityOpsCenter: React.FC<SecurityOpsCenterProps> = ({
  suppliers,
  canWrite,
  isAdmin,
  onDataUpdated,
}) => {
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Threat Feeds & Monitoring State
  const [feedHistory, setFeedHistory] = useState<FeedSyncRun[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookSubscription[]>([]);
  const [isSyncing, setIsSyncing] = useState(false);
  const [isMonitoring, setIsMonitoring] = useState(false);

  // Webhook creation state
  const [webhookName, setWebhookName] = useState('');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');
  const [webhookThreshold, setWebhookThreshold] = useState(70);

  // VEX State
  const [vexSummary, setVexSummary] = useState<VexSummaryResponse | null>(null);
  const [vexStatements, setVexStatements] = useState<VexStatement[]>([]);
  const [isIngestingVex, setIsIngestingVex] = useState(false);

  // Signed Compliance Certificate State
  const [selectedSupplierId, setSelectedSupplierId] = useState<string>('');
  const [activeCertificate, setActiveCertificate] = useState<SignedComplianceCertificate | null>(null);
  const [certVerification, setCertVerification] = useState<CertificateVerificationResponse | null>(null);
  const [isGeneratingCert, setIsGeneratingCert] = useState(false);

  useEffect(() => {
    if (suppliers.length > 0 && !selectedSupplierId) {
      setSelectedSupplierId(suppliers[0].id);
    }
  }, [suppliers, selectedSupplierId]);

  const loadAllOpsData = async () => {
    try {
      const [hist, alertList, hookList, vexSum, vexList] = await Promise.all([
        fetchFeedSyncHistory().catch(() => []),
        fetchThreatAlerts().catch(() => []),
        fetchWebhooks().catch(() => []),
        fetchVexSummary().catch(() => null),
        fetchVexStatements().catch(() => []),
      ]);
      setFeedHistory(hist);
      setAlerts(alertList);
      setWebhooks(hookList);
      setVexSummary(vexSum);
      setVexStatements(vexList);
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to load SOC telemetry.');
    }
  };

  useEffect(() => {
    loadAllOpsData();
  }, []);

  const handleSyncFeeds = async () => {
    setIsSyncing(true);
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const run = await syncThreatFeeds({ live_network: true, include_nvd: true, include_osv: true, include_epss: true });
      setStatusBanner(
        `Threat Feed Sync complete (${run.feed_source}): checked ${run.components_checked} components, ingested ${run.cves_ingested} new CVE(s), enriched ${run.epss_enriched} with EPSS/KEV.`
      );
      await loadAllOpsData();
      onDataUpdated();
    } catch (err: any) {
      setErrorBanner(err.message || 'Threat feed sync failed.');
    } finally {
      setIsSyncing(false);
    }
  };

  const handleEnrichEpss = async () => {
    setIsSyncing(true);
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const res = await enrichEpssVectors(true);
      setStatusBanner(
        `EPSS & CISA KEV Enrichment complete: ${res.epss_enriched_count}/${res.vulnerabilities_checked} CVEs enriched, ${res.kev_flagged_count} CISA KEV(s) flagged.`
      );
      await loadAllOpsData();
      onDataUpdated();
    } catch (err: any) {
      setErrorBanner(err.message || 'EPSS enrichment failed.');
    } finally {
      setIsSyncing(false);
    }
  };

  const handleRunMonitoring = async () => {
    setIsMonitoring(true);
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const res = await runMonitoringCycle({ live_network: false, dispatch_webhooks: true, default_trust_threshold: 70 });
      setStatusBanner(
        `Continuous Monitoring Sweep completed: ${res.suppliers_evaluated} suppliers evaluated, ${res.evidence_checked} vaulted files audited (${res.tampered_evidence_found} tampered), ${res.alerts_generated} alert(s) logged, ${res.webhooks_dispatched} webhook(s) dispatched.`
      );
      await loadAllOpsData();
      onDataUpdated();
    } catch (err: any) {
      setErrorBanner(err.message || 'Monitoring sweep failed.');
    } finally {
      setIsMonitoring(false);
    }
  };

  const handleAcknowledgeAlert = async (alertId: string) => {
    try {
      await acknowledgeThreatAlert(alertId);
      await loadAllOpsData();
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to acknowledge alert.');
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      await createWebhook({
        name: webhookName,
        target_url: webhookUrl,
        secret_token: webhookSecret || undefined,
        min_trust_threshold: webhookThreshold,
      });
      setWebhookName('');
      setWebhookUrl('');
      setWebhookSecret('');
      setStatusBanner('HMAC-SHA256 webhook subscription registered.');
      await loadAllOpsData();
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to register webhook.');
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    try {
      await deleteWebhook(id);
      await loadAllOpsData();
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to delete webhook.');
    }
  };

  const handleVexFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setIsIngestingVex(true);
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const res = await uploadVexFile(file);
      setStatusBanner(
        `Ingested ${res.vex_format} attestation (${res.statements_ingested} statements, ${res.mitigated_cves_count} CVE(s) mitigated, SHA-256: ${res.sha256_checksum.slice(0, 12)}...).`
      );
      await loadAllOpsData();
      onDataUpdated();
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to ingest VEX file.');
    } finally {
      setIsIngestingVex(false);
      e.target.value = '';
    }
  };

  const handleGenerateCertificate = async () => {
    if (!selectedSupplierId) return;
    setIsGeneratingCert(true);
    setErrorBanner(null);
    setCertVerification(null);
    try {
      const cert = await fetchSupplierCertificateJson(selectedSupplierId);
      setActiveCertificate(cert);
      setStatusBanner(`Generated HMAC-SHA256 signed certificate ${cert.attestation.certificate_id}.`);
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to generate signed certificate.');
    } finally {
      setIsGeneratingCert(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!selectedSupplierId) return;
    const sup = suppliers.find((s) => s.id === selectedSupplierId);
    try {
      await downloadSupplierCertificatePdf(selectedSupplierId, sup?.supplier_code || 'SUPPLIER');
      setStatusBanner('Downloaded cryptographically signed Section 65B / NIST SSDF PDF certificate.');
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to download PDF certificate.');
    }
  };

  const handleVerifyCert = async (tamperTest = false) => {
    if (!activeCertificate) return;
    setErrorBanner(null);
    try {
      const payloadToVerify: SignedComplianceCertificate = tamperTest
        ? {
            ...activeCertificate,
            attestation: {
              ...activeCertificate.attestation,
              trust_score: 100.0, // Tamper with 1 field to demonstrate cryptographic detection
            },
          }
        : activeCertificate;
      const res = await verifyComplianceCertificate(payloadToVerify);
      setCertVerification(res);
    } catch (err: any) {
      setErrorBanner(err.message || 'Certificate verification failed.');
    }
  };

  const unackedAlertsCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Header Banner */}
      <div className="card" style={{ borderLeft: '4px solid #38bdf8' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <h2 style={{ fontSize: '20px', fontWeight: 'bold', color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Radar style={{ width: '22px', height: '22px', color: '#38bdf8' }} />
              SOC Threat Operations, VEX & Cryptographic Attestation Center
            </h2>
            <p style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Live NVD 2.0 / OSV / FIRST.org EPSS feeds, continuous tamper monitoring with HMAC webhooks, OpenVEX/CycloneDX VEX risk adjustment, and signed IT Act §65B / NIST SSDF certificates.
            </p>
          </div>
          {canWrite && (
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <button className="btn" onClick={handleSyncFeeds} disabled={isSyncing}>
                <RefreshCw style={{ width: '14px', height: '14px' }} />
                {isSyncing ? 'Syncing Feeds...' : 'Sync NVD/OSV + EPSS'}
              </button>
              <button className="btn btn-secondary" onClick={handleEnrichEpss} disabled={isSyncing}>
                <Activity style={{ width: '14px', height: '14px' }} />
                Enrich EPSS / KEV
              </button>
              <button className="btn" style={{ background: '#059669' }} onClick={handleRunMonitoring} disabled={isMonitoring}>
                <Bell style={{ width: '14px', height: '14px' }} />
                {isMonitoring ? 'Sweeping...' : 'Run Monitoring Sweep'}
              </button>
            </div>
          )}
        </div>
        {statusBanner && (
          <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.14)', border: '1px solid rgba(16, 185, 129, 0.4)', color: '#6ee7b7', fontSize: '13px' }}>
            {statusBanner}
          </div>
        )}
        {errorBanner && (
          <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '6px', background: 'rgba(239, 68, 68, 0.14)', border: '1px solid rgba(239, 68, 68, 0.4)', color: '#fca5a5', fontSize: '13px' }}>
            {errorBanner}
          </div>
        )}
      </div>

      {/* Section 1: Continuous Threat Alerts & Webhook Subscriptions */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.35fr 1fr', gap: '20px' }}>
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <ShieldAlert style={{ width: '18px', height: '18px', color: '#f87171' }} />
              Continuous Monitoring Alerts ({unackedAlertsCount} Active)
            </h3>
          </div>
          {alerts.length === 0 ? (
            <p style={{ fontSize: '13px', color: '#94a3b8' }}>
              No threat alerts logged yet. Click &ldquo;Run Monitoring Sweep&rdquo; to evaluate suppliers, KEVs, and SHA-256 vault integrity.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', maxHeight: '300px', overflowY: 'auto' }}>
              {alerts.slice(0, 12).map((alert) => (
                <div
                  key={alert.id}
                  style={{
                    padding: '10px 12px',
                    borderRadius: '8px',
                    background: alert.acknowledged ? 'rgba(30, 41, 59, 0.45)' : 'rgba(127, 29, 29, 0.25)',
                    border: `1px solid ${alert.acknowledged ? '#334155' : 'rgba(248, 113, 113, 0.45)'}`,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '12px', fontWeight: 'bold', color: alert.severity === 'CRITICAL' ? '#f87171' : '#fbbf24' }}>
                      [{alert.severity}] {alert.alert_type} — {alert.title}
                    </span>
                    {!alert.acknowledged && canWrite ? (
                      <button
                        className="btn btn-secondary"
                        style={{ padding: '2px 8px', fontSize: '11px' }}
                        onClick={() => handleAcknowledgeAlert(alert.id)}
                      >
                        Acknowledge
                      </button>
                    ) : (
                      <span style={{ fontSize: '11px', color: '#64748b' }}>
                        {alert.acknowledged ? 'Acknowledged' : alert.webhook_delivery_status}
                      </span>
                    )}
                  </div>
                  <p style={{ fontSize: '12px', color: '#cbd5e1', marginTop: '4px' }}>{alert.message}</p>
                  <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px' }}>
                    Webhook: <strong>{alert.webhook_delivery_status}</strong> • {new Date(alert.created_at).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Webhook Subscriptions Panel */}
        <div className="card">
          <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
            <Webhook style={{ width: '18px', height: '18px', color: '#a78bfa' }} />
            HMAC-SHA256 Webhook Targets ({webhooks.length})
          </h3>
          {canWrite && (
            <form onSubmit={handleCreateWebhook} style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginBottom: '14px' }}>
              <input
                className="form-input"
                placeholder="Target Name (e.g., SOC Slack / Splunk SIEM)"
                value={webhookName}
                onChange={(e) => setWebhookName(e.target.value)}
                required
              />
              <input
                className="form-input"
                placeholder="https://siem.example.com/webhooks/trustverify"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                required
              />
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 140px', gap: '10px', alignItems: 'end' }}>
                <div>
                  <label className="form-label" style={{ fontSize: '11px', marginBottom: '4px' }}>HMAC Secret Key</label>
                  <input
                    className="form-input"
                    placeholder="Optional signing secret"
                    value={webhookSecret}
                    onChange={(e) => setWebhookSecret(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label" style={{ fontSize: '11px', marginBottom: '4px' }}>Min Trust Alert</label>
                  <input
                    className="form-input"
                    type="number"
                    min={0}
                    max={100}
                    value={webhookThreshold}
                    onChange={(e) => setWebhookThreshold(Number(e.target.value))}
                    title="Alert if supplier Trust Score drops below this value"
                  />
                </div>
              </div>
              <button className="btn btn-secondary" type="submit" style={{ justifyContent: 'center' }}>
                + Register Signed Webhook
              </button>
            </form>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {webhooks.map((w) => (
              <div key={w.id} style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(15, 23, 42, 0.7)', border: '1px solid #334155', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ fontSize: '12px' }}>
                  <div style={{ color: '#fff', fontWeight: 600 }}>{w.name}</div>
                  <div style={{ color: '#94a3b8', fontSize: '11px' }}>{w.target_url} • Min Trust: {w.min_trust_threshold}</div>
                </div>
                {isAdmin && (
                  <button className="btn btn-secondary" style={{ padding: '4px 6px' }} onClick={() => handleDeleteWebhook(w.id)}>
                    <Trash2 style={{ width: '13px', height: '13px', color: '#f87171' }} />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Section 2: Automated VEX Parser & Exploitability Matrix */}
      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '12px' }}>
          <div>
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <FileCheck2 style={{ width: '18px', height: '18px', color: '#34d399' }} />
              Automated VEX Parser (OpenVEX & CycloneDX VEX / VDR)
            </h3>
            <p style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
              Ingest supplier exploitability attestations (<code>not_affected</code>, <code>fixed</code>, <code>affected</code>, <code>under_investigation</code>) to dynamically adjust Threat Risk and XAI audit narratives.
            </p>
          </div>
          {canWrite && (
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <label className="btn" style={{ cursor: 'pointer', margin: 0 }}>
                <Upload style={{ width: '14px', height: '14px' }} />
                {isIngestingVex ? 'Ingesting...' : 'Upload VEX JSON'}
                <input type="file" accept=".json" style={{ display: 'none' }} onChange={handleVexFileUpload} />
              </label>
            </div>
          )}
        </div>

        {vexSummary && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '10px', marginBottom: '14px' }}>
            <div style={{ padding: '10px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.12)', border: '1px solid rgba(16, 185, 129, 0.3)' }}>
              <div style={{ fontSize: '11px', color: '#6ee7b7' }}>MITIGATED CVEs (Not Affected / Fixed)</div>
              <div style={{ fontSize: '20px', fontWeight: 'bold', color: '#fff' }}>{vexSummary.mitigated_cves_count}</div>
            </div>
            <div style={{ padding: '10px', borderRadius: '6px', background: 'rgba(239, 68, 68, 0.12)', border: '1px solid rgba(239, 68, 68, 0.3)' }}>
              <div style={{ fontSize: '11px', color: '#fca5a5' }}>CONFIRMED AFFECTED</div>
              <div style={{ fontSize: '20px', fontWeight: 'bold', color: '#fff' }}>{vexSummary.affected_count}</div>
            </div>
            <div style={{ padding: '10px', borderRadius: '6px', background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.3)' }}>
              <div style={{ fontSize: '11px', color: '#fcd34d' }}>UNDER INVESTIGATION</div>
              <div style={{ fontSize: '20px', fontWeight: 'bold', color: '#fff' }}>{vexSummary.under_investigation_count}</div>
            </div>
            <div style={{ padding: '10px', borderRadius: '6px', background: 'rgba(56, 189, 248, 0.12)', border: '1px solid rgba(56, 189, 248, 0.3)' }}>
              <div style={{ fontSize: '11px', color: '#7dd3fc' }}>OPENVEX / CYCLONEDX</div>
              <div style={{ fontSize: '20px', fontWeight: 'bold', color: '#fff' }}>
                {vexSummary.openvex_count} / {vexSummary.cyclonedx_vex_count}
              </div>
            </div>
          </div>
        )}

        {vexStatements.length > 0 && (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #334155', color: '#94a3b8', textAlign: 'left' }}>
                  <th style={{ padding: '8px' }}>CVE ID</th>
                  <th style={{ padding: '8px' }}>Product / PURL</th>
                  <th style={{ padding: '8px' }}>Format</th>
                  <th style={{ padding: '8px' }}>Status</th>
                  <th style={{ padding: '8px' }}>Justification</th>
                  <th style={{ padding: '8px' }}>SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody>
                {vexStatements.slice(0, 10).map((stmt) => (
                  <tr key={stmt.id} style={{ borderBottom: '1px solid #1e293b', color: '#e2e8f0' }}>
                    <td style={{ padding: '8px', fontWeight: 600 }}>{stmt.cve_id}</td>
                    <td style={{ padding: '8px' }}>{stmt.product_name}</td>
                    <td style={{ padding: '8px' }}>{stmt.vex_format}</td>
                    <td style={{ padding: '8px', fontWeight: 700, color: stmt.status === 'not_affected' || stmt.status === 'fixed' ? '#34d399' : '#f87171' }}>
                      {stmt.status.toUpperCase()}
                    </td>
                    <td style={{ padding: '8px', color: '#cbd5e1' }}>{stmt.justification || '—'}</td>
                    <td style={{ padding: '8px', fontFamily: 'monospace', color: '#38bdf8' }}>
                      {stmt.sha256_checksum ? `${stmt.sha256_checksum.slice(0, 14)}...` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Section 3: Cryptographically Signed IT Act §65B / NIST SSDF / EU CRA Certificates */}
      <div className="card" style={{ borderLeft: '4px solid #10b981' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '12px' }}>
          <div>
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <ShieldCheck style={{ width: '18px', height: '18px', color: '#34d399' }} />
              Cryptographically Signed Compliance Certificate Generator (IT Act §65B / NIST SSDF / EU CRA)
            </h3>
            <p style={{ fontSize: '12px', color: '#94a3b8', marginTop: '2px' }}>
              Issue downloadable PDF 1.4 & HMAC-SHA256 signed JSON compliance attestations and verify cryptographic authenticity against tampering.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
            <select
              className="form-input"
              style={{ minWidth: '220px', width: 'auto' }}
              value={selectedSupplierId}
              onChange={(e) => {
                setSelectedSupplierId(e.target.value);
                setActiveCertificate(null);
                setCertVerification(null);
              }}
            >
              {suppliers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.legal_name} ({s.supplier_code})
                </option>
              ))}
            </select>
            <button className="btn" onClick={handleGenerateCertificate} disabled={!selectedSupplierId || isGeneratingCert}>
              {isGeneratingCert ? 'Signing...' : 'Generate Signed JSON'}
            </button>
            <button className="btn btn-secondary" onClick={handleDownloadPdf} disabled={!selectedSupplierId}>
              <Download style={{ width: '14px', height: '14px' }} />
              Download Signed PDF
            </button>
          </div>
        </div>

        {activeCertificate && (
          <div style={{ padding: '14px', borderRadius: '8px', background: 'rgba(15, 23, 42, 0.75)', border: '1px solid #334155' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', marginBottom: '10px' }}>
              <div>
                <div style={{ fontSize: '14px', fontWeight: 'bold', color: '#fff' }}>
                  {activeCertificate.attestation.certificate_id} — {activeCertificate.attestation.supplier_name}
                </div>
                <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                  Verdict:{' '}
                  <strong style={{ color: activeCertificate.attestation.overall_compliance_verdict === 'COMPLIANT' ? '#34d399' : '#fbbf24' }}>
                    {activeCertificate.attestation.overall_compliance_verdict}
                  </strong>{' '}
                  • Trust: {activeCertificate.attestation.trust_score}/100 (Grade {activeCertificate.attestation.trust_grade}) • Quadrant:{' '}
                  {activeCertificate.attestation.dual_axis_quadrant}
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button className="btn" style={{ background: '#059669' }} onClick={() => handleVerifyCert(false)}>
                  <CheckCircle2 style={{ width: '14px', height: '14px' }} />
                  Verify Authentic Signature
                </button>
                <button className="btn" style={{ background: '#b91c1c' }} onClick={() => handleVerifyCert(true)}>
                  <FileWarning style={{ width: '14px', height: '14px' }} />
                  Simulate 1-Field Tamper Attack
                </button>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '8px', marginBottom: '10px' }}>
              {activeCertificate.attestation.controls.map((ctrl) => (
                <div key={ctrl.control_id} style={{ padding: '8px', borderRadius: '6px', background: 'rgba(30, 41, 59, 0.6)', border: '1px solid #334155' }}>
                  <div style={{ fontSize: '12px', fontWeight: 'bold', color: ctrl.status === 'PASS' ? '#34d399' : ctrl.status === 'WARN' ? '#fbbf24' : '#f87171' }}>
                    [{ctrl.status}] {ctrl.framework} ({ctrl.control_id})
                  </div>
                  <div style={{ fontSize: '11px', color: '#cbd5e1', marginTop: '2px' }}>{ctrl.evidence_note}</div>
                </div>
              ))}
            </div>

            <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#38bdf8', background: '#020617', padding: '8px', borderRadius: '6px', wordBreak: 'break-all' }}>
              <div>SHA-256 Digest: {activeCertificate.payload_sha256}</div>
              <div>HMAC-SHA256 Sig: {activeCertificate.signature}</div>
            </div>

            {certVerification && (
              <div
                style={{
                  marginTop: '10px',
                  padding: '10px 12px',
                  borderRadius: '6px',
                  background: certVerification.is_authentic ? 'rgba(16, 185, 129, 0.16)' : 'rgba(220, 38, 38, 0.2)',
                  border: `1px solid ${certVerification.is_authentic ? '#34d399' : '#f87171'}`,
                  color: certVerification.is_authentic ? '#6ee7b7' : '#fca5a5',
                  fontSize: '12px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                }}
              >
                {certVerification.is_authentic ? (
                  <CheckCircle2 style={{ width: '16px', height: '16px' }} />
                ) : (
                  <AlertTriangle style={{ width: '16px', height: '16px' }} />
                )}
                <span>
                  <strong>[{certVerification.status}]</strong> {certVerification.message}
                </span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Section 4: Threat Feed Sync History */}
      {feedHistory.length > 0 && (
        <div className="card">
          <h3 style={{ fontSize: '15px', fontWeight: 'bold', color: '#fff', marginBottom: '10px' }}>
            Recent Threat Intelligence Feed Sync Runs (NVD 2.0 / OSV / EPSS)
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {feedHistory.slice(0, 5).map((run) => (
              <div key={run.id} style={{ fontSize: '12px', color: '#cbd5e1', display: 'flex', justifyContent: 'space-between', padding: '6px 8px', background: 'rgba(15, 23, 42, 0.6)', borderRadius: '6px' }}>
                <span>
                  <strong style={{ color: '#38bdf8' }}>{run.feed_source}</strong> — {run.details}
                </span>
                <span style={{ color: '#64748b' }}>{new Date(run.started_at).toLocaleString()}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
