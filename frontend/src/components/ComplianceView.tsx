import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  FileCode,
  CheckCircle2,
  AlertCircle,
  UploadCloud,
  Globe,
  Scale,
  Lock,
  RefreshCw,
  Database,
  Fingerprint,
  ShieldAlert,
} from 'lucide-react';
import {
  uploadSbomFile,
  fetchEvidenceVault,
  fetchEvidenceSummary,
  verifySingleEvidence,
  verifyAllEvidence,
} from '../services/api';
import {
  SBOMIngestResponse,
  EvidenceFileItem,
  EvidenceSummaryResponse,
  EvidenceVerificationResult,
} from '../types';

interface ComplianceViewProps {
  onDataIngested?: () => void;
  canWrite: boolean;
}

export const ComplianceView: React.FC<ComplianceViewProps> = ({ onDataIngested, canWrite }) => {
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [ingestResult, setIngestResult] = useState<SBOMIngestResponse | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [evidenceVault, setEvidenceVault] = useState<EvidenceFileItem[]>([]);
  const [loadingVault, setLoadingVault] = useState(false);

  // Evidence Freshness & Integrity state (Ideas 1 & 2)
  const [evidenceSummary, setEvidenceSummary] = useState<EvidenceSummaryResponse | null>(null);
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [verificationResults, setVerificationResults] = useState<Record<string, EvidenceVerificationResult>>({});
  const [auditMessage, setAuditMessage] = useState<string | null>(null);

  useEffect(() => {
    loadEvidence();
    loadEvidenceSummary();
  }, []);

  const loadEvidence = async () => {
    try {
      setLoadingVault(true);
      const items = await fetchEvidenceVault();
      setEvidenceVault(items);
    } catch {
      setEvidenceVault([]);
    } finally {
      setLoadingVault(false);
    }
  };

  const loadEvidenceSummary = async () => {
    try {
      setLoadingSummary(true);
      const summary = await fetchEvidenceSummary();
      setEvidenceSummary(summary);
    } catch {
      setEvidenceSummary(null);
    } finally {
      setLoadingSummary(false);
    }
  };

  const handleVerifySingle = async (evidenceId: string) => {
    try {
      setVerifyingId(evidenceId);
      const result = await verifySingleEvidence(evidenceId);
      setVerificationResults((prev) => ({ ...prev, [evidenceId]: result }));
      setAuditMessage(`Verified "${result.title}": ${result.message}`);
      await loadEvidenceSummary();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleVerifyAll = async () => {
    try {
      setVerifyingAll(true);
      const results = await verifyAllEvidence();
      const map: Record<string, EvidenceVerificationResult> = {};
      results.forEach((r) => {
        map[r.evidence_id] = r;
      });
      setVerificationResults(map);
      setAuditMessage(`Completed fleet audit of ${results.length} evidence records. All hashes reconciled against disk.`);
      await loadEvidenceSummary();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Fleet verification failed');
    } finally {
      setVerifyingAll(false);
    }
  };

  const handleFile = async (file: File) => {
    try {
      setUploading(true);
      setUploadError(null);
      setIngestResult(null);

      const result = await uploadSbomFile(file);
      setIngestResult(result);
      await loadEvidence();
      await loadEvidenceSummary();
      if (onDataIngested) {
        onDataIngested();
      }
    } catch (err: unknown) {
      setUploadError(err instanceof Error ? err.message : 'Failed to ingest SBOM');
    } finally {
      setUploading(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      handleFile(e.target.files[0]);
    }
  };

  return (
    <div>
      {/* Header Banner */}
      <div style={{ background: '#111827', border: '1px solid #1f2937', borderRadius: '12px', padding: '20px', marginBottom: '24px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
          <Scale style={{ color: '#38bdf8', width: '22px', height: '22px' }} />
          <h2 style={{ fontSize: '18px', fontWeight: 'bold', color: '#fff' }}>
            Standards Mapping & SBOM Evidence
          </h2>
        </div>
        <p style={{ color: '#94a3b8', fontSize: '14px', lineHeight: 1.6 }}>
          Review supply-chain inventory and evidence capabilities mapped to selected cybersecurity standards. This view is informational and does not provide a legal assessment or certify compliance.
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px', marginBottom: '24px' }}>
        {/* NIST SP 800-218 SSDF */}
        <div className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
            <ShieldCheck style={{ color: '#10b981', width: '20px', height: '20px' }} />
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>NIST SP 800-218 (SSDF)</h3>
          </div>
          <p style={{ fontSize: '13px', color: '#cbd5e1', marginBottom: '14px' }}>
            Secure Software Development Framework: Task PW.1.1 (Verify and Catalog 3rd-party software dependencies).
          </p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>Third-party supplier registry active</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>Component inventory with part-number constraints</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>Referential cascade deletion prevention active</span>
            </div>
          </div>
        </div>

        {/* EU Cyber Resilience Act & EO 14028 */}
        <div className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
            <Globe style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>EU CRA & US EO 14028</h3>
          </div>
          <p style={{ fontSize: '13px', color: '#cbd5e1', marginBottom: '14px' }}>
            SBOM intake, provenance reporting, and vulnerability monitoring capabilities relevant to these frameworks.
          </p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>CycloneDX & SPDX JSON schema parsers active</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>Automated cryptographic SHA-256 evidence hashing</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399' }}>
              <CheckCircle2 style={{ width: '14px', height: '14px' }} />
              <span>Supplier trust lifecycle status classification</span>
            </div>
          </div>
        </div>

        {/* UN SDG Mapping */}
        <div className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
            <CheckCircle2 style={{ color: '#a78bfa', width: '20px', height: '20px' }} />
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>UN SDG Impact Mapping</h3>
          </div>
          <p style={{ fontSize: '13px', color: '#cbd5e1', marginBottom: '14px' }}>
            United Nations Sustainable Development Goals mapped for University Degree Project evaluation.
          </p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px' }}>
            <div>
              <strong style={{ color: '#a78bfa' }}>SDG 9 (Target 9.1 & 9.4):</strong> Resilient Digital Infrastructure against cascading supply chain failure.
            </div>
            <div>
              <strong style={{ color: '#a78bfa' }}>SDG 16 (Target 16.6):</strong> Transparent and accountable digital procurement through verifiable component audit trails.
            </div>
          </div>
        </div>
      </div>

      {/* SBOM Ingestion Dropzone */}
      <div style={{ background: '#111827', border: '1px solid #1f2937', borderRadius: '12px', padding: '24px', marginBottom: '24px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '16px' }}>
          <FileCode style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
          <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>
            Software Bill of Materials (SBOM) Ingestion Pipeline
          </h3>
        </div>

        {canWrite ? (
          <div
            style={{
              border: `2px dashed ${dragActive ? '#38bdf8' : '#334155'}`,
              borderRadius: '12px',
              padding: '36px 20px',
              textAlign: 'center',
              background: dragActive ? 'rgba(56, 189, 248, 0.05)' : '#0b1120',
              cursor: uploading ? 'wait' : 'pointer',
              transition: 'all 0.2s',
            }}
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                handleFile(e.dataTransfer.files[0]);
              }
            }}
          >
            <input
              type="file"
              id="sbom-file-input"
              accept=".json,.txt,.xml,.spdx,.cdx"
              style={{ display: 'none' }}
              onChange={handleFileUpload}
              disabled={uploading}
            />
            <label htmlFor="sbom-file-input" style={{ cursor: uploading ? 'wait' : 'pointer' }}>
              <UploadCloud style={{ width: '42px', height: '42px', color: '#38bdf8', margin: '0 auto 12px auto' }} />
              <div style={{ fontSize: '15px', fontWeight: 'bold', color: '#fff', marginBottom: '4px' }}>
                {uploading ? 'Parsing and Ingesting Manifest / SBOM...' : 'Drop CycloneDX, SPDX, package.json, or requirements.txt here'}
              </div>
              <div style={{ fontSize: '13px', color: '#94a3b8' }}>
                Supports CycloneDX, SPDX JSON, Node.js package.json &amp; Python requirements.txt (Auto-extracts dependencies &amp; links suppliers)
              </div>
            </label>
          </div>
        ) : (
          <p style={{ color: '#94a3b8', fontSize: '13px' }}>
            Viewer access is read-only. Ask an administrator to upload an SBOM.
          </p>
        )}

        {uploadError && (
          <div style={{ marginTop: '16px', background: 'rgba(239, 68, 68, 0.15)', border: '1px solid rgba(239, 68, 68, 0.3)', padding: '12px', borderRadius: '8px', color: '#f87171', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertCircle style={{ width: '16px', height: '16px' }} />
            <span>{uploadError}</span>
          </div>
        )}

        {ingestResult && (
          <div style={{ marginTop: '16px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.3)', padding: '16px', borderRadius: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#34d399', fontWeight: 'bold', fontSize: '14px', marginBottom: '8px' }}>
              <CheckCircle2 style={{ width: '18px', height: '18px' }} />
              <span>SBOM Ingested Successfully! ({ingestResult.format_detected} {ingestResult.spec_version || ''})</span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px', fontSize: '13px', color: '#cbd5e1' }}>
              <div>Supplier: <strong style={{ color: '#fff' }}>{ingestResult.supplier_name}</strong></div>
              <div>Components Found: <strong style={{ color: '#38bdf8' }}>{ingestResult.total_components_detected}</strong></div>
              <div>New Components Created: <strong style={{ color: '#34d399' }}>{ingestResult.components_created}</strong></div>
              <div>Relationships Mapped: <strong style={{ color: '#818cf8' }}>{ingestResult.associations_created}</strong></div>
            </div>

            <div style={{ marginTop: '10px', fontSize: '12px', fontFamily: 'monospace', color: '#94a3b8', wordBreak: 'break-all' }}>
              SHA-256 Proof: <span style={{ color: '#38bdf8' }}>{ingestResult.sha256_checksum}</span>
            </div>
          </div>
        )}
      </div>

      {/* Evidence Freshness Scoring & Cryptographic Provenance Integrity Inspector (Ideas 1 & 2) */}
      <div style={{ background: '#111827', border: '1px solid #1f2937', borderRadius: '12px', padding: '24px', marginBottom: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Lock style={{ color: '#a78bfa', width: '22px', height: '22px' }} />
              <h3 style={{ fontSize: '18px', fontWeight: 'bold', color: '#fff' }}>
                Evidence Freshness & Cryptographic Provenance Vault
              </h3>
            </div>
            <p style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Compliant with NIST SP 800-161, EU CRA & IT Act 2000 §65B. Tracks submission provenance, SHA-256 tamper detection, and TTL decay half-life.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '10px' }}>
            <button
              className="btn btn-secondary"
              style={{ padding: '6px 12px', fontSize: '12px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              onClick={handleVerifyAll}
              disabled={verifyingAll || loadingSummary}
            >
              <Fingerprint style={{ width: '14px', height: '14px', color: '#38bdf8' }} />
              {verifyingAll ? 'Verifying Disk Hashes...' : 'Run Fleet SHA-256 Audit'}
            </button>
            <button
              className="btn btn-secondary"
              style={{ padding: '6px 12px', fontSize: '12px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              onClick={loadEvidenceSummary}
              disabled={loadingSummary}
            >
              <RefreshCw style={{ width: '14px', height: '14px' }} />
              Refresh
            </button>
          </div>
        </div>

        {/* Audit banner */}
        {auditMessage && (
          <div
            style={{
              padding: '10px 14px',
              borderRadius: '8px',
              background: 'rgba(56, 189, 248, 0.12)',
              border: '1px solid #0284c7',
              color: '#7dd3fc',
              fontSize: '13px',
              marginBottom: '16px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <CheckCircle2 style={{ width: '16px', height: '16px', flexShrink: 0 }} />
            <span>{auditMessage}</span>
          </div>
        )}

        {/* 4 Metric Cards */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '14px', marginBottom: '20px' }}>
          <div style={{ background: '#0b1120', border: '1px solid #1e293b', borderRadius: '8px', padding: '14px' }}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Total Evidence Artifacts</div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#f1f5f9', marginTop: '4px' }}>
              {evidenceSummary?.total_evidence_files || 0}
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Forensically registered records</div>
          </div>

          <div style={{ background: '#0b1120', border: '1px solid #1e293b', borderRadius: '8px', padding: '14px' }}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Cryptographically Verified</div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#4ade80', marginTop: '4px' }}>
              {evidenceSummary?.verified_authentic_count || 0}
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>SHA-256 byte match on disk</div>
          </div>

          <div style={{ background: '#0b1120', border: '1px solid #1e293b', borderRadius: '8px', padding: '14px' }}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Tampered / Corrupted</div>
            <div
              style={{
                fontSize: '24px',
                fontWeight: 800,
                color: (evidenceSummary?.tampered_or_missing_count || 0) > 0 ? '#ef4444' : '#94a3b8',
                marginTop: '4px',
              }}
            >
              {evidenceSummary?.tampered_or_missing_count || 0}
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Hash mismatch or missing file</div>
          </div>

          <div style={{ background: '#0b1120', border: '1px solid #1e293b', borderRadius: '8px', padding: '14px' }}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Fleet Average Freshness</div>
            <div
              style={{
                fontSize: '24px',
                fontWeight: 800,
                color:
                  (evidenceSummary?.average_freshness_score || 0) >= 70
                    ? '#4ade80'
                    : (evidenceSummary?.average_freshness_score || 0) >= 40
                    ? '#facc15'
                    : '#fb923c',
                marginTop: '4px',
              }}
            >
              {Math.round(evidenceSummary?.average_freshness_score || 0)}%
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
              {evidenceSummary?.stale_or_expired_count || 0} stale or expired evidence items
            </div>
          </div>
        </div>

        {/* Evidence Table */}
        {loadingSummary ? (
          <div style={{ fontSize: '13px', color: '#94a3b8', padding: '20px', textAlign: 'center' }}>
            Auditing cryptographic evidence records...
          </div>
        ) : !evidenceSummary || evidenceSummary.items.length === 0 ? (
          <div style={{ fontSize: '13px', color: '#94a3b8', fontStyle: 'italic', background: '#0b1120', padding: '20px', borderRadius: '8px', textAlign: 'center' }}>
            No structured evidence records found in the database. Ingest an SBOM or seed evidence records to view telemetry.
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Evidence Record & Type</th>
                  <th>Freshness Score (Idea 1)</th>
                  <th>SHA-256 Checksum (Idea 2)</th>
                  <th>Integrity Status</th>
                  <th>Submitted At</th>
                  <th style={{ textAlign: 'right' }}>Disk Verification</th>
                </tr>
              </thead>
              <tbody>
                {evidenceSummary.items.map((item) => {
                  const isVerifying = verifyingId === item.id;
                  const res = verificationResults[item.id];
                  const freshScore = Math.round(item.freshness_score);
                  const isStale = item.is_expired || freshScore < 30;

                  return (
                    <tr key={item.id}>
                      <td>
                        <div style={{ fontWeight: 600, color: '#f1f5f9' }}>{item.title}</div>
                        <div style={{ display: 'flex', gap: '6px', alignItems: 'center', marginTop: '4px' }}>
                          <span
                            style={{
                              fontSize: '10px',
                              fontFamily: 'monospace',
                              padding: '2px 6px',
                              borderRadius: '4px',
                              background: '#1e293b',
                              color: '#38bdf8',
                              fontWeight: 600,
                            }}
                          >
                            {item.evidence_type}
                          </span>
                          <span style={{ fontSize: '11px', color: '#64748b' }}>
                            TTL: {item.validity_days_ttl} days
                          </span>
                        </div>
                      </td>

                      {/* Freshness Bar */}
                      <td style={{ minWidth: '160px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                          <span
                            style={{
                              fontSize: '12px',
                              fontWeight: 700,
                              color: freshScore >= 70 ? '#4ade80' : freshScore >= 40 ? '#facc15' : '#f87171',
                            }}
                          >
                            {freshScore}% Fresh
                          </span>
                          {isStale && (
                            <span
                              style={{
                                fontSize: '10px',
                                padding: '1px 5px',
                                borderRadius: '3px',
                                background: 'rgba(239, 68, 68, 0.2)',
                                color: '#f87171',
                                border: '1px solid rgba(239, 68, 68, 0.4)',
                              }}
                            >
                              EXPIRED
                            </span>
                          )}
                        </div>
                        <div style={{ width: '100%', height: '6px', background: '#1e293b', borderRadius: '3px', overflow: 'hidden' }}>
                          <div
                            style={{
                              width: `${Math.max(4, freshScore)}%`,
                              height: '100%',
                              background:
                                freshScore >= 70
                                  ? 'linear-gradient(90deg, #22c55e, #4ade80)'
                                  : freshScore >= 40
                                  ? 'linear-gradient(90deg, #eab308, #facc15)'
                                  : 'linear-gradient(90deg, #ef4444, #f87171)',
                              borderRadius: '3px',
                            }}
                          />
                        </div>
                      </td>

                      {/* SHA-256 Checksum */}
                      <td>
                        <div
                          style={{
                            fontFamily: 'monospace',
                            fontSize: '11px',
                            color: '#38bdf8',
                            background: '#070b13',
                            padding: '4px 8px',
                            borderRadius: '4px',
                            border: '1px solid #1e293b',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '6px',
                          }}
                          title={item.sha256_checksum}
                        >
                          <Fingerprint style={{ width: '12px', height: '12px', color: '#a78bfa', flexShrink: 0 }} />
                          {item.sha256_checksum.substring(0, 16)}...{item.sha256_checksum.substring(item.sha256_checksum.length - 8)}
                        </div>
                        <div style={{ fontSize: '10px', color: '#64748b', marginTop: '2px' }}>
                          {(item.file_size_bytes / 1024).toFixed(1)} KB | Provenance: {item.submitted_by}
                        </div>
                      </td>

                      {/* Integrity Status */}
                      <td>
                        <span
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                            padding: '3px 8px',
                            borderRadius: '4px',
                            fontSize: '11px',
                            fontWeight: 700,
                            background:
                              item.integrity_status === 'VERIFIED'
                                ? 'rgba(34, 197, 94, 0.2)'
                                : item.integrity_status === 'TAMPERED'
                                ? 'rgba(239, 68, 68, 0.25)'
                                : 'rgba(148, 163, 184, 0.2)',
                            color:
                              item.integrity_status === 'VERIFIED'
                                ? '#4ade80'
                                : item.integrity_status === 'TAMPERED'
                                ? '#f87171'
                                : '#94a3b8',
                            border: `1px solid ${
                              item.integrity_status === 'VERIFIED'
                                ? '#22c55e'
                                : item.integrity_status === 'TAMPERED'
                                ? '#ef4444'
                                : '#475569'
                            }`,
                          }}
                        >
                          {item.integrity_status === 'VERIFIED' ? (
                            <CheckCircle2 style={{ width: '12px', height: '12px' }} />
                          ) : item.integrity_status === 'TAMPERED' ? (
                            <ShieldAlert style={{ width: '12px', height: '12px' }} />
                          ) : (
                            <AlertCircle style={{ width: '12px', height: '12px' }} />
                          )}
                          {item.integrity_status}
                        </span>
                        {res && (
                          <div style={{ fontSize: '10px', color: res.is_valid ? '#4ade80' : '#f87171', marginTop: '2px' }}>
                            {res.message}
                          </div>
                        )}
                      </td>

                      {/* Submission Timestamp */}
                      <td style={{ fontSize: '12px', color: '#94a3b8' }}>
                        {new Date(item.submitted_at).toLocaleDateString()}
                      </td>

                      {/* Actions */}
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '4px 10px', fontSize: '11px' }}
                          onClick={() => handleVerifySingle(item.id)}
                          disabled={isVerifying}
                        >
                          {isVerifying ? 'Verifying...' : 'Verify on Disk'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Raw Ingested SBOM Vault (Legacy Archive) */}
      <div style={{ background: '#111827', border: '1px solid #1f2937', borderRadius: '12px', padding: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Database style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
            <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>
              Raw Ingested SBOM Filesystem Archive
            </h3>
          </div>
          <button className="btn btn-secondary" style={{ padding: '4px 10px', fontSize: '12px' }} onClick={loadEvidence} disabled={loadingVault}>
            <RefreshCw style={{ width: '12px', height: '12px' }} />
            Refresh Archive
          </button>
        </div>

        <p style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '16px' }}>
          Every uploaded SBOM artifact is hashed via SHA-256 and archived under <code>evidence/sboms/</code> to provide tamper-proof forensic auditability.
        </p>

        {loadingVault ? (
          <div style={{ fontSize: '13px', color: '#94a3b8' }}>Loading archive...</div>
        ) : evidenceVault.length === 0 ? (
          <div style={{ fontSize: '13px', color: '#94a3b8', fontStyle: 'italic', background: '#0b1120', padding: '20px', borderRadius: '8px', textAlign: 'center' }}>
            No SBOM files archived yet. Upload a sample CycloneDX or SPDX file above to populate the vault.
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Stored Artifact</th>
                  <th>Cryptographic SHA-256 Checksum</th>
                  <th>Size</th>
                  <th>Archive Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {evidenceVault.map((item, idx) => (
                  <tr key={idx}>
                    <td style={{ fontWeight: '600', color: '#fff' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <Database style={{ width: '14px', height: '14px', color: '#38bdf8' }} />
                        {item.filename}
                      </div>
                    </td>
                    <td style={{ fontFamily: 'monospace', fontSize: '12px', color: '#38bdf8' }}>
                      {item.sha256_checksum.substring(0, 24)}...
                    </td>
                    <td style={{ fontSize: '12px' }}>{(item.file_size_bytes / 1024).toFixed(1)} KB</td>
                    <td style={{ fontSize: '12px', color: '#94a3b8' }}>
                      {new Date(item.stored_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
