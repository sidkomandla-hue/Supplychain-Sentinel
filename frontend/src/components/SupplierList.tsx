import React, { useEffect, useState } from 'react';
import { Plus, Search, Trash2, ExternalLink, Link2, ChevronDown, ChevronUp, AlertCircle, Award, Cpu, Pencil, ShieldAlert, ShieldCheck, AlertTriangle, Clock, History, Sparkles, RefreshCw } from 'lucide-react';
import { Supplier, SupplierStatus, SupplierComponentAssociation, SupplierRiskAssessment, SupplierDualRiskResponse } from '../types';
import { fetchSupplierComponents, unlinkSupplierComponent, fetchSupplierRisk, fetchSupplierDualRisk, reevaluateSupplierDualRisk } from '../services/api';

interface SupplierListProps {
  suppliers: Supplier[];
  search: string;
  onSearchChange: (val: string) => void;
  statusFilter: SupplierStatus | 'all';
  onStatusFilterChange: (val: SupplierStatus | 'all') => void;
  onOpenAddModal: () => void;
  onEditSupplier: (supplier: Supplier) => void;
  onOpenLinkModal: (supplierId: string) => void;
  onDeleteSupplier: (id: string) => Promise<void>;
  onRefresh: () => void;
  canWrite: boolean;
}

export const SupplierList: React.FC<SupplierListProps> = ({
  suppliers,
  search,
  onSearchChange,
  statusFilter,
  onStatusFilterChange,
  onOpenAddModal,
  onEditSupplier,
  onOpenLinkModal,
  onDeleteSupplier,
  onRefresh,
  canWrite,
}) => {
  const [expandedSupplierId, setExpandedSupplierId] = useState<string | null>(null);
  const [activeSupplierTab, setActiveSupplierTab] = useState<Record<string, 'components' | 'trust'>>({});
  const [expandedComponents, setExpandedComponents] = useState<SupplierComponentAssociation[]>([]);
  const [loadingComponents, setLoadingComponents] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // Supplier Trust states
  const [supplierRisks, setSupplierRisks] = useState<Record<string, SupplierRiskAssessment>>({});
  const [supplierDualRisks, setSupplierDualRisks] = useState<Record<string, SupplierDualRiskResponse>>({});
  const [loadingRiskIds, setLoadingRiskIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setSupplierRisks({});
    setSupplierDualRisks({});
  }, [suppliers]);

  const toggleExpand = async (supplierId: string, tab: 'components' | 'trust' = 'components') => {
    setActiveSupplierTab((prev) => ({ ...prev, [supplierId]: tab }));

    if (expandedSupplierId === supplierId && activeSupplierTab[supplierId] === tab) {
      setExpandedSupplierId(null);
      setExpandedComponents([]);
      return;
    }

    setExpandedSupplierId(supplierId);

    if (tab === 'components') {
      try {
        setLoadingComponents(true);
        const res = await fetchSupplierComponents(supplierId);
        setExpandedComponents(res);
      } catch {
        setExpandedComponents([]);
      } finally {
        setLoadingComponents(false);
      }
    } else if (tab === 'trust' && (!supplierRisks[supplierId] || !supplierDualRisks[supplierId])) {
      handleLoadRisk(supplierId);
    }
  };

  const handleLoadRisk = async (supplierId: string) => {
    try {
      setLoadingRiskIds((prev) => ({ ...prev, [supplierId]: true }));
      const [dualRes, legacyRes] = await Promise.allSettled([
        fetchSupplierDualRisk(supplierId),
        fetchSupplierRisk(supplierId),
      ]);
      if (dualRes.status === 'fulfilled') {
        setSupplierDualRisks((prev) => ({ ...prev, [supplierId]: dualRes.value }));
      }
      if (legacyRes.status === 'fulfilled') {
        setSupplierRisks((prev) => ({ ...prev, [supplierId]: legacyRes.value }));
      }
    } catch (err: unknown) {
      console.error('Failed to evaluate supplier trust metrics:', err);
    } finally {
      setLoadingRiskIds((prev) => ({ ...prev, [supplierId]: false }));
    }
  };

  const handleReevaluate = async (supplierId: string) => {
    try {
      setLoadingRiskIds((prev) => ({ ...prev, [supplierId]: true }));
      await reevaluateSupplierDualRisk(supplierId, 'MANUAL_AUDIT_TRIGGER');
      const updatedDual = await fetchSupplierDualRisk(supplierId);
      setSupplierDualRisks((prev) => ({ ...prev, [supplierId]: updatedDual }));
    } catch (err: unknown) {
      console.error('Failed to re-evaluate dual risk:', err);
      alert(err instanceof Error ? err.message : 'Failed to re-evaluate dual risk');
    } finally {
      setLoadingRiskIds((prev) => ({ ...prev, [supplierId]: false }));
    }
  };

  const handleUnlink = async (supplierId: string, componentId: string) => {
    try {
      await unlinkSupplierComponent(supplierId, componentId);
      const res = await fetchSupplierComponents(supplierId);
      setExpandedComponents(res);
      onRefresh();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Failed to unlink component');
    }
  };

  const handleDelete = async (id: string, name: string) => {
    if (
      !confirm(
        `Delete supplier "${name}"?\n\nAny components supplied exclusively by this vendor (and their CVEs) will also be removed, while components shared with other suppliers will be kept.`
      )
    )
      return;
    try {
      setDeleteError(null);
      await onDeleteSupplier(id);
    } catch (err: unknown) {
      setDeleteError(err instanceof Error ? err.message : 'Failed to delete supplier');
    }
  };

  return (
    <div>
      <div className="action-bar">
        <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', alignItems: 'center' }}>
          <div style={{ position: 'relative' }}>
            <input
              type="text"
              className="search-input"
              placeholder="Search by code or company name..."
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
            />
            <Search style={{ position: 'absolute', right: '10px', top: '9px', width: '16px', height: '16px', color: '#94a3b8' }} />
          </div>

          <select
            className="filter-select"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value as SupplierStatus | 'all')}
          >
            <option value="all">All Statuses</option>
            <option value="active">Active</option>
            <option value="under_review">Under Review</option>
            <option value="inactive">Inactive</option>
          </select>
        </div>

        {canWrite && (
          <button className="btn" onClick={onOpenAddModal}>
            <Plus style={{ width: '16px', height: '16px' }} />
            Register Supplier
          </button>
        )}
      </div>

      {deleteError && (
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', background: 'rgba(239, 68, 68, 0.15)', border: '1px solid rgba(239, 68, 68, 0.3)', color: '#f87171', padding: '12px', borderRadius: '8px', marginBottom: '16px', fontSize: '13px' }}>
          <AlertCircle style={{ width: '18px', height: '18px', flexShrink: 0 }} />
          <span>{deleteError}</span>
        </div>
      )}

      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Supplier Code</th>
              <th>Legal Company Name</th>
              <th>Country</th>
              <th>Status</th>
              <th>Trust Score</th>
              <th>Contact / Website</th>
              <th style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {suppliers.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', padding: '36px', color: '#94a3b8' }}>
                  No suppliers found matching your query.
                </td>
              </tr>
            ) : (
              suppliers.map((s) => {
                const isExpanded = expandedSupplierId === s.id;
                const currentTab = activeSupplierTab[s.id] || 'components';
                const risk = supplierRisks[s.id];
                const isLoadingRisk = !!loadingRiskIds[s.id];

                return (
                  <React.Fragment key={s.id}>
                    <tr>
                      <td style={{ fontFamily: 'monospace', fontWeight: 'bold', color: '#38bdf8' }}>
                        {s.supplier_code}
                      </td>
                      <td style={{ fontWeight: '600' }}>
                        {s.legal_name}
                        {s.description && (
                          <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '2px' }}>
                            {s.description}
                          </div>
                        )}
                      </td>
                      <td>{s.country || '—'}</td>
                      <td>
                        <span className={`status-badge ${s.status}`}>
                          {s.status.replace('_', ' ')}
                        </span>
                      </td>
                      <td>
                        {supplierDualRisks[s.id]?.current_assessment ? (
                          (() => {
                            const dual = supplierDualRisks[s.id].current_assessment;
                            const isAssurance = dual.quadrant === 'VERIFIED_ASSURANCE';
                            const isThreat = dual.quadrant === 'VERIFIED_THREAT';
                            const isBlindSpot = dual.quadrant === 'DECEPTIVE_BLIND_SPOT';
                            return (
                              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                                <span
                                  style={{
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '5px',
                                    padding: '3px 8px',
                                    borderRadius: '4px',
                                    fontSize: '11px',
                                    fontWeight: 700,
                                    background: isAssurance
                                      ? 'rgba(34, 197, 94, 0.2)'
                                      : isThreat
                                      ? 'rgba(239, 68, 68, 0.2)'
                                      : isBlindSpot
                                      ? 'rgba(249, 115, 22, 0.25)'
                                      : 'rgba(234, 179, 8, 0.2)',
                                    color: isAssurance
                                      ? '#4ade80'
                                      : isThreat
                                      ? '#f87171'
                                      : isBlindSpot
                                      ? '#fb923c'
                                      : '#facc15',
                                    border: `1px solid ${
                                      isAssurance
                                        ? '#22c55e'
                                        : isThreat
                                        ? '#ef4444'
                                        : isBlindSpot
                                        ? '#f97316'
                                        : '#eab308'
                                    }`,
                                  }}
                                >
                                  {isAssurance && <ShieldCheck style={{ width: '12px', height: '12px' }} />}
                                  {isThreat && <ShieldAlert style={{ width: '12px', height: '12px' }} />}
                                  {isBlindSpot && <AlertTriangle style={{ width: '12px', height: '12px' }} />}
                                  {!isAssurance && !isThreat && !isBlindSpot && <AlertCircle style={{ width: '12px', height: '12px' }} />}
                                  {dual.quadrant_label}
                                </span>
                                <span style={{ fontSize: '11px', color: '#94a3b8' }}>
                                  Risk: <strong style={{ color: dual.security_risk_score > 60 ? '#f87171' : '#4ade80' }}>{dual.security_risk_score}</strong> | Conf: <strong style={{ color: dual.evidence_confidence_score >= 60 ? '#38bdf8' : '#fb923c' }}>{dual.evidence_confidence_score}</strong>
                                </span>
                              </div>
                            );
                          })()
                        ) : risk ? (
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '6px',
                              padding: '3px 8px',
                              borderRadius: '4px',
                              fontSize: '12px',
                              fontWeight: 700,
                              background:
                                risk.trust_grade === 'A'
                                  ? 'rgba(34, 197, 94, 0.2)'
                                  : risk.trust_grade === 'B'
                                  ? 'rgba(56, 189, 248, 0.2)'
                                  : risk.trust_grade === 'C'
                                  ? 'rgba(234, 179, 8, 0.2)'
                                  : 'rgba(239, 68, 68, 0.2)',
                              color:
                                risk.trust_grade === 'A'
                                  ? '#4ade80'
                                  : risk.trust_grade === 'B'
                                  ? '#38bdf8'
                                  : risk.trust_grade === 'C'
                                  ? '#facc15'
                                  : '#f87171',
                              border: `1px solid ${
                                risk.trust_grade === 'A'
                                  ? '#22c55e'
                                  : risk.trust_grade === 'B'
                                  ? '#0284c7'
                                  : risk.trust_grade === 'C'
                                  ? '#eab308'
                                  : '#ef4444'
                              }`,
                            }}
                          >
                            <Award style={{ width: '13px', height: '13px' }} />
                            Grade {risk.trust_grade} ({risk.trust_score}%)
                          </span>
                        ) : (
                          <span style={{ fontSize: '12px', color: '#64748b', fontStyle: 'italic' }}>
                            Unassessed
                          </span>
                        )}
                      </td>
                      <td style={{ fontSize: '12px' }}>
                        {s.contact_email && <div>{s.contact_email}</div>}
                        {s.website && (
                          <a
                            href={s.website}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{ color: '#38bdf8', textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '4px', marginTop: '2px' }}
                          >
                            Visit Domain <ExternalLink style={{ width: '11px', height: '11px' }} />
                          </a>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
                          <button
                            className="btn btn-secondary"
                            onClick={() => toggleExpand(s.id, 'trust')}
                            style={{
                              padding: '6px 10px',
                              fontSize: '12px',
                              background: risk ? 'rgba(56, 189, 248, 0.15)' : undefined,
                            }}
                            title="Audit Trust Score"
                            disabled={isLoadingRisk}
                          >
                            {isLoadingRisk ? (
                              'Evaluating...'
                            ) : (
                              <>
                                <Award style={{ width: '14px', height: '14px', color: '#38bdf8' }} />
                                TrustVerify
                              </>
                            )}
                          </button>
                          <button
                            className="btn btn-secondary"
                            onClick={() => toggleExpand(s.id, 'components')}
                            style={{ padding: '6px 10px', fontSize: '12px' }}
                            title="View supplied components"
                          >
                            {isExpanded && currentTab === 'components' ? (
                              <ChevronUp style={{ width: '14px', height: '14px' }} />
                            ) : (
                              <ChevronDown style={{ width: '14px', height: '14px' }} />
                            )}
                            Components
                          </button>
                          {canWrite && (
                            <>
                              <button
                                className="btn btn-secondary"
                                onClick={() => onEditSupplier(s)}
                                style={{ padding: '6px 10px', fontSize: '12px' }}
                                title="Edit supplier"
                              >
                                <Pencil style={{ width: '14px', height: '14px' }} />
                              </button>
                              <button
                                className="btn btn-secondary"
                                onClick={() => onOpenLinkModal(s.id)}
                                style={{ padding: '6px 10px', fontSize: '12px' }}
                                title="Link a component"
                              >
                                <Link2 style={{ width: '14px', height: '14px' }} />
                              </button>
                              <button
                                className="btn btn-danger"
                                onClick={() => handleDelete(s.id, s.legal_name)}
                                style={{ padding: '6px 10px', fontSize: '12px' }}
                                title="Delete supplier"
                              >
                                <Trash2 style={{ width: '14px', height: '14px' }} />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>

                    {/* Expandable detail row */}
                    {isExpanded && (
                      <tr>
                        <td colSpan={7} style={{ background: '#0b1120', padding: '16px 24px', borderBottom: '1px solid #334155' }}>
                          {/* Sub-tabs header */}
                          <div style={{ display: 'flex', gap: '12px', borderBottom: '1px solid #1e293b', paddingBottom: '10px', marginBottom: '14px' }}>
                            <button
                              onClick={() => toggleExpand(s.id, 'trust')}
                              style={{
                                background: currentTab === 'trust' ? '#1e293b' : 'transparent',
                                border: currentTab === 'trust' ? '1px solid #38bdf8' : '1px solid transparent',
                                color: currentTab === 'trust' ? '#38bdf8' : '#94a3b8',
                                padding: '6px 12px',
                                borderRadius: '6px',
                                cursor: 'pointer',
                                fontSize: '13px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                              }}
                            >
                              <Award style={{ width: '14px', height: '14px' }} />
                              Trust Score & Audit {risk ? `(Grade ${risk.trust_grade})` : ''}
                            </button>
                            <button
                              onClick={() => toggleExpand(s.id, 'components')}
                              style={{
                                background: currentTab === 'components' ? '#1e293b' : 'transparent',
                                border: currentTab === 'components' ? '1px solid #38bdf8' : '1px solid transparent',
                                color: currentTab === 'components' ? '#38bdf8' : '#94a3b8',
                                padding: '6px 12px',
                                borderRadius: '6px',
                                cursor: 'pointer',
                                fontSize: '13px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                              }}
                            >
                              <Cpu style={{ width: '14px', height: '14px' }} />
                              Supplied Components
                            </button>
                          </div>

                          {/* Tab Content: Trust Score */}
                          {currentTab === 'trust' && (
                            <div>
                              {(() => {
                                const dualRes = supplierDualRisks[s.id];
                                const dual = dualRes?.current_assessment;

                                return (
                                  <div>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px', flexWrap: 'wrap', gap: '8px' }}>
                                      <div>
                                        <div style={{ fontSize: '15px', fontWeight: 700, color: '#f1f5f9', display: 'flex', alignItems: 'center', gap: '8px' }}>
                                          <Award style={{ width: '18px', height: '18px', color: '#38bdf8' }} />
                                          Dynamic Dual-Risk & Confidence Assessment — {s.legal_name}
                                        </div>
                                        <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '2px' }}>
                                          NIST SP 800-161 & TrustVerify Decoupled Risk Architecture
                                        </div>
                                      </div>
                                      <button
                                        className="btn btn-secondary"
                                        onClick={() => handleReevaluate(s.id)}
                                        disabled={isLoadingRisk}
                                        style={{ padding: '6px 14px', fontSize: '12px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                                      >
                                        <RefreshCw style={{ width: '13px', height: '13px', animation: isLoadingRisk ? 'spin 1s linear infinite' : undefined }} />
                                        {isLoadingRisk ? 'Re-evaluating Metrics...' : 'Re-calculate Dual Risk Score'}
                                      </button>
                                    </div>

                                    {/* Cardinal Rule Banner */}
                                    <div
                                      style={{
                                        background: 'rgba(30, 41, 59, 0.7)',
                                        border: '1px solid #334155',
                                        borderRadius: '8px',
                                        padding: '10px 14px',
                                        marginBottom: '16px',
                                        fontSize: '12px',
                                        color: '#cbd5e1',
                                        display: 'flex',
                                        alignItems: 'center',
                                        gap: '10px',
                                      }}
                                    >
                                      <Sparkles style={{ width: '16px', height: '16px', color: '#38bdf8', flexShrink: 0 }} />
                                      <span>
                                        <strong>Cardinal Orthogonality Rule:</strong> Threat Risk and Evidence Confidence are evaluated on independent axes. Poor, unverified, or stale evidence <em>never</em> reduces calculated security risk.
                                      </span>
                                    </div>

                                    {dual ? (
                                      <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                                        {/* 4 Metric Cards */}
                                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px' }}>
                                          {/* Card 1: Threat Risk */}
                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '14px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                              <span>Security Threat Risk</span>
                                              <ShieldAlert style={{ width: '14px', height: '14px', color: dual.security_risk_score > 60 ? '#f87171' : '#4ade80' }} />
                                            </div>
                                            <div
                                              style={{
                                                fontSize: '26px',
                                                fontWeight: 800,
                                                color: dual.security_risk_score > 60 ? '#f87171' : dual.security_risk_score > 30 ? '#facc15' : '#4ade80',
                                                marginTop: '4px',
                                              }}
                                            >
                                              {dual.security_risk_score} <span style={{ fontSize: '14px', fontWeight: 500, color: '#64748b' }}>/ 100</span>
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                                              Severity of confirmed vulnerabilities
                                            </div>
                                          </div>

                                          {/* Card 2: Evidence Confidence */}
                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '14px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                              <span>Evidence Confidence</span>
                                              <ShieldCheck style={{ width: '14px', height: '14px', color: dual.evidence_confidence_score >= 70 ? '#38bdf8' : '#fb923c' }} />
                                            </div>
                                            <div
                                              style={{
                                                fontSize: '26px',
                                                fontWeight: 800,
                                                color: dual.evidence_confidence_score >= 70 ? '#38bdf8' : dual.evidence_confidence_score >= 40 ? '#fb923c' : '#f87171',
                                                marginTop: '4px',
                                              }}
                                            >
                                              {dual.evidence_confidence_score} <span style={{ fontSize: '14px', fontWeight: 500, color: '#64748b' }}>/ 100</span>
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                                              Completeness & cryptographic proof
                                            </div>
                                          </div>

                                          {/* Card 3: Evidence Freshness */}
                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '14px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                              <span>Evidence Freshness</span>
                                              <Clock style={{ width: '14px', height: '14px', color: dual.evidence_freshness_score >= 70 ? '#4ade80' : '#fb923c' }} />
                                            </div>
                                            <div
                                              style={{
                                                fontSize: '26px',
                                                fontWeight: 800,
                                                color: dual.evidence_freshness_score >= 70 ? '#4ade80' : dual.evidence_freshness_score >= 40 ? '#facc15' : '#f87171',
                                                marginTop: '4px',
                                              }}
                                            >
                                              {Math.round(dual.evidence_freshness_score)}%
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                                              TTL linear decay ({dual.evidence_files_count} files, {dual.expired_evidence_count} expired)
                                            </div>
                                          </div>

                                          {/* Card 4: Quadrant */}
                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '14px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Matrix Quadrant</div>
                                            <div style={{ marginTop: '6px' }}>
                                              <span
                                                style={{
                                                  display: 'inline-flex',
                                                  alignItems: 'center',
                                                  gap: '6px',
                                                  padding: '4px 10px',
                                                  borderRadius: '6px',
                                                  fontSize: '12px',
                                                  fontWeight: 700,
                                                  background:
                                                    dual.quadrant === 'VERIFIED_ASSURANCE'
                                                      ? 'rgba(34, 197, 94, 0.2)'
                                                      : dual.quadrant === 'VERIFIED_THREAT'
                                                      ? 'rgba(239, 68, 68, 0.2)'
                                                      : dual.quadrant === 'DECEPTIVE_BLIND_SPOT'
                                                      ? 'rgba(249, 115, 22, 0.25)'
                                                      : 'rgba(234, 179, 8, 0.2)',
                                                  color:
                                                    dual.quadrant === 'VERIFIED_ASSURANCE'
                                                      ? '#4ade80'
                                                      : dual.quadrant === 'VERIFIED_THREAT'
                                                      ? '#f87171'
                                                      : dual.quadrant === 'DECEPTIVE_BLIND_SPOT'
                                                      ? '#fb923c'
                                                      : '#facc15',
                                                  border: `1px solid ${
                                                    dual.quadrant === 'VERIFIED_ASSURANCE'
                                                      ? '#22c55e'
                                                      : dual.quadrant === 'VERIFIED_THREAT'
                                                      ? '#ef4444'
                                                      : dual.quadrant === 'DECEPTIVE_BLIND_SPOT'
                                                      ? '#f97316'
                                                      : '#eab308'
                                                  }`,
                                                }}
                                              >
                                                {dual.quadrant === 'VERIFIED_ASSURANCE' && <ShieldCheck style={{ width: '13px', height: '13px' }} />}
                                                {dual.quadrant === 'VERIFIED_THREAT' && <ShieldAlert style={{ width: '13px', height: '13px' }} />}
                                                {dual.quadrant === 'DECEPTIVE_BLIND_SPOT' && <AlertTriangle style={{ width: '13px', height: '13px' }} />}
                                                {dual.quadrant === 'SUSPECTED_DANGER' && <AlertCircle style={{ width: '13px', height: '13px' }} />}
                                                {dual.quadrant_label}
                                              </span>
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                                              {dual.quadrant_description}
                                            </div>
                                          </div>
                                        </div>

                                        {/* Deceptive Blind Spot Special Warning */}
                                        {dual.quadrant === 'DECEPTIVE_BLIND_SPOT' && (
                                          <div
                                            style={{
                                              padding: '14px 18px',
                                              borderRadius: '8px',
                                              background: 'rgba(249, 115, 22, 0.12)',
                                              border: '1px solid #f97316',
                                              fontSize: '13px',
                                              color: '#fdba74',
                                              display: 'flex',
                                              alignItems: 'flex-start',
                                              gap: '10px',
                                              lineHeight: 1.5,
                                            }}
                                          >
                                            <AlertTriangle style={{ width: '20px', height: '20px', color: '#f97316', flexShrink: 0, marginTop: '2px' }} />
                                            <div>
                                              <strong style={{ color: '#fff' }}>CRITICAL DECEPTIVE BLIND SPOT DETECTED (False Sense of Security):</strong>
                                              <p style={{ marginTop: '4px', margin: 0 }}>
                                                This supplier shows low confirmed vulnerabilities solely because evidence is missing, expired, or unverified. <em>Absence of evidence is not evidence of absence.</em> Do NOT certify this vendor until fresh CycloneDX/SPDX SBOMs and security audits are ingested.
                                              </p>
                                            </div>
                                          </div>
                                        )}

                                        {/* Explainable Causal Telemetry & Action Guidance */}
                                        <div
                                          style={{
                                            padding: '14px 18px',
                                            borderRadius: '8px',
                                            background: '#0f172a',
                                            border: '1px solid #334155',
                                            fontSize: '13px',
                                            display: 'flex',
                                            flexDirection: 'column',
                                            gap: '8px',
                                          }}
                                        >
                                          <div>
                                            <strong style={{ color: '#38bdf8' }}>Explainable Causal Assessment (XAI): </strong>
                                            <span style={{ color: '#cbd5e1' }}>{dual.explanation_narrative}</span>
                                          </div>
                                          <div style={{ borderTop: '1px solid #1e293b', paddingTop: '8px', marginTop: '2px' }}>
                                            <strong style={{ color: '#facc15' }}>Prescribed Action: </strong>
                                            <span style={{ color: '#e2e8f0' }}>{dual.action_recommendation}</span>
                                          </div>
                                        </div>

                                        {/* Historical Audit Timeline (Idea 4) */}
                                        {dualRes?.timeline && dualRes.timeline.length > 0 && (
                                          <div style={{ marginTop: '8px' }}>
                                            <div style={{ fontSize: '13px', fontWeight: 700, color: '#f1f5f9', display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '10px' }}>
                                              <History style={{ width: '15px', height: '15px', color: '#38bdf8' }} />
                                              Chronological Audit Delta Timeline ({dualRes.timeline.length} Recorded Snapshots)
                                            </div>

                                            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                                              {dualRes.timeline.map((item, idx) => (
                                                <div
                                                  key={item.id || idx}
                                                  style={{
                                                    background: '#0b1120',
                                                    border: '1px solid #1e293b',
                                                    borderRadius: '6px',
                                                    padding: '10px 14px',
                                                    display: 'flex',
                                                    flexDirection: 'column',
                                                    gap: '6px',
                                                    fontSize: '12px',
                                                  }}
                                                >
                                                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '6px' }}>
                                                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                                      <span
                                                        style={{
                                                          fontFamily: 'monospace',
                                                          fontSize: '11px',
                                                          padding: '2px 6px',
                                                          borderRadius: '4px',
                                                          background: '#1e293b',
                                                          color: '#38bdf8',
                                                        }}
                                                      >
                                                        {item.trigger_event}
                                                      </span>
                                                      <span style={{ color: '#64748b' }}>
                                                        {new Date(item.recorded_at).toLocaleString()}
                                                      </span>
                                                    </div>
                                                    <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                                                      <span style={{ color: item.risk_score > 60 ? '#f87171' : '#4ade80' }}>
                                                        Risk: <strong>{item.risk_score}</strong>
                                                      </span>
                                                      <span style={{ color: item.confidence_score >= 60 ? '#38bdf8' : '#fb923c' }}>
                                                        Confidence: <strong>{item.confidence_score}</strong>
                                                      </span>
                                                      <span style={{ color: item.freshness_score >= 70 ? '#4ade80' : '#fb923c' }}>
                                                        Freshness: <strong>{Math.round(item.freshness_score)}%</strong>
                                                      </span>
                                                      <span
                                                        style={{
                                                          fontSize: '10px',
                                                          padding: '2px 6px',
                                                          borderRadius: '4px',
                                                          background: '#1e293b',
                                                          color: '#94a3b8',
                                                        }}
                                                      >
                                                        {item.quadrant}
                                                      </span>
                                                    </div>
                                                  </div>
                                                  <div style={{ color: '#94a3b8', lineHeight: 1.4, borderLeft: '2px solid #38bdf8', paddingLeft: '8px', marginTop: '2px' }}>
                                                    {item.explanation_narrative}
                                                  </div>
                                                </div>
                                              ))}
                                            </div>
                                          </div>
                                        )}
                                      </div>
                                    ) : risk ? (
                                      <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px' }}>
                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Trust Score Index</div>
                                            <div style={{ fontSize: '24px', fontWeight: 'bold', color: risk.trust_score >= 70 ? '#4ade80' : '#f87171', marginTop: '4px' }}>
                                              {risk.trust_score} / 100
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Letter Grade: {risk.trust_grade}</div>
                                          </div>

                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Supplied Items</div>
                                            <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#38bdf8', marginTop: '4px' }}>
                                              {risk.total_components_supplied}
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Total linked parts</div>
                                          </div>

                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Vulnerable Parts</div>
                                            <div style={{ fontSize: '24px', fontWeight: 'bold', color: risk.vulnerable_components_count > 0 ? '#fb923c' : '#34d399', marginTop: '4px' }}>
                                              {risk.vulnerable_components_count}
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Containing active CVEs</div>
                                          </div>

                                          <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Critical Severity CVEs</div>
                                            <div style={{ fontSize: '24px', fontWeight: 'bold', color: risk.critical_cve_count > 0 ? '#ef4444' : '#34d399', marginTop: '4px' }}>
                                              {risk.critical_cve_count}
                                            </div>
                                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>CVSS &gt;= 9.0 exploits</div>
                                          </div>
                                        </div>

                                        <div
                                          style={{
                                            padding: '12px 16px',
                                            borderRadius: '8px',
                                            background: risk.trust_score >= 70 ? 'rgba(34, 197, 94, 0.12)' : 'rgba(239, 68, 68, 0.12)',
                                            border: `1px solid ${risk.trust_score >= 70 ? '#22c55e' : '#ef4444'}`,
                                            fontSize: '13px',
                                            color: risk.trust_score >= 70 ? '#86efac' : '#fca5a5',
                                            lineHeight: '1.5',
                                          }}
                                        >
                                          <strong>Vendor Risk Telemetry: </strong>
                                          {risk.risk_summary}
                                        </div>
                                      </div>
                                    ) : (
                                      <div style={{ padding: '24px', textAlign: 'center', color: '#94a3b8' }}>
                                        Click "Re-calculate Dual Risk Score" above to execute dynamic risk scoring.
                                      </div>
                                    )}
                                  </div>
                                );
                              })()}
                            </div>
                          )}

                          {/* Tab Content: Components */}
                          {currentTab === 'components' && (
                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                                <div style={{ fontSize: '13px', fontWeight: 'bold', color: '#38bdf8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                                  Components Supplied by {s.legal_name}
                                </div>
                                {canWrite && <button
                                  className="btn"
                                  style={{ padding: '4px 10px', fontSize: '12px' }}
                                  onClick={() => onOpenLinkModal(s.id)}
                                >
                                  <Plus style={{ width: '12px', height: '12px' }} />
                                  Link Another Component
                                </button>}
                              </div>

                              {loadingComponents ? (
                                <div style={{ fontSize: '13px', color: '#94a3b8' }}>Loading associated components...</div>
                              ) : expandedComponents.length === 0 ? (
                                <div style={{ fontSize: '13px', color: '#94a3b8', fontStyle: 'italic' }}>
                                  No components linked to this supplier yet. Click "Link Another Component" above.
                                </div>
                              ) : (
                                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: '12px' }}>
                                  {expandedComponents.map((item) => (
                                    <div
                                      key={item.id}
                                      style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}
                                    >
                                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                                        <div style={{ fontWeight: 'bold', color: '#fff', fontSize: '14px' }}>
                                          {item.component?.component_name || 'Component'}
                                        </div>
                                        {canWrite && <button
                                          onClick={() => handleUnlink(s.id, item.component_id)}
                                          style={{ background: 'none', border: 'none', color: '#f87171', cursor: 'pointer', padding: '2px' }}
                                          title="Unlink component"
                                        >
                                          <Trash2 style={{ width: '13px', height: '13px' }} />
                                        </button>}
                                      </div>
                                      <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                                        Type: <span style={{ color: '#cbd5e1' }}>{item.component?.component_type}</span>
                                      </div>
                                      {item.supplier_part_number && (
                                        <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                                          Supplier Part #: <span style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{item.supplier_part_number}</span>
                                        </div>
                                      )}
                                      <div style={{ marginTop: '6px' }}>
                                        <span className={`status-badge ${item.component?.status || 'active'}`}>
                                          {item.component?.status}
                                        </span>
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
