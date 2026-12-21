import React, { useEffect, useState } from 'react';
import { Plus, Search, Trash2, ChevronDown, ChevronUp, AlertCircle, Building2, ShieldAlert, ShieldCheck, Flame, ExternalLink, Cpu, Pencil } from 'lucide-react';
import { Component, ComponentStatus, SupplierComponentAssociation, ComponentVulnerabilityScanResult, HBOMInspectionResult } from '../types';
import { fetchComponentSuppliers, scanComponent, inspectHardwareComponent } from '../services/api';

interface ComponentListProps {
  components: Component[];
  search: string;
  onSearchChange: (val: string) => void;
  statusFilter: ComponentStatus | 'all';
  onStatusFilterChange: (val: ComponentStatus | 'all') => void;
  onOpenAddModal: () => void;
  onEditComponent: (component: Component) => void;
  onDeleteComponent: (id: string) => Promise<void>;
  onClearOrphans?: () => Promise<number>;
  onScanCompleted?: () => void;
  canWrite: boolean;
}

export const ComponentList: React.FC<ComponentListProps> = ({
  components,
  search,
  onSearchChange,
  statusFilter,
  onStatusFilterChange,
  onOpenAddModal,
  onEditComponent,
  onDeleteComponent,
  onClearOrphans,
  onScanCompleted,
  canWrite,
}) => {
  const [expandedComponentId, setExpandedComponentId] = useState<string | null>(null);
  const [activeTabMap, setActiveTabMap] = useState<Record<string, 'suppliers' | 'threats' | 'hbom'>>({});
  const [expandedSuppliers, setExpandedSuppliers] = useState<SupplierComponentAssociation[]>([]);
  const [loadingSuppliers, setLoadingSuppliers] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // Vulnerability scan states
  const [scanResults, setScanResults] = useState<Record<string, ComponentVulnerabilityScanResult>>({});
  const [scanningIds, setScanningIds] = useState<Record<string, boolean>>({});

  // HBOM Inspection states
  const [hbomResults, setHbomResults] = useState<Record<string, HBOMInspectionResult>>({});
  const [inspectingHbomIds, setInspectingHbomIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setScanResults({});
    setHbomResults({});
  }, [components]);

  const toggleExpand = async (componentId: string, defaultTab: 'suppliers' | 'threats' | 'hbom' = 'suppliers') => {
    setActiveTabMap((prev) => ({ ...prev, [componentId]: defaultTab }));

    if (expandedComponentId === componentId && activeTabMap[componentId] === defaultTab) {
      setExpandedComponentId(null);
      setExpandedSuppliers([]);
      return;
    }

    setExpandedComponentId(componentId);

    if (defaultTab === 'suppliers') {
      try {
        setLoadingSuppliers(true);
        const res = await fetchComponentSuppliers(componentId);
        setExpandedSuppliers(res);
      } catch {
        setExpandedSuppliers([]);
      } finally {
        setLoadingSuppliers(false);
      }
    } else if (defaultTab === 'threats' && canWrite && !scanResults[componentId]) {
      handleScan(componentId);
    } else if (defaultTab === 'hbom' && !hbomResults[componentId]) {
      handleInspectHbom(componentId);
    }
  };

  const handleScan = async (componentId: string) => {
    try {
      setScanningIds((prev) => ({ ...prev, [componentId]: true }));
      const result = await scanComponent(componentId);
      setScanResults((prev) => ({ ...prev, [componentId]: result }));
      if (onScanCompleted) {
        onScanCompleted();
      }
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Vulnerability scan failed');
    } finally {
      setScanningIds((prev) => ({ ...prev, [componentId]: false }));
    }
  };

  const handleInspectHbom = async (componentId: string) => {
    try {
      setInspectingHbomIds((prev) => ({ ...prev, [componentId]: true }));
      const result = await inspectHardwareComponent(componentId);
      setHbomResults((prev) => ({ ...prev, [componentId]: result }));
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'HBOM inspection failed');
    } finally {
      setInspectingHbomIds((prev) => ({ ...prev, [componentId]: false }));
    }
  };

  const [clearingOrphans, setClearingOrphans] = useState(false);

  const handleDelete = async (id: string, name: string) => {
    if (!confirm(`Are you sure you want to delete component "${name}"?`)) return;
    try {
      setDeleteError(null);
      await onDeleteComponent(id);
    } catch (err: unknown) {
      setDeleteError(err instanceof Error ? err.message : 'Failed to delete component');
    }
  };

  const handleClearOrphans = async () => {
    if (!onClearOrphans) return;
    if (
      !confirm(
        'Remove all unlinked (orphan) components that have no supplier assigned? Components still linked to an active supplier will not be affected.'
      )
    )
      return;
    try {
      setClearingOrphans(true);
      setDeleteError(null);
      await onClearOrphans();
    } catch (err: unknown) {
      setDeleteError(err instanceof Error ? err.message : 'Failed to clear unlinked components');
    } finally {
      setClearingOrphans(false);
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
              placeholder="Search components or part #..."
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
            />
            <Search style={{ position: 'absolute', right: '10px', top: '9px', width: '16px', height: '16px', color: '#94a3b8' }} />
          </div>

          <select
            className="filter-select"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value as ComponentStatus | 'all')}
          >
            <option value="all">All Lifecycle States</option>
            <option value="active">Active</option>
            <option value="deprecated">Deprecated</option>
            <option value="retired">Retired</option>
          </select>
        </div>

        {canWrite && (
          <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
            {onClearOrphans && components.length > 0 && (
              <button
                className="btn btn-secondary"
                onClick={handleClearOrphans}
                disabled={clearingOrphans}
                title="Remove components not linked to any supplier"
              >
                <Trash2 style={{ width: '15px', height: '15px' }} />
                {clearingOrphans ? 'Clearing...' : 'Clear Unlinked'}
              </button>
            )}
            <button className="btn" onClick={onOpenAddModal}>
              <Plus style={{ width: '16px', height: '16px' }} />
              Catalog Component
            </button>
          </div>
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
              <th>Component Name</th>
              <th>Type</th>
              <th>Manufacturer & Part #</th>
              <th>Version</th>
              <th>Status</th>
              <th>Threat Intel / CVE Risk</th>
              <th style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {components.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', padding: '36px', color: '#94a3b8' }}>
                  No components found matching your query.
                </td>
              </tr>
            ) : (
              components.map((c) => {
                const isExpanded = expandedComponentId === c.id;
                const currentTab = activeTabMap[c.id] || 'suppliers';
                const scan = scanResults[c.id];
                const isScanning = !!scanningIds[c.id];
                const hbom = hbomResults[c.id];
                const isInspectingHbom = !!inspectingHbomIds[c.id];
                const isHw = c.component_type.toLowerCase().includes('hardware') ||
                             c.component_type.toLowerCase().includes('firmware') ||
                             c.component_type.toLowerCase().includes('chip');

                return (
                  <React.Fragment key={c.id}>
                    <tr>
                      <td style={{ fontWeight: 'bold', color: '#fff' }}>
                        {c.component_name}
                      </td>
                      <td>
                        <span style={{ background: '#1e293b', border: '1px solid #334155', padding: '2px 8px', borderRadius: '4px', fontSize: '12px', color: '#38bdf8' }}>
                          {c.component_type}
                        </span>
                      </td>
                      <td style={{ fontSize: '13px' }}>
                        {c.manufacturer ? (
                          <span>
                            <strong>{c.manufacturer}</strong>
                            {c.part_number && (
                              <span style={{ fontFamily: 'monospace', color: '#94a3b8', marginLeft: '6px' }}>
                                #{c.part_number}
                              </span>
                            )}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td style={{ fontFamily: 'monospace', fontSize: '13px' }}>
                        {c.version ? `v${c.version}` : '—'}
                      </td>
                      <td>
                        <span className={`status-badge ${c.status}`}>
                          {c.status}
                        </span>
                      </td>
                      <td>
                        {scan ? (
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '5px',
                              padding: '3px 8px',
                              borderRadius: '4px',
                              fontSize: '12px',
                              fontWeight: 600,
                              background:
                                scan.risk_level === 'CRITICAL'
                                  ? 'rgba(239, 68, 68, 0.2)'
                                  : scan.risk_level === 'HIGH'
                                  ? 'rgba(249, 115, 22, 0.2)'
                                  : scan.risk_level === 'MEDIUM'
                                  ? 'rgba(234, 179, 8, 0.2)'
                                  : 'rgba(34, 197, 94, 0.2)',
                              color:
                                scan.risk_level === 'CRITICAL'
                                  ? '#f87171'
                                  : scan.risk_level === 'HIGH'
                                  ? '#fb923c'
                                  : scan.risk_level === 'MEDIUM'
                                  ? '#facc15'
                                  : '#4ade80',
                              border: `1px solid ${
                                scan.risk_level === 'CRITICAL'
                                  ? '#ef4444'
                                  : scan.risk_level === 'HIGH'
                                  ? '#f97316'
                                  : scan.risk_level === 'MEDIUM'
                                  ? '#eab308'
                                  : '#22c55e'
                              }`,
                            }}
                          >
                            {scan.risk_level === 'CRITICAL' || scan.risk_level === 'HIGH' ? (
                              <Flame style={{ width: '13px', height: '13px' }} />
                            ) : scan.risk_level === 'MEDIUM' ? (
                              <ShieldAlert style={{ width: '13px', height: '13px' }} />
                            ) : (
                              <ShieldCheck style={{ width: '13px', height: '13px' }} />
                            )}
                            {scan.risk_level} ({scan.risk_score}/100)
                          </span>
                        ) : (
                          <span style={{ fontSize: '12px', color: '#64748b', fontStyle: 'italic' }}>
                            Not yet scanned
                          </span>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
                          {canWrite && <button
                            className="btn btn-secondary"
                            onClick={() => toggleExpand(c.id, 'threats')}
                            style={{
                              padding: '6px 10px',
                              fontSize: '12px',
                              background: scan && scan.risk_score > 0 ? 'rgba(239, 68, 68, 0.15)' : undefined,
                              borderColor: scan && scan.risk_score > 0 ? '#ef4444' : undefined,
                            }}
                            title="Scan Threat Intel and CVEs"
                            disabled={isScanning}
                          >
                            {isScanning ? (
                              'Scanning...'
                            ) : (
                              <>
                                <Flame style={{ width: '14px', height: '14px', color: '#f97316' }} />
                                Threat Intel
                              </>
                            )}
                          </button>}
                          {isHw && (
                            <button
                              className="btn btn-secondary"
                              onClick={() => toggleExpand(c.id, 'hbom')}
                              style={{
                                padding: '6px 10px',
                                fontSize: '12px',
                                background: hbom && hbom.counterfeit_risk_level === 'HIGH' ? 'rgba(239, 68, 68, 0.15)' : undefined,
                                borderColor: hbom && hbom.counterfeit_risk_level === 'HIGH' ? '#ef4444' : undefined,
                              }}
                              title="Audit Hardware Bill of Materials (HBOM) Provenance"
                              disabled={isInspectingHbom}
                            >
                              {isInspectingHbom ? (
                                'Auditing...'
                              ) : (
                                <>
                                  <Cpu style={{ width: '14px', height: '14px', color: '#818cf8' }} />
                                  HBOM Audit
                                </>
                              )}
                            </button>
                          )}
                          <button
                            className="btn btn-secondary"
                            onClick={() => toggleExpand(c.id, 'suppliers')}
                            style={{ padding: '6px 10px', fontSize: '12px' }}
                            title="View suppliers who provide this component"
                          >
                            {isExpanded && currentTab === 'suppliers' ? (
                              <ChevronUp style={{ width: '14px', height: '14px' }} />
                            ) : (
                              <ChevronDown style={{ width: '14px', height: '14px' }} />
                            )}
                            Suppliers
                          </button>
                          {canWrite && (
                            <>
                              <button
                                className="btn btn-secondary"
                                onClick={() => onEditComponent(c)}
                                style={{ padding: '6px 10px', fontSize: '12px' }}
                                title="Edit component"
                              >
                                <Pencil style={{ width: '14px', height: '14px' }} />
                              </button>
                              <button
                                className="btn btn-danger"
                                onClick={() => handleDelete(c.id, c.component_name)}
                                style={{ padding: '6px 10px', fontSize: '12px' }}
                                title="Delete component"
                              >
                                <Trash2 style={{ width: '14px', height: '14px' }} />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>

                    {/* Expandable view */}
                    {isExpanded && (
                      <tr>
                        <td colSpan={7} style={{ background: '#0b1120', padding: '16px 24px', borderBottom: '1px solid #334155' }}>
                          {/* Sub-tabs header */}
                          <div style={{ display: 'flex', gap: '12px', borderBottom: '1px solid #1e293b', paddingBottom: '10px', marginBottom: '14px' }}>
                            <button
                              onClick={() => toggleExpand(c.id, 'threats')}
                              style={{
                                background: currentTab === 'threats' ? '#1e293b' : 'transparent',
                                border: currentTab === 'threats' ? '1px solid #38bdf8' : '1px solid transparent',
                                color: currentTab === 'threats' ? '#38bdf8' : '#94a3b8',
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
                              <Flame style={{ width: '14px', height: '14px' }} />
                              Threat Intelligence & CVEs {scan ? `(${scan.vulnerabilities.length})` : ''}
                            </button>
                            {isHw && (
                              <button
                                onClick={() => toggleExpand(c.id, 'hbom')}
                                style={{
                                  background: currentTab === 'hbom' ? '#1e293b' : 'transparent',
                                  border: currentTab === 'hbom' ? '1px solid #818cf8' : '1px solid transparent',
                                  color: currentTab === 'hbom' ? '#818cf8' : '#94a3b8',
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
                                HBOM Provenance & Anti-Tampering {hbom ? `(${hbom.provenance_integrity})` : ''}
                              </button>
                            )}
                            <button
                              onClick={() => toggleExpand(c.id, 'suppliers')}
                              style={{
                                background: currentTab === 'suppliers' ? '#1e293b' : 'transparent',
                                border: currentTab === 'suppliers' ? '1px solid #38bdf8' : '1px solid transparent',
                                color: currentTab === 'suppliers' ? '#38bdf8' : '#94a3b8',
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
                              <Building2 style={{ width: '14px', height: '14px' }} />
                              Suppliers Providing Component
                            </button>
                          </div>

                          {/* Tab Content: Threat Intelligence */}
                          {currentTab === 'threats' && (
                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                                <div style={{ fontSize: '14px', fontWeight: 600, color: '#f1f5f9' }}>
                                  Security & Vulnerability Assessment for {c.component_name} {c.version ? `v${c.version}` : ''}
                                </div>
                                {canWrite && <button
                                  className="btn btn-secondary"
                                  onClick={() => handleScan(c.id)}
                                  disabled={isScanning}
                                  style={{ padding: '6px 12px', fontSize: '12px' }}
                                >
                                  {isScanning ? 'Querying OSV & CVE Database...' : 'Re-scan Threat Intelligence'}
                                </button>}
                              </div>

                              {scan ? (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                                  <div
                                    style={{
                                      padding: '12px 16px',
                                      borderRadius: '8px',
                                      background:
                                        scan.risk_score >= 50 ? 'rgba(239, 68, 68, 0.12)' : 'rgba(34, 197, 94, 0.12)',
                                      border: `1px solid ${scan.risk_score >= 50 ? '#ef4444' : '#22c55e'}`,
                                      fontSize: '13px',
                                      color: scan.risk_score >= 50 ? '#fca5a5' : '#86efac',
                                      lineHeight: '1.5',
                                    }}
                                  >
                                    <strong>Remediation Strategy: </strong>
                                    {scan.remediation_advice}
                                  </div>

                                  {scan.vulnerabilities.length === 0 ? (
                                    <div style={{ padding: '20px', textAlign: 'center', color: '#94a3b8', background: '#0f172a', borderRadius: '8px', border: '1px solid #1e293b' }}>
                                      <ShieldCheck style={{ width: '28px', height: '28px', color: '#22c55e', margin: '0 auto 8px auto' }} />
                                      <div>No known CVE vulnerabilities detected for this component version.</div>
                                    </div>
                                  ) : (
                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                                      {scan.vulnerabilities.map((v) => (
                                        <div
                                          key={v.id}
                                          style={{
                                            background: '#0f172a',
                                            border: '1px solid #334155',
                                            borderRadius: '8px',
                                            padding: '12px 16px',
                                          }}
                                        >
                                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                              <span style={{ fontFamily: 'monospace', fontWeight: 700, color: '#38bdf8', fontSize: '14px' }}>
                                                {v.cve_id}
                                              </span>
                                              <span
                                                style={{
                                                  background: v.severity === 'CRITICAL' ? '#ef4444' : '#f97316',
                                                  color: '#fff',
                                                  fontSize: '11px',
                                                  fontWeight: 700,
                                                  padding: '2px 6px',
                                                  borderRadius: '4px',
                                                }}
                                              >
                                                {v.severity} (CVSS {v.cvss_score})
                                              </span>
                                              {v.fixed_version && (
                                                <span style={{ background: '#064e3b', color: '#6ee7b7', fontSize: '11px', padding: '2px 6px', borderRadius: '4px' }}>
                                                  Fixed in: v{v.fixed_version}
                                                </span>
                                              )}
                                            </div>
                                            {v.advisory_url && (
                                              <a
                                                href={v.advisory_url}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                style={{ fontSize: '12px', color: '#38bdf8', display: 'inline-flex', alignItems: 'center', gap: '4px', textDecoration: 'none' }}
                                              >
                                                Advisory <ExternalLink style={{ width: '12px', height: '12px' }} />
                                              </a>
                                            )}
                                          </div>
                                          <div style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: '1.4' }}>
                                            {v.summary}
                                          </div>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <div style={{ padding: '24px', textAlign: 'center', color: '#94a3b8' }}>
                                  {canWrite
                                    ? 'Run a threat-intelligence scan to evaluate CVE exposure and compute risk metrics.'
                                    : 'No threat-intelligence scan is available for this component yet.'}
                                </div>
                              )}
                            </div>
                          )}

                          {/* Tab Content: HBOM Hardware Provenance */}
                          {currentTab === 'hbom' && (
                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                                <div style={{ fontSize: '14px', fontWeight: 600, color: '#f1f5f9' }}>
                                  Hardware Bill of Materials (HBOM) Provenance & Anti-Tampering Audit — {c.component_name}
                                </div>
                                {canWrite && <button
                                  className="btn btn-secondary"
                                  onClick={() => handleInspectHbom(c.id)}
                                  disabled={isInspectingHbom}
                                  style={{ padding: '6px 12px', fontSize: '12px' }}
                                >
                                  {isInspectingHbom ? 'Auditing Silicon Fab & Packaging...' : 'Re-audit Silicon Provenance'}
                                </button>}
                              </div>

                              {hbom ? (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px' }}>
                                    <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                      <div style={{ fontSize: '12px', color: '#94a3b8' }}>Sourcing Channel</div>
                                      <div style={{ fontSize: '15px', fontWeight: 'bold', color: hbom.sourcing_channel === 'AUTHORIZED_OEM' ? '#4ade80' : hbom.sourcing_channel === 'AUTHORIZED_DISTRIBUTOR' ? '#38bdf8' : '#f87171', marginTop: '4px' }}>
                                        {hbom.sourcing_channel.replace('_', ' ')}
                                      </div>
                                      <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Supplier: {hbom.supplier_name || 'Direct / Undisclosed'}</div>
                                    </div>

                                    <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                      <div style={{ fontSize: '12px', color: '#94a3b8' }}>Counterfeit Risk Score</div>
                                      <div style={{ fontSize: '15px', fontWeight: 'bold', color: hbom.counterfeit_risk_level === 'HIGH' ? '#ef4444' : hbom.counterfeit_risk_level === 'MEDIUM' ? '#facc15' : '#4ade80', marginTop: '4px' }}>
                                        {hbom.counterfeit_risk_level} ({hbom.counterfeit_risk_score} / 100)
                                      </div>
                                      <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>NIST SP 800-161 Rating</div>
                                    </div>

                                    <div style={{ background: '#0f172a', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}>
                                      <div style={{ fontSize: '12px', color: '#94a3b8' }}>Provenance Integrity</div>
                                      <div style={{ fontSize: '15px', fontWeight: 'bold', color: hbom.provenance_integrity === 'VERIFIED' ? '#38bdf8' : '#f87171', marginTop: '4px' }}>
                                        {hbom.provenance_integrity}
                                      </div>
                                      <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Part #: {hbom.part_number || 'Unserialized'}</div>
                                    </div>
                                  </div>

                                  {hbom.hardware_security_features.length > 0 && (
                                    <div style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px', padding: '12px 16px' }}>
                                      <div style={{ fontSize: '12px', fontWeight: 600, color: '#38bdf8', marginBottom: '8px' }}>
                                        Hardware Security & Cryptographic Features Detected:
                                      </div>
                                      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                                        {hbom.hardware_security_features.map((feat, idx) => (
                                          <span key={idx} style={{ background: '#1e293b', border: '1px solid #334155', padding: '3px 8px', borderRadius: '4px', fontSize: '12px', color: '#f1f5f9' }}>
                                            ✓ {feat}
                                          </span>
                                        ))}
                                      </div>
                                    </div>
                                  )}

                                  <div
                                    style={{
                                      padding: '12px 16px',
                                      borderRadius: '8px',
                                      background: hbom.counterfeit_risk_score >= 50 ? 'rgba(239, 68, 68, 0.12)' : 'rgba(56, 189, 248, 0.12)',
                                      border: `1px solid ${hbom.counterfeit_risk_score >= 50 ? '#ef4444' : '#38bdf8'}`,
                                      fontSize: '13px',
                                      color: hbom.counterfeit_risk_score >= 50 ? '#fca5a5' : '#bae6fd',
                                      lineHeight: '1.5',
                                    }}
                                  >
                                    <strong>Quality Assurance & Anti-Tampering Safeguard: </strong>
                                    {hbom.tampering_safeguards_advice}
                                  </div>
                                </div>
                              ) : (
                                <div style={{ padding: '24px', textAlign: 'center', color: '#94a3b8' }}>
                                  Click "Re-audit Silicon Provenance" to inspect manufacturing origin and hardware tampering safeguards.
                                </div>
                              )}
                            </div>
                          )}

                          {/* Tab Content: Suppliers */}
                          {currentTab === 'suppliers' && (
                            <div>
                              <div style={{ fontSize: '13px', fontWeight: 'bold', color: '#38bdf8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '10px' }}>
                                Suppliers providing {c.component_name}
                              </div>

                              {loadingSuppliers ? (
                                <div style={{ fontSize: '13px', color: '#94a3b8' }}>Loading suppliers...</div>
                              ) : expandedSuppliers.length === 0 ? (
                                <div style={{ fontSize: '13px', color: '#94a3b8', fontStyle: 'italic' }}>
                                  No suppliers linked to this component yet.
                                </div>
                              ) : (
                                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: '12px' }}>
                                  {expandedSuppliers.map((item) => (
                                    <div
                                      key={item.id}
                                      style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '8px', padding: '12px' }}
                                    >
                                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 'bold', color: '#fff' }}>
                                        <Building2 style={{ width: '15px', height: '15px', color: '#38bdf8' }} />
                                        {item.supplier?.legal_name}
                                      </div>
                                      <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                                        Code: <span style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{item.supplier?.supplier_code}</span>
                                      </div>
                                      {item.supplier_part_number && (
                                        <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                                          Supplier Part #: <span style={{ fontFamily: 'monospace', color: '#cbd5e1' }}>{item.supplier_part_number}</span>
                                        </div>
                                      )}
                                      <div style={{ marginTop: '6px' }}>
                                        <span className={`status-badge ${item.supplier?.status || 'active'}`}>
                                          {item.supplier?.status}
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
