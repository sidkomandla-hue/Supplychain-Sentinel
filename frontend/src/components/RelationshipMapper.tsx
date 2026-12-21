import React, { useState, useEffect } from 'react';
import { Network, ShieldAlert, ArrowRight, CheckCircle2, AlertTriangle, Building2, Cpu, Link2 } from 'lucide-react';
import { Supplier, Component, SupplierComponentAssociation } from '../types';
import { fetchSupplierComponents } from '../services/api';

interface RelationshipMapperProps {
  suppliers: Supplier[];
  components: Component[];
  onOpenLinkModal: (supplierId: string) => void;
  canWrite: boolean;
}

export const RelationshipMapper: React.FC<RelationshipMapperProps> = ({
  suppliers,
  components: _components,
  onOpenLinkModal,
  canWrite,
}) => {
  const [selectedSupplierId, setSelectedSupplierId] = useState<string>(suppliers[0]?.id || '');
  const [associatedComponents, setAssociatedComponents] = useState<SupplierComponentAssociation[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (selectedSupplierId) {
      loadAssociations(selectedSupplierId);
    }
  }, [selectedSupplierId]);

  const loadAssociations = async (id: string) => {
    try {
      setLoading(true);
      const res = await fetchSupplierComponents(id);
      setAssociatedComponents(res);
    } catch {
      setAssociatedComponents([]);
    } finally {
      setLoading(false);
    }
  };

  const selectedSupplier = suppliers.find((s) => s.id === selectedSupplierId);

  return (
    <div>
      <div style={{ background: '#111827', border: '1px solid #1f2937', borderRadius: '12px', padding: '20px', marginBottom: '24px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
          <Network style={{ color: '#38bdf8', width: '22px', height: '22px' }} />
          <h2 style={{ fontSize: '18px', fontWeight: 'bold', color: '#fff' }}>
            Supplier Blast Radius & Dependency Tracing
          </h2>
        </div>
        <p style={{ color: '#94a3b8', fontSize: '14px', lineHeight: 1.6 }}>
          Select a supplier to trace their entire operational footprint. If this vendor is compromised, sanctioned, or suffers a security incident, the components below indicate the immediate systemic blast radius.
        </p>

        <div style={{ marginTop: '16px', display: 'flex', gap: '12px', alignItems: 'center', flexWrap: 'wrap' }}>
          <label style={{ fontSize: '13px', fontWeight: 600, color: '#cbd5e1' }}>Audit Target Supplier:</label>
          <select
            className="filter-select"
            value={selectedSupplierId}
            onChange={(e) => setSelectedSupplierId(e.target.value)}
            style={{ minWidth: '280px' }}
          >
            {suppliers.map((s) => (
              <option key={s.id} value={s.id}>
                [{s.supplier_code}] {s.legal_name} ({s.status.toUpperCase()})
              </option>
            ))}
          </select>

          {selectedSupplier && canWrite && (
            <button className="btn" onClick={() => onOpenLinkModal(selectedSupplier.id)}>
              <Link2 style={{ width: '15px', height: '15px' }} />
              Link New Component
            </button>
          )}
        </div>
      </div>

      {selectedSupplier && (
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(280px, 1fr) 2fr', gap: '20px' }}>
          {/* Supplier Info Card */}
          <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '12px', padding: '20px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
              <Building2 style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
              <div style={{ fontWeight: 'bold', fontSize: '16px', color: '#fff' }}>{selectedSupplier.legal_name}</div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px', color: '#cbd5e1' }}>
              <div>Code: <strong style={{ color: '#38bdf8', fontFamily: 'monospace' }}>{selectedSupplier.supplier_code}</strong></div>
              <div>Country: <strong>{selectedSupplier.country || 'Global / Unspecified'}</strong></div>
              <div>Status: <span className={`status-badge ${selectedSupplier.status}`}>{selectedSupplier.status}</span></div>
              {selectedSupplier.contact_email && <div>Email: <strong>{selectedSupplier.contact_email}</strong></div>}
            </div>

            <div style={{ marginTop: '20px', padding: '12px', background: '#0b1120', borderRadius: '8px', border: '1px solid #1f2937' }}>
              <div style={{ fontSize: '12px', fontWeight: 'bold', textTransform: 'uppercase', color: '#94a3b8', marginBottom: '6px' }}>
                Operational Risk Posture
              </div>
              {selectedSupplier.status === 'under_review' ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#fbbf24', fontSize: '13px' }}>
                  <AlertTriangle style={{ width: '16px', height: '16px' }} />
                  <span>Vendor under active audit review</span>
                </div>
              ) : selectedSupplier.status === 'inactive' ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#f87171', fontSize: '13px' }}>
                  <ShieldAlert style={{ width: '16px', height: '16px' }} />
                  <span>Vendor inactive / de-authorized</span>
                </div>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#34d399', fontSize: '13px' }}>
                  <CheckCircle2 style={{ width: '16px', height: '16px' }} />
                  <span>Verified active vendor partner</span>
                </div>
              )}
            </div>
          </div>

          {/* Connected Blast Radius Components */}
          <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '12px', padding: '20px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Cpu style={{ color: '#818cf8', width: '20px', height: '20px' }} />
                <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>
                  Dependent Components ({associatedComponents.length})
                </h3>
              </div>
              <span style={{ fontSize: '12px', color: '#94a3b8' }}>Cascade Protection: ON DELETE RESTRICT Active</span>
            </div>

            {loading ? (
              <div style={{ padding: '24px', textAlign: 'center', color: '#94a3b8' }}>Querying relational graph...</div>
            ) : associatedComponents.length === 0 ? (
              <div style={{ padding: '36px', textAlign: 'center', color: '#94a3b8', background: '#0b1120', borderRadius: '8px' }}>
                No components currently depend on this supplier. This vendor can be safely archived or rotated.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                {associatedComponents.map((item) => (
                  <div
                    key={item.id}
                    style={{
                      background: '#0b1120',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      padding: '12px 16px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ fontWeight: 'bold', color: '#fff', fontSize: '14px' }}>
                          {item.component?.component_name}
                        </span>
                        <span style={{ fontSize: '11px', background: '#1e293b', padding: '2px 6px', borderRadius: '4px', color: '#38bdf8' }}>
                          {item.component?.component_type}
                        </span>
                      </div>
                      <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
                        Manufacturer: <strong style={{ color: '#cbd5e1' }}>{item.component?.manufacturer || 'N/A'}</strong> | Part #: <strong style={{ color: '#38bdf8' }}>{item.supplier_part_number || item.component?.part_number || 'N/A'}</strong>
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <span className={`status-badge ${item.component?.status || 'active'}`}>
                        {item.component?.status}
                      </span>
                      <ArrowRight style={{ width: '15px', height: '15px', color: '#64748b' }} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
