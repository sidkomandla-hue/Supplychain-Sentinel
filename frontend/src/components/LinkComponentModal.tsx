import React, { useEffect, useState } from 'react';
import { X, Link2 } from 'lucide-react';
import { Supplier, Component } from '../types';

interface LinkComponentModalProps {
  isOpen: boolean;
  onClose: () => void;
  suppliers: Supplier[];
  components: Component[];
  preselectedSupplierId?: string;
  onLink: (supplierId: string, componentId: string, partNumber?: string) => Promise<void>;
}

export const LinkComponentModal: React.FC<LinkComponentModalProps> = ({
  isOpen,
  onClose,
  suppliers,
  components,
  preselectedSupplierId,
  onLink,
}) => {
  const [supplierId, setSupplierId] = useState(preselectedSupplierId || (suppliers[0]?.id ?? ''));
  const [componentId, setComponentId] = useState(components[0]?.id ?? '');
  const [partNumber, setPartNumber] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setError(null);
    if (preselectedSupplierId) {
      setSupplierId(preselectedSupplierId);
    } else if (!supplierId || !suppliers.some((s) => s.id === supplierId)) {
      setSupplierId(suppliers[0]?.id ?? '');
    }
    if (!componentId || !components.some((c) => c.id === componentId)) {
      setComponentId(components[0]?.id ?? '');
    }
  }, [isOpen, preselectedSupplierId, suppliers, components]);

  if (!isOpen) return null;

  const preselectedSupplier = preselectedSupplierId
    ? suppliers.find((s) => s.id === preselectedSupplierId)
    : undefined;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const effectiveSupplierId = preselectedSupplierId || supplierId || suppliers[0]?.id || '';
    const effectiveComponentId = componentId || components[0]?.id || '';
    if (!effectiveSupplierId || !effectiveComponentId) {
      setError('Please select both a supplier and a component.');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      await onLink(effectiveSupplierId, effectiveComponentId, partNumber.trim() || undefined);
      onClose();
      setPartNumber('');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to establish supply chain link');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div className="modal-content">
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Link2 style={{ color: '#38bdf8', width: '20px', height: '20px' }} />
            <h2 className="modal-title">Link Supplier to Component</h2>
          </div>
          <button className="btn btn-secondary" onClick={onClose} style={{ padding: '4px' }}>
            <X style={{ width: '16px', height: '16px' }} />
          </button>
        </div>

        {error && (
          <div style={{ background: 'rgba(239, 68, 68, 0.2)', color: '#f87171', padding: '10px', borderRadius: '6px', fontSize: '13px', marginBottom: '14px' }}>
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit}>
          {preselectedSupplier ? (
            <div className="form-group">
              <label className="form-label">Selected Supplier</label>
              <div className="form-input" style={{ opacity: 0.85, cursor: 'default' }}>
                [{preselectedSupplier.supplier_code}] {preselectedSupplier.legal_name}
              </div>
            </div>
          ) : (
            <div className="form-group">
              <label className="form-label">Select Supplier</label>
              <select
                className="form-input"
                value={supplierId}
                onChange={(e) => setSupplierId(e.target.value)}
                required
              >
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>
                    [{s.supplier_code}] {s.legal_name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="form-group">
            <label className="form-label">Select Component</label>
            <select
              className="form-input"
              value={componentId}
              onChange={(e) => setComponentId(e.target.value)}
              required
            >
              {components.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.component_name} ({c.component_type}) {c.version ? `v${c.version}` : ''}
                </option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Supplier Catalog Part Number (Optional)</label>
            <input
              className="form-input"
              placeholder="e.g. VEND-REF-9921"
              value={partNumber}
              onChange={(e) => setPartNumber(e.target.value)}
            />
          </div>

          <div className="modal-actions">
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={loading}>
              Cancel
            </button>
            <button type="submit" className="btn" disabled={loading}>
              {loading ? 'Establishing Link...' : 'Map Relationship'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
