import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { Supplier, SupplierStatus, SupplierWriteData } from '../types';

interface AddSupplierModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialSupplier?: Supplier;
  onSubmit: (data: SupplierWriteData) => Promise<void>;
}

export const AddSupplierModal: React.FC<AddSupplierModalProps> = ({
  isOpen,
  onClose,
  initialSupplier,
  onSubmit,
}) => {
  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [country, setCountry] = useState('');
  const [website, setWebsite] = useState('');
  const [email, setEmail] = useState('');
  const [status, setStatus] = useState<SupplierStatus>('active');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setCode('');
      setName('');
      setDesc('');
      setCountry('');
      setWebsite('');
      setEmail('');
      setStatus('active');
      setError(null);
      return;
    }

    setCode(initialSupplier?.supplier_code ?? '');
    setName(initialSupplier?.legal_name ?? '');
    setDesc(initialSupplier?.description ?? '');
    setCountry(initialSupplier?.country ?? '');
    setWebsite(initialSupplier?.website ?? '');
    setEmail(initialSupplier?.contact_email ?? '');
    setStatus(initialSupplier?.status ?? 'active');
  }, [initialSupplier, isOpen]);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!code || !name) {
      setError('Supplier Code and Legal Name are required.');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      await onSubmit({
        supplier_code: code.trim(),
        legal_name: name.trim(),
        description: desc.trim() || null,
        country: country.trim() || null,
        website: website.trim() || null,
        contact_email: email.trim() || null,
        status,
      });
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to register supplier');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div className="modal-content">
        <div className="modal-header">
          <h2 className="modal-title">{initialSupplier ? 'Edit Supplier' : 'Register New Supplier'}</h2>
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
          <div className="form-group">
            <label className="form-label">Supplier Code *</label>
            <input
              className="form-input"
              placeholder="e.g. SUP-MICRO-01"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label">Legal Company Name *</label>
            <input
              className="form-input"
              placeholder="e.g. Microchip Technology Inc."
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label">Description</label>
            <textarea
              className="form-input"
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              rows={3}
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
            <div className="form-group">
              <label className="form-label">Country</label>
              <input
                className="form-input"
                placeholder="e.g. USA, Germany, Taiwan"
                value={country}
                onChange={(e) => setCountry(e.target.value)}
              />
            </div>

            <div className="form-group">
              <label className="form-label">Status</label>
              <select
                className="form-input"
                value={status}
                onChange={(e) => setStatus(e.target.value as SupplierStatus)}
              >
                <option value="active">Active</option>
                <option value="under_review">Under Review</option>
                <option value="inactive">Inactive</option>
              </select>
            </div>
          </div>

          <div className="form-group">
            <label className="form-label">Contact / Security Email</label>
            <input
              type="email"
              className="form-input"
              placeholder="security@supplier.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="form-group">
            <label className="form-label">Official Website</label>
            <input
              type="url"
              className="form-input"
              placeholder="https://www.supplier.com"
              value={website}
              onChange={(e) => setWebsite(e.target.value)}
            />
          </div>

          <div className="modal-actions">
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={loading}>
              Cancel
            </button>
            <button type="submit" className="btn" disabled={loading}>
              {loading ? 'Saving...' : initialSupplier ? 'Save Changes' : 'Register Supplier'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
