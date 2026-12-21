import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { Component, ComponentStatus, ComponentWriteData } from '../types';

interface AddComponentModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialComponent?: Component;
  onSubmit: (data: ComponentWriteData) => Promise<void>;
}

export const AddComponentModal: React.FC<AddComponentModalProps> = ({
  isOpen,
  onClose,
  initialComponent,
  onSubmit,
}) => {
  const [name, setName] = useState('');
  const [type, setType] = useState('library');
  const [manufacturer, setManufacturer] = useState('');
  const [partNumber, setPartNumber] = useState('');
  const [version, setVersion] = useState('');
  const [desc, setDesc] = useState('');
  const [status, setStatus] = useState<ComponentStatus>('active');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setName('');
      setType('library');
      setManufacturer('');
      setPartNumber('');
      setVersion('');
      setDesc('');
      setStatus('active');
      setError(null);
      return;
    }

    setName(initialComponent?.component_name ?? '');
    setType(initialComponent?.component_type ?? 'library');
    setManufacturer(initialComponent?.manufacturer ?? '');
    setPartNumber(initialComponent?.part_number ?? '');
    setVersion(initialComponent?.version ?? '');
    setDesc(initialComponent?.description ?? '');
    setStatus(initialComponent?.status ?? 'active');
  }, [initialComponent, isOpen]);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name || !type) {
      setError('Component Name and Type are required.');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      await onSubmit({
        component_name: name.trim(),
        component_type: type.trim(),
        manufacturer: manufacturer.trim() || null,
        part_number: partNumber.trim() || null,
        version: version.trim() || null,
        description: desc.trim() || null,
        status,
      });
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to register component');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div className="modal-content">
        <div className="modal-header">
          <h2 className="modal-title">{initialComponent ? 'Edit Component' : 'Catalog New Component'}</h2>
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
            <label className="form-label">Component Name *</label>
            <input
              className="form-input"
              placeholder="e.g. openssl, STM32F401, log4j-core"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
            <div className="form-group">
              <label className="form-label">Component Type *</label>
              <select
                className="form-input"
                value={type}
                onChange={(e) => setType(e.target.value)}
              >
                <option value="software_library">Software Library</option>
                <option value="microcontroller">Microcontroller / Chip</option>
                <option value="firmware_binary">Firmware Binary</option>
                <option value="api_service">External API Service</option>
                <option value="hardware_module">Hardware Sensor / Module</option>
                {!['software_library', 'microcontroller', 'firmware_binary', 'api_service', 'hardware_module'].includes(type) && (
                  <option value={type}>{type}</option>
                )}
              </select>
            </div>

            <div className="form-group">
              <label className="form-label">Status</label>
              <select
                className="form-input"
                value={status}
                onChange={(e) => setStatus(e.target.value as ComponentStatus)}
              >
                <option value="active">Active</option>
                <option value="deprecated">Deprecated</option>
                <option value="retired">Retired</option>
              </select>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
            <div className="form-group">
              <label className="form-label">Manufacturer</label>
              <input
                className="form-input"
                placeholder="e.g. STMicroelectronics, Apache"
                value={manufacturer}
                onChange={(e) => setManufacturer(e.target.value)}
              />
            </div>

            <div className="form-group">
              <label className="form-label">Part / Catalog Number</label>
              <input
                className="form-input"
                placeholder="e.g. STM32F401RE"
                value={partNumber}
                onChange={(e) => setPartNumber(e.target.value)}
              />
            </div>
          </div>

          <div className="form-group">
            <label className="form-label">Version / Release Tag</label>
            <input
              className="form-input"
              placeholder="e.g. 2.17.1, v3.2.0"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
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

          <div className="modal-actions">
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={loading}>
              Cancel
            </button>
            <button type="submit" className="btn" disabled={loading}>
              {loading ? 'Saving...' : initialComponent ? 'Save Changes' : 'Add to Catalog'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
