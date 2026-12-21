import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { AuditEvent } from '../types';
import { fetchAuditEvents } from '../services/api';

interface AuditLogPanelProps {
  onClose: () => void;
}

export const AuditLogPanel: React.FC<AuditLogPanelProps> = ({ onClose }) => {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    fetchAuditEvents(page)
      .then((response) => {
        if (!active) return;
        setEvents(response.items);
        setTotal(response.total);
        setError('');
      })
      .catch((loadError: unknown) => {
        if (active) {
          setError(loadError instanceof Error ? loadError.message : 'Unable to load audit events.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [page]);

  const pageSize = 50;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="modal-overlay" role="presentation" onMouseDown={onClose}>
      <section
        className="modal-content audit-log-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="audit-log-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="modal-header">
          <div>
            <h2 className="modal-title" id="audit-log-title">Audit log</h2>
            <p className="login-subtitle">Supply-chain and account changes; request data is not recorded.</p>
          </div>
          <button className="btn btn-secondary" type="button" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        {error && <p className="login-error" role="alert">{error}</p>}
        {loading ? (
          <p className="empty-state" role="status">Loading audit events...</p>
        ) : events.length === 0 ? (
          <p className="empty-state">No recorded changes yet.</p>
        ) : (
          <>
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Time (UTC)</th>
                    <th>Actor ID</th>
                    <th>Action</th>
                    <th>Target</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((event) => (
                    <tr key={event.id}>
                      <td>{new Date(event.created_at).toLocaleString()}</td>
                      <td className="audit-id">{event.actor_id || 'Deleted account'}</td>
                      <td><span className={`status-badge ${event.action}`}>{event.action}</span></td>
                      <td>
                        <div>{event.target_type}</div>
                        <div className="audit-id">{event.target_id}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="audit-pagination">
              <span>{total} events</span>
              <div>
                <button
                  className="btn btn-secondary"
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((value) => value - 1)}
                >
                  Previous
                </button>
                <span>Page {page} of {pageCount}</span>
                <button
                  className="btn btn-secondary"
                  type="button"
                  disabled={page >= pageCount}
                  onClick={() => setPage((value) => value + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
};
