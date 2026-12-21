import React, { FormEvent, useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { AuthUser, UserRole } from '../types';
import {
  createUserAccount,
  deactivateUserAccount,
  fetchUsers,
} from '../services/api';

interface UserManagementPanelProps {
  currentUser: AuthUser;
  onClose: () => void;
}

export const UserManagementPanel: React.FC<UserManagementPanelProps> = ({
  currentUser,
  onClose,
}) => {
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('analyst');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const loadUsers = async () => {
    try {
      setUsers(await fetchUsers());
      setError('');
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load users.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadUsers();
  }, []);

  const handleCreate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      await createUserAccount({ username, password, role });
      setUsername('');
      setPassword('');
      setRole('analyst');
      await loadUsers();
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'Unable to create user.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeactivate = async (user: AuthUser) => {
    if (!window.confirm(`Deactivate ${user.username}? They will lose access immediately.`)) {
      return;
    }
    setError('');
    try {
      await deactivateUserAccount(user.id);
      await loadUsers();
    } catch (deactivationError) {
      setError(
        deactivationError instanceof Error
          ? deactivationError.message
          : 'Unable to deactivate user.',
      );
    }
  };

  return (
    <div className="modal-overlay" role="presentation" onMouseDown={onClose}>
      <section
        className="modal-content user-management-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-management-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="modal-header">
          <div>
            <h2 className="modal-title" id="user-management-title">User management</h2>
            <p className="login-subtitle">Create accounts and revoke access.</p>
          </div>
          <button className="btn btn-secondary" type="button" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleCreate}>
          <div className="user-create-fields">
            <label className="form-group">
              <span className="form-label">Username</span>
              <input
                className="form-input"
                required
                minLength={3}
                maxLength={64}
                pattern="[A-Za-z0-9._-]+"
                autoComplete="off"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
              />
            </label>
            <label className="form-group">
              <span className="form-label">Temporary password (12+ characters)</span>
              <input
                className="form-input"
                type="password"
                required
                minLength={12}
                maxLength={128}
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </label>
            <label className="form-group">
              <span className="form-label">Role</span>
              <select
                className="form-input"
                value={role}
                onChange={(event) => setRole(event.target.value as UserRole)}
              >
                <option value="analyst">Analyst - manage supply-chain data</option>
                <option value="viewer">Viewer - read-only</option>
                <option value="admin">Admin - manage users and data</option>
              </select>
            </label>
            <button className="btn" type="submit" disabled={submitting}>
              {submitting ? 'Creating...' : 'Create account'}
            </button>
          </div>
        </form>

        {error && <p className="login-error" role="alert">{error}</p>}

        <div className="user-list" aria-live="polite">
          {loading ? (
            <p className="empty-state">Loading users...</p>
          ) : users.length === 0 ? (
            <p className="empty-state">No user accounts found.</p>
          ) : (
            users.map((user) => (
              <div className="user-row" key={user.id}>
                <div>
                  <strong>{user.username}</strong>
                  <div className="user-meta">
                    {user.role.charAt(0).toUpperCase() + user.role.slice(1)}
                    {' · '}
                    {user.is_active ? 'Active' : 'Inactive'}
                    {user.id === currentUser.id ? ' · You' : ''}
                  </div>
                </div>
                {user.is_active && user.id !== currentUser.id && (
                  <button
                    className="btn btn-danger"
                    type="button"
                    onClick={() => void handleDeactivate(user)}
                  >
                    Deactivate
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
};
