import React from 'react';
import { Shield, Database, Radio, LogOut, Users, ClipboardList } from 'lucide-react';
import { AuthUser, HealthStatus } from '../types';

interface NavbarProps {
  health: HealthStatus | null;
  onRefreshHealth: () => void;
  user: AuthUser;
  onSignOut: () => void;
  onManageUsers: () => void;
  onViewAudit: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  health,
  onRefreshHealth,
  user,
  onSignOut,
  onManageUsers,
  onViewAudit,
}) => {
  const isHealthy = health?.status === 'ok' && health.database === 'connected';
  const readinessLabel = isHealthy
    ? 'Ready'
    : health
      ? 'Unavailable'
      : 'Checking...';

  return (
    <header className="header">
      <div className="logo-group">
        <div className="logo-badge">
          <Shield className="w-6 h-6 text-white" />
        </div>
        <div>
          <div className="logo-title">SupplyChain Sentinel</div>
          <div className="logo-sub">TrustVerify Platform • M.Sc. Cyber Security & Cyber Law</div>
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
        <div
          className={`health-pill ${isHealthy ? '' : 'down'}`}
          onClick={onRefreshHealth}
          style={{ cursor: 'pointer' }}
          title="Click to re-verify backend readiness"
        >
          <span className="health-dot"></span>
          <span>Backend readiness: {readinessLabel}</span>
          <Database style={{ width: '14px', height: '14px', opacity: 0.8 }} />
        </div>

        <button
          className="btn btn-secondary"
          onClick={onRefreshHealth}
          style={{ padding: '6px 12px', fontSize: '12px' }}
        >
          <Radio style={{ width: '13px', height: '13px' }} />
          Probe
        </button>
        <span className="signed-in-user">{user.username}</span>
        {user.role === 'admin' && (
          <>
            <button
              className="btn btn-secondary"
              onClick={onManageUsers}
              style={{ padding: '6px 12px', fontSize: '12px' }}
            >
              <Users style={{ width: '13px', height: '13px' }} />
              Users
            </button>
            <button
              className="btn btn-secondary"
              onClick={onViewAudit}
              style={{ padding: '6px 12px', fontSize: '12px' }}
            >
              <ClipboardList style={{ width: '13px', height: '13px' }} />
              Audit
            </button>
          </>
        )}
        <button
          className="btn btn-secondary"
          onClick={onSignOut}
          style={{ padding: '6px 12px', fontSize: '12px' }}
        >
          <LogOut style={{ width: '13px', height: '13px' }} />
          Sign out
        </button>
      </div>
    </header>
  );
};
