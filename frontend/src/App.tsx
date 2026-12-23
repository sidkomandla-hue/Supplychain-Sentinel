import React, { useState, useEffect } from 'react';
import { LayoutDashboard, Building2, Cpu, Network, ShieldCheck, Radar } from 'lucide-react';
import { Navbar } from './components/Navbar';
import { StatsOverview } from './components/StatsOverview';
import { SupplierList } from './components/SupplierList';
import { ComponentList } from './components/ComponentList';
import { RelationshipMapper } from './components/RelationshipMapper';
import { ComplianceView } from './components/ComplianceView';
import { SecurityOpsCenter } from './components/SecurityOpsCenter';
import { TabGuide } from './components/TabGuide';
import { AddSupplierModal } from './components/AddSupplierModal';
import { AddComponentModal } from './components/AddComponentModal';
import { LinkComponentModal } from './components/LinkComponentModal';
import { LoginPage } from './components/LoginPage';
import { UserManagementPanel } from './components/UserManagementPanel';
import { AuditLogPanel } from './components/AuditLogPanel';
import {
  AuthUser,
  Supplier,
  Component,
  HealthStatus,
  SupplierStatus,
  ComponentStatus,
  VulnerabilitySummary,
  HBOMPlatformAuditSummary,
} from './types';
import {
  fetchSuppliers,
  createSupplier,
  updateSupplier,
  deleteSupplier,
  fetchComponents,
  createComponent,
  updateComponent,
  deleteComponent,
  deleteOrphanComponents,
  linkSupplierComponent,
  checkReadyHealth,
  fetchVulnerabilitySummary,
  fetchHbomAuditSummary,
  scanAllComponents,
  clearAccessToken,
  fetchCurrentUser,
  getAccessToken,
  login,
  setAccessToken,
} from './services/api';

type Tab = 'overview' | 'suppliers' | 'components' | 'mapper' | 'compliance' | 'secops';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authChecking, setAuthChecking] = useState(() => Boolean(getAccessToken()));
  const [isUserManagementOpen, setIsUserManagementOpen] = useState(false);
  const [isAuditLogOpen, setIsAuditLogOpen] = useState(false);

  // Data states
  const [suppliers, setSuppliers] = useState<Supplier[]>([]);
  const [components, setComponents] = useState<Component[]>([]);
  const [totalSuppliers, setTotalSuppliers] = useState(0);
  const [totalComponents, setTotalComponents] = useState(0);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [vulnSummary, setVulnSummary] = useState<VulnerabilitySummary | null>(null);
  const [hbomSummary, setHbomSummary] = useState<HBOMPlatformAuditSummary | null>(null);
  const [isScanningFleet, setIsScanningFleet] = useState(false);

  // Filters & search
  const [supplierSearch, setSupplierSearch] = useState('');
  const [supplierStatusFilter, setSupplierStatusFilter] = useState<SupplierStatus | 'all'>('all');
  const [componentSearch, setComponentSearch] = useState('');
  const [componentStatusFilter, setComponentStatusFilter] = useState<ComponentStatus | 'all'>('all');

  // Modals
  const [isAddSupplierOpen, setIsAddSupplierOpen] = useState(false);
  const [isAddComponentOpen, setIsAddComponentOpen] = useState(false);
  const [supplierBeingEdited, setSupplierBeingEdited] = useState<Supplier | undefined>();
  const [componentBeingEdited, setComponentBeingEdited] = useState<Component | undefined>();
  const [isLinkModalOpen, setIsLinkModalOpen] = useState(false);
  const [preselectedSupplierId, setPreselectedSupplierId] = useState<string | undefined>(undefined);

  useEffect(() => {
    let active = true;
    const handleAuthExpired = () => {
      setAuthUser(null);
      setAuthChecking(false);
    };
    window.addEventListener('auth-expired', handleAuthExpired);

    if (getAccessToken()) {
      fetchCurrentUser()
        .then((user) => {
          if (active) setAuthUser(user);
        })
        .catch(() => clearAccessToken())
        .finally(() => {
          if (active) setAuthChecking(false);
        });
    } else {
      setAuthChecking(false);
    }

    return () => {
      active = false;
      window.removeEventListener('auth-expired', handleAuthExpired);
    };
  }, []);

  // Load protected data after the current session is verified.
  useEffect(() => {
    if (!authUser) return;
    loadHealth();
    loadSuppliers();
    loadComponents();
    loadVulnSummary();
    loadHbomSummary();
  }, [authUser]);

  // Reload suppliers on search or filter change
  useEffect(() => {
    if (authUser) loadSuppliers();
  }, [authUser, supplierSearch, supplierStatusFilter]);

  // Reload components on search or filter change
  useEffect(() => {
    if (authUser) loadComponents();
  }, [authUser, componentSearch, componentStatusFilter]);

  const loadHealth = async () => {
    try {
      const res = await checkReadyHealth();
      setHealth(res);
    } catch {
      setHealth({ status: 'error', database: 'unavailable' });
    }
  };

  const loadSuppliers = async () => {
    try {
      const res = await fetchSuppliers({
        search: supplierSearch || undefined,
        status: supplierStatusFilter === 'all' ? undefined : supplierStatusFilter,
        pageSize: 50,
      });
      setSuppliers(res.items);
      setTotalSuppliers(res.total);
    } catch (err) {
      console.error('Failed to load suppliers:', err);
    }
  };

  const loadComponents = async () => {
    try {
      const res = await fetchComponents({
        search: componentSearch || undefined,
        status: componentStatusFilter === 'all' ? undefined : componentStatusFilter,
        pageSize: 50,
      });
      setComponents(res.items);
      setTotalComponents(res.total);
    } catch (err) {
      console.error('Failed to load components:', err);
    }
  };

  const loadVulnSummary = async () => {
    try {
      const res = await fetchVulnerabilitySummary();
      setVulnSummary(res);
    } catch (err) {
      console.error('Failed to load vulnerability summary:', err);
    }
  };

  const loadHbomSummary = async () => {
    try {
      const res = await fetchHbomAuditSummary();
      setHbomSummary(res);
    } catch (err) {
      console.error('Failed to load HBOM summary:', err);
    }
  };

  const handleRunGlobalScan = async () => {
    try {
      setIsScanningFleet(true);
      await scanAllComponents();
      await loadVulnSummary();
      await loadComponents();
      await loadSuppliers();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Global scan failed');
    } finally {
      setIsScanningFleet(false);
    }
  };

  const handleSaveSupplier = async (data: Parameters<typeof createSupplier>[0]) => {
    if (supplierBeingEdited) {
      await updateSupplier(supplierBeingEdited.id, data);
    } else {
      await createSupplier(data);
    }
    await loadSuppliers();
  };

  const handleDeleteSupplier = async (id: string) => {
    await deleteSupplier(id, true);
    await Promise.all([
      loadSuppliers(),
      loadComponents(),
      loadVulnSummary(),
      loadHbomSummary(),
    ]);
  };

  const handleSaveComponent = async (data: Parameters<typeof createComponent>[0]) => {
    if (componentBeingEdited) {
      await updateComponent(componentBeingEdited.id, data);
    } else {
      await createComponent(data);
    }
    await Promise.all([loadComponents(), loadVulnSummary(), loadHbomSummary()]);
  };

  const handleDeleteComponent = async (id: string) => {
    await deleteComponent(id);
    await Promise.all([loadComponents(), loadVulnSummary(), loadHbomSummary()]);
  };

  const handleClearOrphanComponents = async (): Promise<number> => {
    const res = await deleteOrphanComponents();
    await Promise.all([loadComponents(), loadVulnSummary(), loadHbomSummary()]);
    return res.deleted_count;
  };

  const handleLinkComponent = async (supplierId: string, componentId: string, partNumber?: string) => {
    await linkSupplierComponent(supplierId, {
      component_id: componentId,
      supplier_part_number: partNumber,
    });
    await loadSuppliers();
    await loadComponents();
  };

  const openLinkModalForSupplier = (supplierId: string) => {
    setPreselectedSupplierId(supplierId);
    setIsLinkModalOpen(true);
  };

  const handleLogin = async (username: string, password: string) => {
    const token = await login(username, password);
    setAccessToken(token);
    try {
      setAuthUser(await fetchCurrentUser());
    } catch (error) {
      clearAccessToken();
      throw error;
    }
  };

  if (authChecking) {
    return <main className="login-page"><p role="status">Verifying session...</p></main>;
  }

  if (!authUser) {
    return <LoginPage onLogin={handleLogin} />;
  }

  const canWriteSupplyChain = authUser.role !== 'viewer';

  return (
    <div>
      <Navbar
        health={health}
        onRefreshHealth={loadHealth}
        user={authUser}
        onManageUsers={() => setIsUserManagementOpen(true)}
        onViewAudit={() => setIsAuditLogOpen(true)}
        onSignOut={() => {
          clearAccessToken();
          setAuthUser(null);
        }}
      />

      <main className="container">
        {/* Navigation Tabs */}
        <div className="tab-bar">
          <button
            className={`tab-btn ${activeTab === 'overview' ? 'active' : ''}`}
            onClick={() => setActiveTab('overview')}
          >
            <LayoutDashboard style={{ width: '16px', height: '16px' }} />
            Dashboard Overview
          </button>
          <button
            className={`tab-btn ${activeTab === 'suppliers' ? 'active' : ''}`}
            onClick={() => setActiveTab('suppliers')}
          >
            <Building2 style={{ width: '16px', height: '16px' }} />
            Supplier Directory ({totalSuppliers})
          </button>
          <button
            className={`tab-btn ${activeTab === 'components' ? 'active' : ''}`}
            onClick={() => setActiveTab('components')}
          >
            <Cpu style={{ width: '16px', height: '16px' }} />
            Component Catalog ({totalComponents})
          </button>
          <button
            className={`tab-btn ${activeTab === 'mapper' ? 'active' : ''}`}
            onClick={() => setActiveTab('mapper')}
          >
            <Network style={{ width: '16px', height: '16px' }} />
            Blast Radius & Tracing
          </button>
          <button
            className={`tab-btn ${activeTab === 'compliance' ? 'active' : ''}`}
            onClick={() => setActiveTab('compliance')}
          >
            <ShieldCheck style={{ width: '16px', height: '16px' }} />
            Standards & Compliance
          </button>
          <button
            className={`tab-btn ${activeTab === 'secops' ? 'active' : ''}`}
            onClick={() => setActiveTab('secops')}
          >
            <Radar style={{ width: '16px', height: '16px' }} />
            SOC Threat Ops &amp; Certificates
          </button>
        </div>

        <TabGuide tab={activeTab} />

        {/* Tab 1: Overview */}
        {activeTab === 'overview' && (
          <div>
            <StatsOverview
              suppliers={suppliers}
              components={components}
              totalSupplierCount={totalSuppliers}
              totalComponentCount={totalComponents}
              vulnSummary={vulnSummary}
              hbomSummary={hbomSummary}
              onRunGlobalScan={canWriteSupplyChain ? handleRunGlobalScan : undefined}
              isScanningFleet={isScanningFleet}
            />

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px', marginBottom: '24px' }}>
              {/* Quick Actions */}
              <div className="card">
                <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', marginBottom: '12px' }}>
                  Quick Operational Actions
                </h3>
                {canWriteSupplyChain && <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                  <button className="btn" onClick={() => {
                    setSupplierBeingEdited(undefined);
                    setIsAddSupplierOpen(true);
                  }}>
                    + Register Supplier
                  </button>
                  <button className="btn btn-secondary" onClick={() => {
                    setComponentBeingEdited(undefined);
                    setIsAddComponentOpen(true);
                  }}>
                    + Catalog Component
                  </button>
                  <button
                    className="btn btn-secondary"
                    onClick={() => {
                      setPreselectedSupplierId(undefined);
                      setIsLinkModalOpen(true);
                    }}
                  >
                    + Map Supply Chain Link
                  </button>
                </div>}
              </div>

              {/* Security Telemetry */}
              <div className="card">
                <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff', marginBottom: '12px' }}>
                  System Status & Controls
                </h3>
                <div style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: '1.6' }}>
                  <div>
                    Database readiness:{' '}
                    <strong style={{ color: health?.status === 'ok' ? '#34d399' : '#f87171' }}>
                      {health?.status === 'ok'
                        ? health.database ?? 'API available'
                        : health?.status === 'error'
                          ? 'Unavailable'
                          : 'Checking...'}
                    </strong>
                  </div>
                  <div>Referential protection: <strong style={{ color: '#38bdf8' }}>Related records cannot be deleted</strong></div>
                  <div>Standards mapping: <strong style={{ color: '#a78bfa' }}>Informational; not a compliance certification</strong></div>
                </div>
              </div>
            </div>

            {/* Recent Suppliers Preview */}
            <div style={{ marginBottom: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <h3 style={{ fontSize: '16px', fontWeight: 'bold', color: '#fff' }}>Registered Suppliers</h3>
                <button
                  className="btn btn-secondary"
                  style={{ padding: '4px 10px', fontSize: '12px' }}
                  onClick={() => setActiveTab('suppliers')}
                >
                  View All ({totalSuppliers}) →
                </button>
              </div>
              <SupplierList
                suppliers={suppliers.slice(0, 5)}
                search=""
                onSearchChange={() => {}}
                statusFilter="all"
                onStatusFilterChange={() => {}}
                onOpenAddModal={() => {
                  setSupplierBeingEdited(undefined);
                  setIsAddSupplierOpen(true);
                }}
                onEditSupplier={(supplier) => {
                  setSupplierBeingEdited(supplier);
                  setIsAddSupplierOpen(true);
                }}
                onOpenLinkModal={openLinkModalForSupplier}
                onDeleteSupplier={handleDeleteSupplier}
                onRefresh={loadSuppliers}
                canWrite={canWriteSupplyChain}
              />
            </div>
          </div>
        )}

        {/* Tab 2: Supplier Directory */}
        {activeTab === 'suppliers' && (
          <SupplierList
            suppliers={suppliers}
            search={supplierSearch}
            onSearchChange={setSupplierSearch}
            statusFilter={supplierStatusFilter}
            onStatusFilterChange={setSupplierStatusFilter}
            onOpenAddModal={() => {
              setSupplierBeingEdited(undefined);
              setIsAddSupplierOpen(true);
            }}
            onEditSupplier={(supplier) => {
              setSupplierBeingEdited(supplier);
              setIsAddSupplierOpen(true);
            }}
            onOpenLinkModal={openLinkModalForSupplier}
            onDeleteSupplier={handleDeleteSupplier}
            onRefresh={loadSuppliers}
            canWrite={canWriteSupplyChain}
          />
        )}

        {/* Tab 3: Component Catalog */}
        {activeTab === 'components' && (
          <ComponentList
            components={components}
            search={componentSearch}
            onSearchChange={setComponentSearch}
            statusFilter={componentStatusFilter}
            onStatusFilterChange={setComponentStatusFilter}
            onOpenAddModal={() => {
              setComponentBeingEdited(undefined);
              setIsAddComponentOpen(true);
            }}
            onEditComponent={(component) => {
              setComponentBeingEdited(component);
              setIsAddComponentOpen(true);
            }}
            onDeleteComponent={handleDeleteComponent}
            onClearOrphans={handleClearOrphanComponents}
            onScanCompleted={loadVulnSummary}
            canWrite={canWriteSupplyChain}
          />
        )}

        {/* Tab 4: Blast Radius & Tracing */}
        {activeTab === 'mapper' && (
          <RelationshipMapper
            suppliers={suppliers}
            components={components}
            onOpenLinkModal={openLinkModalForSupplier}
            canWrite={canWriteSupplyChain}
          />
        )}

        {/* Tab 5: Standards & Compliance */}
        {activeTab === 'compliance' && (
          <ComplianceView
            canWrite={canWriteSupplyChain}
            onDataIngested={() => {
              loadSuppliers();
              loadComponents();
              loadVulnSummary();
              loadHbomSummary();
            }}
          />
        )}

        {/* Tab 6: SOC Threat Ops, VEX, Monitoring & Signed Certificates */}
        {activeTab === 'secops' && (
          <SecurityOpsCenter
            suppliers={suppliers}
            canWrite={canWriteSupplyChain}
            isAdmin={authUser.role === 'admin'}
            onDataUpdated={() => {
              loadSuppliers();
              loadComponents();
              loadVulnSummary();
            }}
          />
        )}
      </main>

      {authUser.role === 'admin' && isUserManagementOpen && (
        <UserManagementPanel
          currentUser={authUser}
          onClose={() => setIsUserManagementOpen(false)}
        />
      )}
      {authUser.role === 'admin' && isAuditLogOpen && (
        <AuditLogPanel onClose={() => setIsAuditLogOpen(false)} />
      )}

      {/* Modals */}
      <AddSupplierModal
        isOpen={isAddSupplierOpen}
        initialSupplier={supplierBeingEdited}
        onClose={() => {
          setIsAddSupplierOpen(false);
          setSupplierBeingEdited(undefined);
        }}
        onSubmit={handleSaveSupplier}
      />

      <AddComponentModal
        isOpen={isAddComponentOpen}
        initialComponent={componentBeingEdited}
        onClose={() => {
          setIsAddComponentOpen(false);
          setComponentBeingEdited(undefined);
        }}
        onSubmit={handleSaveComponent}
      />

      <LinkComponentModal
        isOpen={isLinkModalOpen}
        onClose={() => setIsLinkModalOpen(false)}
        suppliers={suppliers}
        components={components}
        preselectedSupplierId={preselectedSupplierId}
        onLink={handleLinkComponent}
      />
    </div>
  );
};

export default App;
