import {
  Supplier,
  SupplierListResponse,
  Component,
  ComponentListResponse,
  SupplierComponentAssociation,
  HealthStatus,
  SupplierStatus,
  ComponentStatus,
  SupplierWriteData,
  ComponentWriteData,
  ComponentVulnerabilityScanResult,
  SupplierRiskAssessment,
  VulnerabilitySummary,
  FullPlatformScanResult,
  HBOMInspectionResult,
  HBOMPlatformAuditSummary,
  AuthUser,
  UserRole,
  AuditEventListResponse,
  SupplierDualRiskResponse,
  DualRiskAssessment,
  EvidenceSummaryResponse,
  EvidenceVerificationResult,
  VexStatement,
  VexIngestResponse,
  VexSummaryResponse,
  FeedSyncRun,
  EpssEnrichmentResult,
  WebhookSubscription,
  ThreatAlert,
  MonitoringCycleResult,
  SignedComplianceCertificate,
  CertificateVerificationResponse,
} from '../types';

const API_ORIGIN = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');
const API_BASE = `${API_ORIGIN}/api/v1`;
const ACCESS_TOKEN_KEY = 'supplychain_access_token';

export function getAccessToken(): string | null {
  return sessionStorage.getItem(ACCESS_TOKEN_KEY);
}

export function setAccessToken(token: string): void {
  sessionStorage.setItem(ACCESS_TOKEN_KEY, token);
}

export function clearAccessToken(): void {
  sessionStorage.removeItem(ACCESS_TOKEN_KEY);
}

async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = getAccessToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);

  const response = await fetch(input, { ...init, headers });
  if (response.status === 401 && String(input).startsWith(API_BASE)) {
    clearAccessToken();
    window.dispatchEvent(new Event('auth-expired'));
  }
  return response;
}

export async function login(username: string, password: string): Promise<string> {
  const body = new URLSearchParams({ username, password });
  const response = await fetch(`${API_BASE}/auth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || `Sign in failed: ${response.statusText}`);
  }
  const data = (await response.json()) as { access_token: string };
  return data.access_token;
}

export async function fetchCurrentUser(): Promise<AuthUser> {
  const response = await apiFetch(`${API_BASE}/auth/me`);
  if (!response.ok) throw new Error('Unable to verify your sign-in. Please sign in again.');
  return response.json();
}

export async function fetchUsers(): Promise<AuthUser[]> {
  const response = await apiFetch(`${API_BASE}/auth/users`);
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch users: ${response.statusText}`);
  }
  return response.json();
}

export async function createUserAccount(data: {
  username: string;
  password: string;
  role: UserRole;
}): Promise<AuthUser> {
  const response = await apiFetch(`${API_BASE}/auth/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to create user: ${response.statusText}`);
  }
  return response.json();
}

export async function deactivateUserAccount(userId: string): Promise<AuthUser> {
  const response = await apiFetch(`${API_BASE}/auth/users/${userId}`, {
    method: 'DELETE',
  });
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to deactivate user: ${response.statusText}`);
  }
  return response.json();
}

export async function fetchAuditEvents(page = 1): Promise<AuditEventListResponse> {
  const response = await apiFetch(`${API_BASE}/audit?page=${page}&page_size=50`);
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch audit log: ${response.statusText}`);
  }
  return response.json();
}

export async function fetchSuppliers(params?: {
  page?: number;
  pageSize?: number;
  search?: string;
  status?: SupplierStatus;
}): Promise<SupplierListResponse> {
  const query = new URLSearchParams();
  if (params?.page) query.set('page', String(params.page));
  if (params?.pageSize) query.set('page_size', String(params.pageSize));
  if (params?.search) query.set('search', params.search);
  if (params?.status) query.set('status', params.status);

  const res = await apiFetch(`${API_BASE}/suppliers?${query.toString()}`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch suppliers: ${res.statusText}`);
  }
  return res.json();
}

export async function createSupplier(data: SupplierWriteData): Promise<Supplier> {
  const res = await apiFetch(`${API_BASE}/suppliers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to create supplier: ${res.statusText}`);
  }
  return res.json();
}

export async function updateSupplier(id: string, data: SupplierWriteData): Promise<Supplier> {
  const res = await apiFetch(`${API_BASE}/suppliers/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to update supplier: ${res.statusText}`);
  }
  return res.json();
}

export async function deleteSupplier(id: string, cascadeOrphans = true): Promise<void> {
  const res = await apiFetch(`${API_BASE}/suppliers/${id}?cascade_orphans=${cascadeOrphans}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to delete supplier: ${res.statusText}`);
  }
}

export async function fetchComponents(params?: {
  page?: number;
  pageSize?: number;
  search?: string;
  componentType?: string;
  status?: ComponentStatus;
}): Promise<ComponentListResponse> {
  const query = new URLSearchParams();
  if (params?.page) query.set('page', String(params.page));
  if (params?.pageSize) query.set('page_size', String(params.pageSize));
  if (params?.search) query.set('search', params.search);
  if (params?.componentType) query.set('component_type', params.componentType);
  if (params?.status) query.set('status', params.status);

  const res = await apiFetch(`${API_BASE}/components?${query.toString()}`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch components: ${res.statusText}`);
  }
  return res.json();
}

export async function createComponent(data: ComponentWriteData): Promise<Component> {
  const res = await apiFetch(`${API_BASE}/components`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to create component: ${res.statusText}`);
  }
  return res.json();
}

export async function updateComponent(id: string, data: ComponentWriteData): Promise<Component> {
  const res = await apiFetch(`${API_BASE}/components/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to update component: ${res.statusText}`);
  }
  return res.json();
}

export async function deleteComponent(id: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/components/${id}`, { method: 'DELETE' });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to delete component: ${res.statusText}`);
  }
}

export async function deleteOrphanComponents(): Promise<{ deleted_count: number }> {
  const res = await apiFetch(`${API_BASE}/components/orphans`, { method: 'DELETE' });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to clear unlinked components: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchSupplierComponents(supplierId: string): Promise<SupplierComponentAssociation[]> {
  const res = await apiFetch(`${API_BASE}/suppliers/${supplierId}/components`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch supplier components: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchComponentSuppliers(componentId: string): Promise<SupplierComponentAssociation[]> {
  const res = await apiFetch(`${API_BASE}/components/${componentId}/suppliers`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch component suppliers: ${res.statusText}`);
  }
  return res.json();
}

export async function linkSupplierComponent(
  supplierId: string,
  data: { component_id: string; supplier_part_number?: string }
): Promise<SupplierComponentAssociation> {
  const res = await apiFetch(`${API_BASE}/suppliers/${supplierId}/components`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to link component: ${res.statusText}`);
  }
  return res.json();
}

export async function unlinkSupplierComponent(supplierId: string, componentId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/suppliers/${supplierId}/components/${componentId}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to remove association: ${res.statusText}`);
  }
}

export async function checkLiveHealth(): Promise<HealthStatus> {
  const res = await fetch(`${API_ORIGIN}/health/live`);
  return res.json();
}

export async function checkReadyHealth(): Promise<HealthStatus> {
  const res = await fetch(`${API_ORIGIN}/health/ready`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Readiness check failed: ${res.statusText}`);
  }
  return res.json();
}

export async function uploadSbomFile(file: File): Promise<any> {
  const formData = new FormData();
  formData.append('file', file);

  const res = await apiFetch(`${API_BASE}/sbom/upload`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to upload SBOM: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchEvidenceVault(): Promise<any[]> {
  const res = await apiFetch(`${API_BASE}/sbom/evidence`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch evidence vault: ${res.statusText}`);
  }
  return res.json();
}

export async function scanComponent(componentId: string): Promise<ComponentVulnerabilityScanResult> {
  const res = await apiFetch(`${API_BASE}/vulnerabilities/scan/${componentId}`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to scan component: ${res.statusText}`);
  }
  return res.json();
}

export async function scanAllComponents(): Promise<FullPlatformScanResult> {
  const res = await apiFetch(`${API_BASE}/vulnerabilities/scan-all`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to run platform scan: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchVulnerabilitySummary(): Promise<VulnerabilitySummary> {
  const res = await apiFetch(`${API_BASE}/vulnerabilities/summary`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch vulnerability summary: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchSupplierRisk(supplierId: string): Promise<SupplierRiskAssessment> {
  const res = await apiFetch(`${API_BASE}/vulnerabilities/supplier/${supplierId}`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch supplier risk assessment: ${res.statusText}`);
  }
  return res.json();
}

export async function inspectHardwareComponent(componentId: string): Promise<HBOMInspectionResult> {
  const res = await apiFetch(`${API_BASE}/hbom/inspect/${componentId}`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to inspect HBOM component: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchHbomAuditSummary(): Promise<HBOMPlatformAuditSummary> {
  const res = await apiFetch(`${API_BASE}/hbom/summary`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch HBOM audit summary: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchSupplierDualRisk(supplierId: string): Promise<SupplierDualRiskResponse> {
  const res = await apiFetch(`${API_BASE}/dual-risk/supplier/${supplierId}`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch dual-risk assessment: ${res.statusText}`);
  }
  return res.json();
}

export async function reevaluateSupplierDualRisk(
  supplierId: string,
  triggerEvent: string = 'MANUAL_AUDIT_TRIGGER'
): Promise<DualRiskAssessment> {
  const res = await apiFetch(`${API_BASE}/dual-risk/supplier/${supplierId}/reevaluate?trigger_event=${encodeURIComponent(triggerEvent)}`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to re-evaluate dual risk: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchEvidenceSummary(): Promise<EvidenceSummaryResponse> {
  const res = await apiFetch(`${API_BASE}/evidence`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch evidence summary: ${res.statusText}`);
  }
  return res.json();
}

export async function verifySingleEvidence(evidenceId: string): Promise<EvidenceVerificationResult> {
  const res = await apiFetch(`${API_BASE}/evidence/${evidenceId}/verify`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to verify evidence integrity: ${res.statusText}`);
  }
  return res.json();
}

export async function verifyAllEvidence(): Promise<EvidenceVerificationResult[]> {
  const res = await apiFetch(`${API_BASE}/evidence/verify-all`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to verify all evidence: ${res.statusText}`);
  }
  return res.json();
}

// ==========================================
// Review 2: VEX Exploitability Engine API
// ==========================================
export async function uploadVexFile(file: File, supplierId?: string): Promise<VexIngestResponse> {
  const formData = new FormData();
  formData.append('file', file);
  const query = supplierId ? `?supplier_id=${encodeURIComponent(supplierId)}` : '';
  const res = await apiFetch(`${API_BASE}/vex/upload${query}`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to upload VEX document: ${res.statusText}`);
  }
  return res.json();
}

export async function ingestVexJson(
  payload: Record<string, unknown>,
  supplierId?: string
): Promise<VexIngestResponse> {
  const query = supplierId ? `?supplier_id=${encodeURIComponent(supplierId)}` : '';
  const res = await apiFetch(`${API_BASE}/vex/ingest-json${query}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to ingest VEX JSON: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchVexStatements(): Promise<VexStatement[]> {
  const res = await apiFetch(`${API_BASE}/vex/statements`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch VEX statements: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchVexSummary(): Promise<VexSummaryResponse> {
  const res = await apiFetch(`${API_BASE}/vex/summary`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch VEX summary: ${res.statusText}`);
  }
  return res.json();
}

// ==========================================
// Review 2: NVD 2.0 / OSV / EPSS Threat Feeds
// ==========================================
export async function syncThreatFeeds(options?: {
  live_network?: boolean;
  include_nvd?: boolean;
  include_osv?: boolean;
  include_epss?: boolean;
}): Promise<FeedSyncRun> {
  const res = await apiFetch(`${API_BASE}/threat-feeds/sync`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      live_network: options?.live_network ?? true,
      include_nvd: options?.include_nvd ?? true,
      include_osv: options?.include_osv ?? true,
      include_epss: options?.include_epss ?? true,
    }),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to sync threat feeds: ${res.statusText}`);
  }
  return res.json();
}

export async function enrichEpssVectors(liveNetwork = true): Promise<EpssEnrichmentResult> {
  const res = await apiFetch(`${API_BASE}/threat-feeds/enrich-epss?live_network=${liveNetwork}`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to enrich EPSS vectors: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchFeedSyncHistory(): Promise<FeedSyncRun[]> {
  const res = await apiFetch(`${API_BASE}/threat-feeds/history`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to load feed sync history: ${res.statusText}`);
  }
  return res.json();
}

// ==========================================
// Review 2: Continuous Monitoring & Webhooks
// ==========================================
export async function runMonitoringCycle(options?: {
  live_network?: boolean;
  dispatch_webhooks?: boolean;
  default_trust_threshold?: number;
}): Promise<MonitoringCycleResult> {
  const res = await apiFetch(`${API_BASE}/monitoring/run-cycle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      live_network: options?.live_network ?? false,
      dispatch_webhooks: options?.dispatch_webhooks ?? true,
      default_trust_threshold: options?.default_trust_threshold ?? 70.0,
    }),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to run monitoring sweep: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchThreatAlerts(): Promise<ThreatAlert[]> {
  const res = await apiFetch(`${API_BASE}/monitoring/alerts`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch threat alerts: ${res.statusText}`);
  }
  return res.json();
}

export async function acknowledgeThreatAlert(alertId: string): Promise<ThreatAlert> {
  const res = await apiFetch(`${API_BASE}/monitoring/alerts/${alertId}/acknowledge`, {
    method: 'PATCH',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to acknowledge alert: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchWebhooks(): Promise<WebhookSubscription[]> {
  const res = await apiFetch(`${API_BASE}/monitoring/webhooks`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to fetch webhook subscriptions: ${res.statusText}`);
  }
  return res.json();
}

export async function createWebhook(data: {
  name: string;
  target_url: string;
  secret_token?: string;
  min_trust_threshold: number;
}): Promise<WebhookSubscription> {
  const res = await apiFetch(`${API_BASE}/monitoring/webhooks`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...data,
      alert_on_tamper: true,
      alert_on_critical_cve: true,
    }),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to create webhook: ${res.statusText}`);
  }
  return res.json();
}

export async function deleteWebhook(subscriptionId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/monitoring/webhooks/${subscriptionId}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to delete webhook: ${res.statusText}`);
  }
}

// ==========================================
// Review 2: Signed Compliance Certificates
// ==========================================
export async function fetchSupplierCertificateJson(
  supplierId: string
): Promise<SignedComplianceCertificate> {
  const res = await apiFetch(`${API_BASE}/certificates/supplier/${supplierId}/json`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to generate compliance certificate: ${res.statusText}`);
  }
  return res.json();
}

export async function downloadSupplierCertificatePdf(
  supplierId: string,
  supplierCode: string
): Promise<void> {
  const res = await apiFetch(`${API_BASE}/certificates/supplier/${supplierId}/pdf`);
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to download PDF certificate: ${res.statusText}`);
  }
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `TrustVerify_Compliance_65B_${supplierCode}.pdf`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}

export async function verifyComplianceCertificate(
  signedCert: SignedComplianceCertificate
): Promise<CertificateVerificationResponse> {
  const res = await apiFetch(`${API_BASE}/certificates/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(signedCert),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to verify certificate: ${res.statusText}`);
  }
  return res.json();
}
