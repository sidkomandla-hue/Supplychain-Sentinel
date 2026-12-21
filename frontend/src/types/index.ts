export type SupplierStatus = 'active' | 'inactive' | 'under_review';
export type ComponentStatus = 'active' | 'deprecated' | 'retired';
export type SupplierComponentStatus = 'active' | 'inactive';
export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface Supplier {
  id: string;
  supplier_code: string;
  legal_name: string;
  description?: string | null;
  country?: string | null;
  website?: string | null;
  contact_email?: string | null;
  status: SupplierStatus;
  created_at: string;
  updated_at: string;
}

export interface SupplierWriteData {
  supplier_code: string;
  legal_name: string;
  description?: string | null;
  country?: string | null;
  website?: string | null;
  contact_email?: string | null;
  status: SupplierStatus;
}

export interface Component {
  id: string;
  component_name: string;
  component_type: string;
  manufacturer?: string | null;
  part_number?: string | null;
  version?: string | null;
  description?: string | null;
  status: ComponentStatus;
  created_at: string;
  updated_at: string;
}

export interface ComponentWriteData {
  component_name: string;
  component_type: string;
  manufacturer?: string | null;
  part_number?: string | null;
  version?: string | null;
  description?: string | null;
  status: ComponentStatus;
}

export interface SupplierComponentAssociation {
  id: string;
  supplier_id: string;
  component_id: string;
  supplier_part_number?: string | null;
  status: SupplierComponentStatus;
  created_at: string;
  updated_at: string;
  component?: Component;
  supplier?: Supplier;
}

export interface SupplierListResponse {
  items: Supplier[];
  page: number;
  page_size: number;
  total: number;
}

export interface ComponentListResponse {
  items: Component[];
  page: number;
  page_size: number;
  total: number;
}

export interface HealthStatus {
  status: string;
  database?: string;
  service?: string;
}

export interface AuthUser {
  id: string;
  username: string;
  role: UserRole;
  is_admin: boolean;
  is_active: boolean;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  actor_id: string | null;
  action: 'create' | 'update' | 'delete';
  target_type: string;
  target_id: string;
  created_at: string;
}

export interface AuditEventListResponse {
  items: AuditEvent[];
  page: number;
  page_size: number;
  total: number;
}

export interface IngestedComponentSummary {
  id: string;
  component_name: string;
  component_type: string;
  manufacturer?: string | null;
  part_number?: string | null;
  version?: string | null;
  status: string;
  is_new: boolean;
}

export interface SBOMIngestResponse {
  filename: string;
  sha256_checksum: string;
  format_detected: string;
  spec_version?: string | null;
  supplier_id: string;
  supplier_code: string;
  supplier_name: string;
  total_components_detected: number;
  components_created: number;
  components_existing: number;
  associations_created: number;
  evidence_path: string;
  ingested_components: IngestedComponentSummary[];
  ingested_at: string;
}

export interface EvidenceFileItem {
  filename: string;
  sha256_checksum: string;
  file_size_bytes: number;
  stored_at: string;
}

export interface VulnerabilityRead {
  id: string;
  component_id: string;
  cve_id: string;
  summary: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvss_score: number;
  fixed_version?: string | null;
  advisory_url?: string | null;
  created_at: string;
}

export interface ComponentVulnerabilityScanResult {
  component_id: string;
  component_name: string;
  component_type: string;
  version?: string | null;
  manufacturer?: string | null;
  part_number?: string | null;
  status: string;
  vulnerabilities: VulnerabilityRead[];
  risk_score: number;
  risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL';
  remediation_advice: string;
  scanned_at: string;
}

export interface SupplierRiskAssessment {
  supplier_id: string;
  supplier_code: string;
  supplier_name: string;
  status: string;
  country?: string | null;
  trust_score: number;
  trust_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  total_components_supplied: number;
  vulnerable_components_count: number;
  critical_cve_count: number;
  high_cve_count: number;
  medium_cve_count: number;
  risk_summary: string;
  evaluated_at: string;
}

export interface VulnerabilitySummary {
  total_scanned_components: number;
  total_vulnerabilities_detected: number;
  critical_severity_count: number;
  high_severity_count: number;
  medium_severity_count: number;
  low_severity_count: number;
  average_platform_trust_score: number;
  most_vulnerable_supplier?: string | null;
  evaluated_at: string;
}

export interface FullPlatformScanResult {
  components_scanned: number;
  new_vulnerabilities_found: number;
  platform_risk_summary: VulnerabilitySummary;
  scan_timestamp: string;
}

export interface HBOMInspectionResult {
  component_id: string;
  component_name: string;
  component_type: string;
  manufacturer?: string | null;
  part_number?: string | null;
  version?: string | null;
  supplier_name?: string | null;
  supplier_country?: string | null;
  sourcing_channel: 'AUTHORIZED_OEM' | 'AUTHORIZED_DISTRIBUTOR' | 'SECONDARY_BROKER';
  counterfeit_risk_score: number;
  counterfeit_risk_level: 'MINIMAL' | 'LOW' | 'MEDIUM' | 'HIGH';
  provenance_integrity: 'VERIFIED' | 'PARTIAL' | 'UNVERIFIED';
  hardware_security_features: string[];
  tampering_safeguards_advice: string;
  inspected_at: string;
}

export interface HBOMPlatformAuditSummary {
  total_hardware_components: number;
  total_firmware_components: number;
  authorized_sourcing_ratio: number;
  high_counterfeit_risk_count: number;
  inspected_at: string;
}

export interface DualRiskAssessment {
  supplier_id: string;
  supplier_code: string;
  supplier_name: string;
  status: string;
  country?: string | null;
  security_risk_score: number;
  evidence_confidence_score: number;
  evidence_freshness_score: number;
  quadrant: 'VERIFIED_THREAT' | 'DECEPTIVE_BLIND_SPOT' | 'SUSPECTED_DANGER' | 'VERIFIED_ASSURANCE';
  quadrant_label: string;
  quadrant_description: string;
  explanation_narrative: string;
  action_recommendation: string;
  total_components: number;
  vulnerable_components: number;
  critical_cve_count: number;
  evidence_files_count: number;
  expired_evidence_count: number;
  evaluated_at: string;
}

export interface RiskTimelinePoint {
  id: string;
  risk_score: number;
  confidence_score: number;
  freshness_score: number;
  quadrant: string;
  trigger_event: string;
  explanation_narrative: string;
  recorded_at: string;
}

export interface SupplierDualRiskResponse {
  current_assessment: DualRiskAssessment;
  timeline: RiskTimelinePoint[];
}

export interface EvidenceRecordItem {
  id: string;
  supplier_id?: string | null;
  component_id?: string | null;
  evidence_type: string;
  title: string;
  file_path: string;
  sha256_checksum: string;
  file_size_bytes: number;
  submitted_by: string;
  validity_days_ttl: number;
  submitted_at: string;
  last_verified_at: string;
  integrity_status: string;
  freshness_score: number;
  is_expired: boolean;
}

export interface EvidenceVerificationResult {
  evidence_id: string;
  title: string;
  sha256_checksum: string;
  is_valid: boolean;
  integrity_status: string;
  message: string;
  verified_at: string;
}

export interface EvidenceSummaryResponse {
  total_evidence_files: number;
  verified_authentic_count: number;
  tampered_or_missing_count: number;
  average_freshness_score: number;
  stale_or_expired_count: number;
  items: EvidenceRecordItem[];
}

export interface VexStatement {
  id: string;
  supplier_id?: string | null;
  component_id?: string | null;
  evidence_id?: string | null;
  cve_id: string;
  product_name: string;
  vex_format: string;
  status: string;
  justification?: string | null;
  impact_statement?: string | null;
  action_statement?: string | null;
  document_id?: string | null;
  author?: string | null;
  sha256_checksum?: string | null;
  stated_at: string;
  created_at: string;
}

export interface VexIngestResponse {
  vex_format: string;
  document_id?: string | null;
  author?: string | null;
  sha256_checksum: string;
  evidence_file_path: string;
  statements_ingested: number;
  components_matched: number;
  mitigated_cves_count: number;
  suppliers_reevaluated: string[];
  statements: VexStatement[];
  ingested_at: string;
}

export interface VexSummaryResponse {
  total_statements: number;
  not_affected_count: number;
  fixed_count: number;
  affected_count: number;
  under_investigation_count: number;
  openvex_count: number;
  cyclonedx_vex_count: number;
  mitigated_cves_count: number;
  evaluated_at: string;
}

export interface FeedSyncRun {
  id: string;
  feed_source: string;
  status: string;
  components_checked: number;
  cves_ingested: number;
  epss_enriched: number;
  details?: string | null;
  started_at: string;
  completed_at: string;
}

export interface EpssEnrichmentResult {
  vulnerabilities_checked: number;
  epss_enriched_count: number;
  kev_flagged_count: number;
  high_exploit_probability_count: number;
  enriched_at: string;
}

export interface WebhookSubscription {
  id: string;
  name: string;
  target_url: string;
  min_trust_threshold: number;
  alert_on_tamper: boolean;
  alert_on_critical_cve: boolean;
  is_active: boolean;
  created_at: string;
}

export interface ThreatAlert {
  id: string;
  alert_type: string;
  severity: string;
  supplier_id?: string | null;
  component_id?: string | null;
  title: string;
  message: string;
  webhook_delivery_status: string;
  acknowledged: boolean;
  created_at: string;
}

export interface MonitoringCycleResult {
  suppliers_evaluated: number;
  components_scanned: number;
  evidence_checked: number;
  tampered_evidence_found: number;
  alerts_generated: number;
  webhooks_dispatched: number;
  webhooks_failed: number;
  alerts: ThreatAlert[];
  executed_at: string;
}

export interface ControlAlignmentItem {
  framework: string;
  control_id: string;
  control_name: string;
  status: 'PASS' | 'WARN' | 'FAIL';
  evidence_note: string;
}

export interface EvidenceDigestItem {
  evidence_id: string;
  title: string;
  evidence_type: string;
  sha256_checksum: string;
  integrity_status: string;
  freshness_score: number;
  submitted_at: string;
}

export interface ComplianceCertificatePayload {
  certificate_id: string;
  issued_at: string;
  issuer: string;
  issued_by_user: string;
  supplier_id: string;
  supplier_code: string;
  supplier_name: string;
  supplier_status: string;
  country?: string | null;
  trust_score: number;
  trust_grade: string;
  security_risk_score: number;
  evidence_confidence_score: number;
  evidence_freshness_score: number;
  dual_axis_quadrant: string;
  explanation_narrative: string;
  total_components: number;
  vulnerable_components: number;
  active_critical_cves: number;
  kev_vulnerabilities: number;
  vex_mitigated_cves: number;
  overall_compliance_verdict: string;
  section_65b_statement: string;
  controls: ControlAlignmentItem[];
  evidence_chain_of_custody: EvidenceDigestItem[];
}

export interface SignedComplianceCertificate {
  attestation: ComplianceCertificatePayload;
  signature_algorithm: string;
  payload_sha256: string;
  signature: string;
}

export interface CertificateVerificationResponse {
  certificate_id: string;
  is_authentic: boolean;
  status: string;
  expected_payload_sha256: string;
  provided_payload_sha256: string;
  message: string;
  verified_at: string;
}
