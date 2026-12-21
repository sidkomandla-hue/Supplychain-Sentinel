import React from 'react';
import { Building2, Cpu, ShieldAlert, Award, Flame, RefreshCw, Warehouse } from 'lucide-react';
import { Supplier, Component, VulnerabilitySummary, HBOMPlatformAuditSummary } from '../types';

interface StatsOverviewProps {
  suppliers: Supplier[];
  components: Component[];
  totalSupplierCount: number;
  totalComponentCount: number;
  vulnSummary?: VulnerabilitySummary | null;
  hbomSummary?: HBOMPlatformAuditSummary | null;
  onRunGlobalScan?: () => Promise<void>;
  isScanningFleet?: boolean;
}

export const StatsOverview: React.FC<StatsOverviewProps> = ({
  suppliers: _suppliers,
  components: _components,
  totalSupplierCount,
  totalComponentCount,
  vulnSummary,
  hbomSummary,
  onRunGlobalScan,
  isScanningFleet,
}) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="stats-grid">
        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div className="stat-title">Tracked Suppliers</div>
              <div className="stat-value">{totalSupplierCount}</div>
            </div>
            <Building2 style={{ color: '#38bdf8', opacity: 0.8 }} />
          </div>
          <div className="stat-desc">Authoritative third-party vendor entities</div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div className="stat-title">Cataloged Components</div>
              <div className="stat-value">{totalComponentCount}</div>
            </div>
            <Cpu style={{ color: '#818cf8', opacity: 0.8 }} />
          </div>
          <div className="stat-desc">Hardware parts, libraries & firmware</div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div className="stat-title">Average Trust Index</div>
              <div
                className="stat-value"
                style={{
                  color:
                    !vulnSummary || vulnSummary.average_platform_trust_score >= 80
                      ? '#34d399'
                      : vulnSummary.average_platform_trust_score >= 60
                      ? '#fbbf24'
                      : '#f87171',
                }}
              >
                {totalSupplierCount === 0
                  ? '--'
                  : vulnSummary
                  ? `${vulnSummary.average_platform_trust_score}%`
                  : '--'}
              </div>
            </div>
            <Award style={{ color: '#34d399', opacity: 0.8 }} />
          </div>
          <div className="stat-desc">Platform-wide composite supplier trustworthiness</div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div className="stat-title">Active CVE Threats</div>
              <div
                className="stat-value"
                style={{
                  color:
                    vulnSummary && vulnSummary.total_vulnerabilities_detected > 0
                      ? '#f87171'
                      : '#34d399',
                }}
              >
                {vulnSummary ? vulnSummary.total_vulnerabilities_detected : 0}
              </div>
            </div>
            <Flame style={{ color: vulnSummary && vulnSummary.critical_severity_count > 0 ? '#ef4444' : '#fb923c', opacity: 0.8 }} />
          </div>
          <div className="stat-desc">
            {vulnSummary && vulnSummary.critical_severity_count > 0
              ? `${vulnSummary.critical_severity_count} critical ${vulnSummary.critical_severity_count === 1 ? 'CVE requires' : 'CVEs require'} mitigation`
              : 'Zero unaddressed critical CVEs'}
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div className="stat-title">HBOM Provenance</div>
              <div
                className="stat-value"
                style={{
                  color:
                    !hbomSummary || (hbomSummary.total_hardware_components + hbomSummary.total_firmware_components === 0)
                      ? '#94a3b8'
                      : hbomSummary.authorized_sourcing_ratio >= 80
                      ? '#34d399'
                      : hbomSummary.authorized_sourcing_ratio >= 60
                      ? '#fbbf24'
                      : '#f87171',
                }}
              >
                {hbomSummary
                  ? (hbomSummary.total_hardware_components + hbomSummary.total_firmware_components === 0
                      ? 'N/A'
                      : `${hbomSummary.authorized_sourcing_ratio}%`)
                  : '--'}
              </div>
            </div>
            <Warehouse style={{ color: '#a78bfa', opacity: 0.8 }} />
          </div>
          <div className="stat-desc">
            {hbomSummary
              ? `${hbomSummary.total_hardware_components} hardware / ${hbomSummary.total_firmware_components} firmware • ${hbomSummary.high_counterfeit_risk_count} high-risk parts`
              : 'Waiting on hardware provenance scan'}
          </div>
        </div>
      </div>

      {/* Global Threat Fleet Scanning HUD */}
      <div
        style={{
          background: '#0f172a',
          border: '1px solid #1e293b',
          borderRadius: '12px',
          padding: '16px 20px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div
            style={{
              width: '36px',
              height: '36px',
              borderRadius: '8px',
              background: 'rgba(56, 189, 248, 0.15)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#38bdf8',
            }}
          >
            <ShieldAlert style={{ width: '20px', height: '20px' }} />
          </div>
          <div>
            <div style={{ fontWeight: 600, color: '#f8fafc', fontSize: '14px' }}>
              Dynamic Vulnerability & Threat Intelligence Engine (NVD / OSV.dev)
            </div>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>
              Continuous correlation of HBOM and SBOM software packages against NIST NVD advisories.
            </div>
          </div>
        </div>

        {onRunGlobalScan && (
          <button
            className="btn"
            onClick={onRunGlobalScan}
            disabled={isScanningFleet}
            style={{
              padding: '8px 16px',
              fontSize: '13px',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <RefreshCw
              style={{
                width: '14px',
                height: '14px',
                animation: isScanningFleet ? 'spin 1s linear infinite' : undefined,
              }}
            />
            {isScanningFleet ? 'Scanning Enterprise Fleet...' : 'Run Global Threat Scan'}
          </button>
        )}
      </div>
    </div>
  );
};
