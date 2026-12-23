import React from 'react';
import { Info } from 'lucide-react';

export type GuideTab = 'overview' | 'suppliers' | 'components' | 'mapper' | 'compliance' | 'secops';

const GUIDE: Record<GuideTab, { step: number; title: string; purpose: string; action: string }> = {
  overview: {
    step: 1,
    title: 'Security Posture at a Glance',
    purpose: 'Live totals for suppliers, components, active CVEs and hardware provenance.',
    action: 'Run Global Threat Scan to check every component against NVD and OSV.',
  },
  suppliers: {
    step: 2,
    title: 'Vendor Registry & TrustVerify',
    purpose: 'Every outside vendor you depend on, with a Dual-Axis risk verdict per vendor.',
    action: 'Click TrustVerify on a vendor to see threat risk versus evidence confidence.',
  },
  components: {
    step: 3,
    title: 'Software & Hardware Catalog',
    purpose: 'Libraries, firmware and chips extracted from uploads, each with its known CVEs.',
    action: 'Expand a component to see CVSS, EPSS and CISA KEV details.',
  },
  mapper: {
    step: 4,
    title: 'Blast Radius & Tracing',
    purpose: 'Shows which suppliers deliver which components, so one bad part can be traced to everyone affected.',
    action: 'Link a supplier to a component to build the dependency map.',
  },
  compliance: {
    step: 5,
    title: 'Manifests, HBOM & SHA-256 Evidence Vault',
    purpose: 'Upload real dependency files (requirements.txt, package.json, SBOM). Each file is fingerprinted with SHA-256.',
    action: 'Upload a manifest, then verify integrity to detect any tampering.',
  },
  secops: {
    step: 6,
    title: 'SOC Alerts & IT Act Sec. 65B Certificates',
    purpose: 'Sync live threat feeds, apply VEX statements, run alert sweeps and issue signed compliance certificates.',
    action: 'Generate a certificate, then use Verify to prove it has not been altered.',
  },
};

interface TabGuideProps {
  tab: GuideTab;
}

export const TabGuide: React.FC<TabGuideProps> = ({ tab }) => {
  const g = GUIDE[tab];
  return (
    <div className="tab-guide" role="note">
      <div className="tab-guide-step">STEP {g.step} / 6</div>
      <div className="tab-guide-body">
        <div className="tab-guide-title">{g.title}</div>
        <div className="tab-guide-text">{g.purpose}</div>
        <div className="tab-guide-hint">
          <Info style={{ width: '13px', height: '13px', flexShrink: 0 }} />
          <span>{g.action}</span>
        </div>
      </div>
    </div>
  );
};
