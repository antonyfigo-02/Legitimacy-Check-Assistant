import React from 'react';
import { Card, CardBody } from '../common/Card';
import { Badge } from '../common/Badge';
import { Button } from '../common/Button';
import {
  Hammer,
  ArrowRight,
  ShieldAlert,
  Clock,
  Layers,
  CheckCircle2
} from 'lucide-react';
import { NavigationItemKey } from '../../types';

interface ModulePlaceholderProps {
  moduleKey: NavigationItemKey;
  onNavigate: (tab: NavigationItemKey) => void;
}

interface ModuleSpec {
  title: string;
  category: string;
  milestone: string;
  workflowStage: 'PREVENT' | 'DETECT' | 'ALERT' | 'PROTECT' | 'RECOVER';
  description: string;
  plannedFeatures: string[];
  securityNote: string;
}

const moduleSpecs: Record<string, ModuleSpec> = {
  'identity-monitoring': {
    title: 'Identity Protection & Exposure Monitoring',
    category: 'Identity Security',
    milestone: 'Milestone 03',
    workflowStage: 'PREVENT',
    description: 'Proactive credential leak discovery tracking monitored assets against verified synthetic breach archives.',
    plannedFeatures: [
      'Email and corporate domain credential exposure tracking',
      'Synthetic breach archive indexing with data-class categorization',
      'Masked executive phone number and username exposure audits',
      'Historical remediation tracker and breach resolution workflows',
    ],
    securityNote: 'Zero-Secret Architecture: Raw passwords, PINs, and banking credentials are never collected or stored.',
  },
  'threat-scanner': {
    title: 'AI-Based Threat Scanner',
    category: 'Identity Security',
    milestone: 'Milestone 04',
    workflowStage: 'DETECT',
    description: 'Real-time multi-vector ingestion and heuristic/ML feature extraction pipeline for messages, URLs, and event payloads.',
    plannedFeatures: [
      'Deceptive URL detection (Punycode, lookalikes, IP hostnames)',
      'Natural Language urgency & social engineering detection',
      'scikit-learn trained ensemble inference pipeline with Joblib serialization',
      'Automated SHA-256 deduplication hashing of scanned artifacts',
    ],
    securityNote: 'Privacy Sandbox: All inputs are sanitized before feature extraction to eliminate accidental PII storage.',
  },
  'risk-analysis': {
    title: 'Explainable AI (XAI) Risk Analysis',
    category: 'Identity Security',
    milestone: 'Milestone 05',
    workflowStage: 'DETECT',
    description: 'Transparent attribution engine providing human-interpretable risk factors rather than unsupported blackbox scores.',
    plannedFeatures: [
      'Calibrated risk scoring normalized from 0.00 to 100.00',
      'Granular attribution factor breakdowns (Feature weights & LIME interpretations)',
      'Uncertainty quantification bounds for borderline classifications',
      'Comparative threat breakdown across communication channels',
    ],
    securityNote: 'Scientific Integrity: Model confidence intervals prevent misleading certainty claims.',
  },
  'threat-alerts': {
    title: 'Threat Alert Centre',
    category: 'Protection',
    milestone: 'Milestone 06',
    workflowStage: 'ALERT',
    description: 'Prioritized operational triage queue for rapid threat notification and response coordination.',
    plannedFeatures: [
      'Dynamic severity classification (Critical, Warning, Info, Safe)',
      'Stateful alert triage (Unread, Read, Acknowledged, Dismissed)',
      'Direct link between threat detections and recommended remediation playbooks',
      'Audit log generation for analyst alert dismissals',
    ],
    securityNote: 'Zero-Fatigue Policy: Intelligent deduplication prevents repetitive alert flooding.',
  },
  'protection-centre': {
    title: 'Protection Recommendation Centre',
    category: 'Protection',
    milestone: 'Milestone 07',
    workflowStage: 'PROTECT',
    description: 'Actionable, step-by-step security playbooks tailored to detected exposure vectors.',
    plannedFeatures: [
      'Guided credential rotation checklists for compromised assets',
      'MFA hardening & hardware token setup playbooks',
      'DNS & domain registrar defensive configuration guides',
      'Resolution verification checks confirming mitigation efficacy',
    ],
    securityNote: 'Non-Destructive Guidance: Playbooks guide defense without initiating external unauthorized actions.',
  },
  'incident-management': {
    title: 'Incident & Case Management',
    category: 'Investigation',
    milestone: 'Milestone 08',
    workflowStage: 'RECOVER',
    description: 'Comprehensive investigation case management maintaining forensic chain of custody.',
    plannedFeatures: [
      'Formal incident lifecycle states (Open, Investigating, Remediated, Closed)',
      'Forensic evidence binder with cryptographic SHA-256 hashes',
      'Incident timeline reconstruction from audit logs',
      'Collaborative analyst notes and IOC tag tracking',
    ],
    securityNote: 'Forensic Chain of Custody: Evidence hashes ensure admissibility and tamper detection.',
  },
  'evidence-reports': {
    title: 'Downloadable Evidence Reports',
    category: 'Investigation',
    milestone: 'Milestone 09',
    workflowStage: 'RECOVER',
    description: 'Automated executive and technical reporting engine producing cryptographically signed PDF, JSON, and CSV exports.',
    plannedFeatures: [
      'Law-enforcement grade forensic incident dossiers (PDF)',
      'Structured machine-readable IOC bundles (JSON / CSV)',
      'Digital integrity verification watermark and report hash stamp',
      'Privacy-filtered export templates omitting sensitive employee identifiers',
    ],
    securityNote: 'Immutability: Generated report digests are anchored in the MySQL audit log.',
  },
  'account-settings': {
    title: 'Account Settings & Access Control',
    category: 'Settings',
    milestone: 'Milestone 02 / 03',
    workflowStage: 'PROTECT',
    description: 'User profile management, session overview, and Role-Based Access Control (RBAC).',
    plannedFeatures: [
      'Profile information and organization mapping',
      'Active session inspection and remote termination',
      'API key and webhook authorization management',
      'Security preferences and notification threshold tuning',
    ],
    securityNote: 'Session Isolation: HTTP-only secure cookie enforcement with rotating tokens.',
  },
};

export const ModulePlaceholder: React.FC<ModulePlaceholderProps> = ({ moduleKey, onNavigate }) => {
  const spec = moduleSpecs[moduleKey] || {
    title: 'Module Under Construction',
    category: 'IDGuard Platform',
    milestone: 'Upcoming Milestone',
    workflowStage: 'DETECT',
    description: 'This platform module is currently undergoing architectural implementation.',
    plannedFeatures: ['Feature architecture in progress'],
    securityNote: 'Governed by IDGuard security standards.',
  };

  return (
    <div className="module-placeholder-view">
      {/* Top Banner Notice */}
      <div className="module-status-header">
        <div className="module-status-meta">
          <Badge variant="warning" dot size="md">
            Under Development
          </Badge>
          <span className="module-milestone-tag">{spec.milestone}</span>
          <span className="module-category-tag">{spec.category}</span>
          <span className="module-stage-pill">Workflow Stage: {spec.workflowStage}</span>
        </div>
        <h1 className="module-title">{spec.title}</h1>
        <p className="module-description">{spec.description}</p>
      </div>

      <div className="module-placeholder-grid">
        {/* Planned Capabilities Card */}
        <Card>
          <CardBody>
            <div className="placeholder-card-header">
              <div className="icon-badge-box">
                <Layers size={20} className="icon-blue" />
              </div>
              <div>
                <h3 className="section-heading">Planned Engineering Deliverables</h3>
                <p className="section-subheading">Features scheduled for implementation in {spec.milestone}</p>
              </div>
            </div>

            <ul className="planned-features-list">
              {spec.plannedFeatures.map((feat, idx) => (
                <li key={idx} className="planned-feature-item">
                  <div className="feature-bullet">
                    <CheckCircle2 size={16} />
                  </div>
                  <span>{feat}</span>
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>

        {/* Security & Verification Card */}
        <Card>
          <CardBody>
            <div className="placeholder-card-header">
              <div className="icon-badge-box">
                <ShieldAlert size={20} className="icon-blue" />
              </div>
              <div>
                <h3 className="section-heading">Security Guardrail Mandate</h3>
                <p className="section-subheading">Compliance rules enforced during design and implementation</p>
              </div>
            </div>

            <div className="security-mandate-box">
              <p>{spec.securityNote}</p>
            </div>

            <div className="roadmap-eta-box">
              <div className="eta-row">
                <Clock size={16} className="text-muted" />
                <span className="eta-text">Engineering Status: Specification Approved</span>
              </div>
              <div className="eta-row">
                <Hammer size={16} className="text-muted" />
                <span className="eta-text">Active Focus: Design System & Core Dashboard (Milestone 02)</span>
              </div>
            </div>

            <div className="placeholder-actions">
              <Button
                variant="primary"
                onClick={() => onNavigate('dashboard')}
                icon={<ArrowRight size={16} />}
                iconPosition="right"
              >
                Return to Dashboard
              </Button>
              <Button
                variant="outline"
                onClick={() => onNavigate('system-status')}
              >
                View System Status & Health
              </Button>
            </div>
          </CardBody>
        </Card>
      </div>
    </div>
  );
};

