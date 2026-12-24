import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip
} from 'recharts';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  ScanLine,
  FileCheck,
  ScanFace,
  Video,
  Link2,
  Fingerprint,
  CreditCard,
  Lock,
  EyeOff,
  BarChart3,
  BellRing,
  Archive,
  Users,
  ArrowRight,
  Activity,
  AlertTriangle,
  RotateCcw,
  CheckCircle2,
  Sparkles,
  LogIn
} from 'lucide-react';
import {
  NavigationItemKey,
  UnifiedRiskAssessmentSnapshot,
  UnifiedModuleCoverageItem
} from '../types';
import { useAuth } from '../context/AuthContext';
import {
  fetchAlertMetrics,
  fetchUnifiedRiskOverview,
  fetchIncidents,
  fetchAlerts,
  fetchUnifiedRiskHistory
} from '../services/api';
import GradientWaves from '../components/GradientWaves';
import CrystalizedBall from '../components/CrystalizedBall';
import VisualErrorBoundary from '../components/common/VisualErrorBoundary';
import PageTransition from '../components/common/PageTransition';
import InteractiveCard from '../components/common/InteractiveCard';
import AnimatedMetric from '../components/common/AnimatedMetric';
import InteractiveAction from '../components/common/InteractiveAction';
import AnimatedContent from '../components/AnimatedContent';
import AnimatedList from '../components/AnimatedList';

interface DashboardViewProps {
  onNavigate: (tab: NavigationItemKey) => void;
  onOpenQuickScan: () => void;
}

interface AlertMetricData {
  total_alerts: number;
  unread_alerts: number;
  new_alerts: number;
  investigating_alerts: number;
  resolved_alerts: number;
  active_critical: number;
  active_high: number;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  onNavigate,
  onOpenQuickScan,
}) => {
  const { user, isAuthenticated, isLoading: authLoading } = useAuth();

  // Dashboard Data State
  const [metrics, setMetrics] = useState<AlertMetricData | null>(null);
  const [riskAssessment, setRiskAssessment] = useState<UnifiedRiskAssessmentSnapshot | null>(null);
  const [moduleCoverage, setModuleCoverage] = useState<Record<string, UnifiedModuleCoverageItem>>({});
  const [recentAlerts, setRecentAlerts] = useState<any[]>([]);
  const [recentIncidents, setRecentIncidents] = useState<any[]>([]);
  const [totalIncidents, setTotalIncidents] = useState<number>(0);
  const [timelineData, setTimelineData] = useState<{ date: string; risk_score: number; active_threats: number }[]>([]);

  // Loading & Error States
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncSuccess, setSyncSuccess] = useState<boolean>(false);
  const [errors, setErrors] = useState<{
    metrics?: string;
    risk?: string;
    alerts?: string;
    incidents?: string;
  }>({});

  const loadDashboardData = useCallback(async () => {
    // If not authenticated (Guest browsing), do not query protected endpoints
    if (!isAuthenticated) {
      setMetrics(null);
      setRiskAssessment(null);
      setModuleCoverage({});
      setRecentAlerts([]);
      setRecentIncidents([]);
      setTotalIncidents(0);
      setTimelineData([]);
      setErrors({});
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    const newErrors: { metrics?: string; risk?: string; alerts?: string; incidents?: string } = {};

    const [metricsRes, riskRes, alertsRes, incidentsRes, historyRes] = await Promise.allSettled([
      fetchAlertMetrics(),
      fetchUnifiedRiskOverview(),
      fetchAlerts({ page_size: 5 }),
      fetchIncidents({ page_size: 5 }),
      fetchUnifiedRiskHistory(14)
    ]);

    // 1. Alert Metrics
    if (metricsRes.status === 'fulfilled' && metricsRes.value.data) {
      setMetrics(metricsRes.value.data as unknown as AlertMetricData);
    } else {
      newErrors.metrics = 'Failed to load threat alert metrics.';
      setMetrics(null);
    }

    // 2. Unified Risk Overview
    if (riskRes.status === 'fulfilled' && riskRes.value.data) {
      setRiskAssessment(riskRes.value.data.assessment);
      setModuleCoverage(riskRes.value.data.module_coverage || {});
    } else {
      newErrors.risk = 'Failed to load unified risk assessment posture.';
      setRiskAssessment(null);
      setModuleCoverage({});
    }

    // 3. Recent Alerts
    if (alertsRes.status === 'fulfilled' && alertsRes.value.data) {
      const alertList = alertsRes.value.data.alerts || alertsRes.value.data;
      setRecentAlerts(Array.isArray(alertList) ? alertList : []);
    } else {
      newErrors.alerts = 'Failed to load recent alert records.';
      setRecentAlerts([]);
    }

    // 4. Incidents
    if (incidentsRes.status === 'fulfilled' && incidentsRes.value.data) {
      setRecentIncidents(incidentsRes.value.data.incidents || []);
      setTotalIncidents(incidentsRes.value.data.total || 0);
    } else {
      newErrors.incidents = 'Failed to load incident dossiers.';
      setRecentIncidents([]);
      setTotalIncidents(0);
    }

    // 5. Timeline History
    if (historyRes.status === 'fulfilled' && Array.isArray(historyRes.value.data)) {
      const historyItems = historyRes.value.data;
      if (historyItems.length > 0) {
        const sorted = [...historyItems].reverse().map((h) => {
          const dateStr = h.evaluated_at
            ? new Date(h.evaluated_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
            : 'Recent';
          return {
            date: dateStr,
            risk_score: h.risk_score != null ? Math.round(h.risk_score) : 0,
            active_threats: h.total_active_threats || 0,
          };
        });
        setTimelineData(sorted);
      } else {
        setTimelineData([]);
      }
    } else {
      setTimelineData([]);
    }

    setErrors(newErrors);
    setIsLoading(false);
  }, [isAuthenticated]);

  useEffect(() => {
    if (!authLoading) {
      loadDashboardData();
    }
  }, [loadDashboardData, authLoading]);

  // Guest module descriptions
  const guestModuleStatusMap: Record<string, string> = {
    document_verification: 'OCR & Forensics Ready',
    face_verification: 'Biometric Liveness Ready',
    deepfake_detection: 'Synthetic Media Engine Ready',
    phishing_detection: 'Deceptive URL Scanner Ready',
    identity_exposure: 'Dark Web Breach Feeds Ready',
    payment_fraud: 'Velocity Anomaly Sentinel Ready',
    account_security: 'Session & Device Guard Ready',
    privacy_protection: 'Exposure Checklist Ready',
    ai_risk_assessment: 'Explainable AI Scoring Ready',
    threat_alerts: 'Real-Time Alert Stream Ready',
    incident_management: 'Evidence Case Dossiers Ready',
    evidence_reports: 'SHA-256 PDF Export Ready',
    family_protection: 'Demonstration Network Ready'
  };

  // Derive module coverage label & variant for 13 subsystems
  const getModuleInfo = (
    key: string,
    defaultName: string,
    icon: React.ReactNode,
    navKey: NavigationItemKey
  ) => {
    if (!isAuthenticated) {
      return {
        name: defaultName,
        icon,
        key: navKey,
        status: guestModuleStatusMap[key] || 'Subsystem Available',
        variant: 'primary' as const
      };
    }

    const cov = moduleCoverage[key];
    if (key === 'ai_risk_assessment') {
      if (!riskAssessment || riskAssessment.status === 'insufficient_data') {
        return { name: defaultName, icon, key: navKey, status: 'Insufficient Baseline', variant: 'warning' as const };
      }
      return {
        name: defaultName,
        icon,
        key: navKey,
        status: `${riskAssessment.risk_score ?? 'N/A'}/100 • ${riskAssessment.risk_tier.toUpperCase()}`,
        variant: riskAssessment.risk_tier === 'critical' ? 'critical' as const : riskAssessment.risk_tier === 'high' ? 'warning' as const : 'safe' as const
      };
    }
    if (key === 'threat_alerts') {
      const unread = metrics?.unread_alerts || 0;
      return {
        name: defaultName,
        icon,
        key: navKey,
        status: unread > 0 ? `${unread} Unread Dispatches` : 'Inbox Clean (0 Unread)',
        variant: (metrics?.active_critical || 0) > 0 ? 'critical' as const : unread > 0 ? 'warning' as const : 'safe' as const
      };
    }
    if (key === 'incident_management') {
      return {
        name: defaultName,
        icon,
        key: navKey,
        status: totalIncidents > 0 ? `${totalIncidents} Case Dossier${totalIncidents > 1 ? 's' : ''}` : '0 Active Cases',
        variant: totalIncidents > 0 ? 'warning' as const : 'safe' as const
      };
    }
    if (key === 'evidence_reports') {
      return { name: defaultName, icon, key: navKey, status: 'SHA-256 Vault Active', variant: 'safe' as const };
    }
    if (key === 'family_protection') {
      return { name: defaultName, icon, key: navKey, status: 'Module 13 (M15 Scheduled)', variant: 'primary' as const };
    }

    if (!cov || cov.status === 'never_assessed') {
      return { name: defaultName, icon, key: navKey, status: 'Not Yet Assessed', variant: 'primary' as const };
    }
    if (cov.status === 'evaluated_clean') {
      return { name: defaultName, icon, key: navKey, status: 'Verified Clean', variant: 'safe' as const };
    }
    if (cov.status === 'evaluated_actionable') {
      return { name: defaultName, icon, key: navKey, status: `${cov.actionable_count} Threat(s) Flagged`, variant: 'critical' as const };
    }
    if (cov.status === 'inconclusive') {
      return { name: defaultName, icon, key: navKey, status: 'Inconclusive Scan Noise', variant: 'warning' as const };
    }
    if (cov.status === 'synthetic_only') {
      return { name: defaultName, icon, key: navKey, status: 'Synthetic Demo Data', variant: 'primary' as const };
    }
    if (cov.status === 'stale') {
      return { name: defaultName, icon, key: navKey, status: 'Stale Baseline Data', variant: 'warning' as const };
    }
    return { name: defaultName, icon, key: navKey, status: cov.status.replace('_', ' '), variant: 'primary' as const };
  };

  const dynamicModules = [
    getModuleInfo('document_verification', 'Document Verification', <FileCheck size={16} />, 'document-verification'),
    getModuleInfo('face_verification', 'Face Verification', <ScanFace size={16} />, 'face-verification'),
    getModuleInfo('deepfake_detection', 'Deepfake Detection', <Video size={16} />, 'deepfake-detection'),
    getModuleInfo('phishing_detection', 'Phishing Detection', <Link2 size={16} />, 'phishing-detection'),
    getModuleInfo('identity_exposure', 'Identity Theft', <Fingerprint size={16} />, 'identity-theft'),
    getModuleInfo('payment_fraud', 'Payment Fraud', <CreditCard size={16} />, 'payment-fraud'),
    getModuleInfo('account_security', 'Account Security', <Lock size={16} />, 'account-security'),
    getModuleInfo('privacy_protection', 'Privacy Protection', <EyeOff size={16} />, 'privacy-protection'),
    getModuleInfo('ai_risk_assessment', 'AI Risk Engine', <BarChart3 size={16} />, 'ai-risk-assessment'),
    getModuleInfo('threat_alerts', 'Threat Alerts', <BellRing size={16} />, 'threat-alerts'),
    getModuleInfo('incident_management', 'Incident Records', <Archive size={16} />, 'incident-management'),
    getModuleInfo('evidence_reports', 'Evidence Reports', <FileCheck size={16} />, 'evidence-reports'),
    getModuleInfo('family_protection', 'Family Protection', <Users size={16} />, 'family-protection'),
  ];

  // Count active modules evaluated
  const evaluatedModuleCount = Object.values(moduleCoverage).filter(
    (c) => c.status === 'evaluated_clean' || c.status === 'evaluated_actionable'
  ).length;

  return (
    <PageTransition className="dashboard-content">
      {/* Top Banner */}
      <div className="synthetic-banner">
        <div className="synthetic-banner-left">
          <Sparkles size={16} className="synthetic-sparkle-icon" />
          <div className="synthetic-banner-text">
            <strong>IDGuard Enterprise Intelligence</strong>
            <span> — Live multi-subsystem verification telemetry and explainable threat scoring</span>
          </div>
        </div>
        <button className="synthetic-link-btn" onClick={() => onNavigate('system-status')}>
          <span>System Status</span>
          <ArrowRight size={13} />
        </button>
      </div>

      {/* Global Error Notice if any core endpoint fails during authenticated session */}
      {isAuthenticated && Object.keys(errors).length > 0 && (
        <div style={{
          marginBottom: '16px',
          padding: '12px 16px',
          backgroundColor: '#FEF2F2',
          border: '1px solid #FCA5A5',
          borderRadius: '8px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          color: '#991B1B',
          fontSize: '0.8125rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertTriangle size={18} />
            <span>
              Telemetry sync notice: {Object.values(errors).join(' ')} Displaying available subsystem data.
            </span>
          </div>
          <Button variant="outline" size="sm" onClick={loadDashboardData} icon={<RotateCcw size={13} />}>
            Retry
          </Button>
        </div>
      )}

      {/* Animated Hero Section with GradientWaves and CrystalizedBall */}
      <section className="dashboard-hero-container">
        <div className="dashboard-hero-bg">
          <VisualErrorBoundary>
            <GradientWaves
              horizonColor="#85B7FF"
              waveColor="#E2B6FC"
              crestColor="#FFFFFF"
              lightMode={true}
              speed={0.25}
              amplitude={2.0}
              relief={0.9}
              lightAngle={120}
              mouseInteraction
              swellOnClick
            />
          </VisualErrorBoundary>
        </div>

        <div className="dashboard-hero-overlay">
          <div className="dashboard-hero-left">
            <div className="hero-pill-badge">
              <Shield size={14} />
              <span>
                {isAuthenticated
                  ? 'IDGuard Enterprise Intelligence · Operator Session'
                  : 'IDGuard Enterprise Intelligence · Guest Portal'}
              </span>
            </div>

            <div>
              <h1 className="hero-title">
                {isAuthenticated && user
                  ? `Security Dashboard · ${user.full_name}`
                  : 'Security Intelligence Portal · Guest Exploration'}
              </h1>
              <p className="hero-subtitle">
                {isAuthenticated && user
                  ? `Account: ${user.email} • Continuous AI-powered digital identity verification and real-time threat intelligence across 13 protection subsystems.`
                  : 'Explore IDGuard\'s 13 AI security subsystems. Sign in or create an account to activate continuous identity monitoring, private telemetry, and real-time threat detection.'}
              </p>
            </div>

            {/* Live Telemetry KPI Capsules */}
            <div className="hero-metrics-pill-grid">
              {/* Capsule 1: Unified Identity Risk */}
              <div
                className="hero-metric-capsule"
                onClick={() => onNavigate('ai-risk-assessment')}
                title="View Unified Explainable Risk Posture"
              >
                <div className="hero-metric-label">
                  <span>Identity Screening</span>
                  <BarChart3 size={13} style={{ color: '#FF9FFC' }} />
                </div>
                <div className="hero-metric-value-row">
                  <span className="hero-metric-value">
                    {!isAuthenticated
                      ? 'N/A'
                      : riskAssessment && riskAssessment.risk_score !== null
                      ? `${Math.round(riskAssessment.risk_score)} / 100`
                      : 'Baseline'}
                  </span>
                  <Badge
                    variant={
                      !isAuthenticated
                        ? 'primary'
                        : !riskAssessment || riskAssessment.risk_score === null
                        ? 'warning'
                        : riskAssessment.risk_tier === 'critical'
                        ? 'critical'
                        : riskAssessment.risk_tier === 'high' || riskAssessment.risk_tier === 'moderate'
                        ? 'warning'
                        : 'safe'
                    }
                    size="sm"
                  >
                    {!isAuthenticated
                      ? 'GUEST'
                      : !riskAssessment || riskAssessment.risk_score === null
                      ? 'PENDING'
                      : riskAssessment.status === 'partial'
                      ? 'PROVISIONAL'
                      : riskAssessment.risk_tier.toUpperCase()}
                  </Badge>
                </div>
                <span className="hero-metric-subtext">
                  {!isAuthenticated
                    ? 'Sign in for risk evaluation'
                    : `Policy ${riskAssessment?.policy_version || 'v1.1.0'} · Evidence Fusion`}
                </span>
              </div>

              {/* Capsule 2: Active & Critical Alerts */}
              <div
                className="hero-metric-capsule"
                onClick={() => onNavigate('threat-alerts')}
                title="View Active Threat Alerts"
              >
                <div className="hero-metric-label">
                  <span>Threat Triage</span>
                  <BellRing size={13} style={{ color: (metrics?.active_critical || 0) > 0 ? '#FCA5A5' : '#86EFAC' }} />
                </div>
                <div className="hero-metric-value-row">
                  <span className="hero-metric-value">
                    {!isAuthenticated ? '—' : metrics?.active_critical || 0}
                  </span>
                  <span style={{ fontSize: '0.8125rem', color: '#E2E8F0', fontWeight: 600 }}>
                    {!isAuthenticated ? 'Auth Req.' : 'Critical'}
                  </span>
                </div>
                <span className="hero-metric-subtext">
                  {!isAuthenticated
                    ? 'Sign in for threat dispatch stream'
                    : `${metrics?.unread_alerts || 0} unread • ${metrics?.total_alerts || 0} total logged`}
                </span>
              </div>

              {/* Capsule 3: Open Incidents & Coverage */}
              <div
                className="hero-metric-capsule"
                onClick={() => onNavigate('incident-management')}
                title="View Incident Management Dossiers"
              >
                <div className="hero-metric-label">
                  <span>Case Dossiers</span>
                  <Archive size={13} style={{ color: '#93C5FD' }} />
                </div>
                <div className="hero-metric-value-row">
                  <span className="hero-metric-value">
                    {!isAuthenticated ? '—' : totalIncidents}
                  </span>
                  <span style={{ fontSize: '0.8125rem', color: '#E2E8F0', fontWeight: 600 }}>
                    {!isAuthenticated ? 'Auth Req.' : 'Active'}
                  </span>
                </div>
                <span className="hero-metric-subtext">
                  {!isAuthenticated
                    ? '13 Subsystems Ready'
                    : evaluatedModuleCount > 0
                    ? `${evaluatedModuleCount} of 8 engines assessed`
                    : '8 AI Engines Ready · Baseline Pending'}
                </span>
              </div>
            </div>

            {/* Hero Quick Navigation Actions */}
            <div className="hero-actions">
              <InteractiveAction
                className="hero-btn-primary"
                onClick={onOpenQuickScan}
              >
                <ScanLine size={16} />
                <span>Quick Threat Scan</span>
              </InteractiveAction>
              <button
                type="button"
                className="hero-btn-glass"
                onClick={() => onNavigate('ai-risk-assessment')}
              >
                <BarChart3 size={15} />
                <span>AI Risk Posture</span>
              </button>
              <button
                type="button"
                className="hero-btn-glass"
                onClick={() => onNavigate('threat-alerts')}
              >
                <BellRing size={15} />
                <span>Threat Alerts</span>
              </button>
              <InteractiveAction
                className="hero-btn-glass"
                onClick={async () => {
                  setIsSyncing(true);
                  await loadDashboardData();
                  setIsSyncing(false);
                  setSyncSuccess(true);
                  setTimeout(() => setSyncSuccess(false), 2500);
                }}
                disabled={isSyncing}
                title="Refresh subsystem telemetry"
              >
                {syncSuccess ? (
                  <>
                    <CheckCircle2 size={14} className="text-safe" />
                    <span>Synced!</span>
                  </>
                ) : (
                  <>
                    <RotateCcw size={14} className={isSyncing ? 'spin' : ''} />
                    <span>{isSyncing ? 'Syncing...' : 'Sync'}</span>
                  </>
                )}
              </InteractiveAction>
            </div>
          </div>

          {/* Right Visual Area: Interactive CrystalizedBall */}
          <div className="dashboard-hero-visual">
            <div className="dashboard-hero-ball-wrapper">
              <VisualErrorBoundary>
                <CrystalizedBall
                  preset="plasma"
                  color="#F25BD0"
                  size={0.7}
                  crackle={0.85}
                  fill={0.5}
                  interactive
                  hoverStrength={0.7}
                />
              </VisualErrorBoundary>
            </div>
          </div>
        </div>
      </section>

      {/* Guest Welcome Card when unauthenticated */}
      {!isAuthenticated && (
        <div className="guest-welcome-card">
          <div className="guest-welcome-header">
            <div className="guest-welcome-title-group">
              <div className="guest-welcome-icon">
                <ShieldCheck size={24} />
              </div>
              <div>
                <h2 className="guest-welcome-title">Welcome to IDGuard Security Intelligence Portal</h2>
                <p className="guest-welcome-subtitle">
                  You are browsing in Guest Mode. All 13 detection subsystems are active and ready. Sign in to link your personal telemetry, manage incidents, and view unified risk scores.
                </p>
              </div>
            </div>
            <div className="guest-welcome-actions">
              <Button variant="primary" size="sm" onClick={() => onNavigate('login')} icon={<LogIn size={14} />}>
                Sign In
              </Button>
              <Button variant="outline" size="sm" onClick={() => onNavigate('register')}>
                Create Account
              </Button>
              <Button variant="secondary" size="sm" onClick={onOpenQuickScan} icon={<ScanLine size={14} />}>
                Run Quick Scan
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Top 4 Key Metric Cards (Enhanced with SpotlightCard & Counter) */}
      <section className="metrics-grid">
        {/* 1. Overall Identity Health / Unified Risk Score */}
        <InteractiveCard
          className="stat-card stat-card-clickable stat-card-risk"
          spotlightColor="rgba(23, 92, 211, 0.15)"
          onClick={() => onNavigate('ai-risk-assessment')}
        >
          <CardBody>
            <div className="stat-card-top">
              <span className="stat-card-label">Unified Identity Risk</span>
              <ShieldCheck size={18} className="text-safe" />
            </div>
            <div className="stat-card-value-row">
              {!isAuthenticated ? (
                <>
                  <span className="stat-card-value" style={{ fontSize: '1.25rem' }}>N/A</span>
                  <Badge variant="primary" size="sm">GUEST MODE</Badge>
                </>
              ) : isLoading ? (
                <span className="stat-card-value" style={{ color: 'var(--color-text-muted)' }}>Loading...</span>
              ) : riskAssessment && riskAssessment.risk_score !== null ? (
                <>
                  <AnimatedMetric
                    value={Math.round(riskAssessment.risk_score)}
                    suffix=" / 100"
                    fontSize={24}
                  />
                  <Badge
                    variant={
                      riskAssessment.risk_tier === 'critical' ? 'critical' :
                      riskAssessment.risk_tier === 'high' || riskAssessment.risk_tier === 'moderate' ? 'warning' : 'safe'
                    }
                    size="sm"
                  >
                    {riskAssessment.status === 'partial' ? 'PROVISIONAL' : riskAssessment.risk_tier.toUpperCase()}
                  </Badge>
                </>
              ) : (
                <>
                  <span className="stat-card-value" style={{ fontSize: '1.25rem' }}>Baseline</span>
                  <Badge variant="warning" size="sm">PENDING</Badge>
                </>
              )}
            </div>
            <div className="stat-card-footer">
              <span>
                {!isAuthenticated
                  ? 'Sign in to access personalized risk model'
                  : riskAssessment?.status === 'insufficient_data'
                  ? 'Baseline requires additional module evidence'
                  : riskAssessment?.status === 'partial'
                  ? 'Provisional score based on partial coverage'
                  : `Policy ${riskAssessment?.policy_version || 'v1.1.0'} evaluation`}
              </span>
              <ArrowRight size={13} className="stat-card-arrow" />
            </div>
          </CardBody>
        </InteractiveCard>

        {/* 2. Subsystem Coverage */}
        <InteractiveCard
          className="stat-card stat-card-clickable stat-card-health"
          spotlightColor="rgba(121, 82, 214, 0.15)"
          onClick={() => onNavigate('ai-risk-assessment')}
        >
          <CardBody>
            <div className="stat-card-top">
              <span className="stat-card-label">Detection Subsystems</span>
              <Activity size={18} className="icon-blue" />
            </div>
            <div className="stat-card-value-row">
              <span className="stat-card-value">
                {!isAuthenticated ? (
                  '13 / 13 Ready'
                ) : isLoading ? (
                  '...'
                ) : (
                  <>
                    <AnimatedMetric value={evaluatedModuleCount} fontSize={24} />
                    <span> / 8 Evaluated</span>
                  </>
                )}
              </span>
              <div className="stat-trend-tag trend-positive">
                <CheckCircle2 size={12} />
                <span>{!isAuthenticated ? 'Guest Access' : 'Monitored'}</span>
              </div>
            </div>
            <div className="stat-card-footer">
              <span>Biometrics, OCR, Phishing & Fraud</span>
              <ArrowRight size={13} className="stat-card-arrow" />
            </div>
          </CardBody>
        </InteractiveCard>

        {/* 3. Threat Alert Dispatches */}
        <InteractiveCard
          className="stat-card stat-card-clickable stat-card-alerts"
          spotlightColor="rgba(220, 38, 38, 0.12)"
          onClick={() => onNavigate('threat-alerts')}
        >
          <CardBody>
            <div className="stat-card-top">
              <span className="stat-card-label">Threat Alert Dispatches</span>
              <ShieldAlert size={18} className="text-critical" />
            </div>
            <div className="stat-card-value-row">
              {!isAuthenticated ? (
                <>
                  <span className="stat-card-value" style={{ fontSize: '1.25rem' }}>—</span>
                  <Badge variant="primary" size="sm">AUTH REQUIRED</Badge>
                </>
              ) : (
                <>
                  <span className="stat-card-value">
                    {isLoading ? (
                      '...'
                    ) : (
                      <>
                        <AnimatedMetric value={metrics?.active_critical || 0} fontSize={24} />
                        <span> Critical</span>
                      </>
                    )}
                  </span>
                  <Badge variant={(metrics?.active_critical || 0) > 0 ? 'critical' : 'safe'} size="sm">
                    {(metrics?.unread_alerts || 0)} UNREAD
                  </Badge>
                </>
              )}
            </div>
            <div className="stat-card-footer">
              <span>
                {!isAuthenticated
                  ? 'Sign in to access personal alert triage'
                  : `${(metrics?.active_high || 0)} High • ${(metrics?.total_alerts || 0)} Total logged`}
              </span>
              <ArrowRight size={13} className="stat-card-arrow" />
            </div>
          </CardBody>
        </InteractiveCard>

        {/* 4. Incident Case Dossiers */}
        <InteractiveCard
          className="stat-card stat-card-clickable stat-card-incidents"
          spotlightColor="rgba(245, 158, 11, 0.15)"
          onClick={() => onNavigate('incident-management')}
        >
          <CardBody>
            <div className="stat-card-top">
              <span className="stat-card-label">Incident Case Files</span>
              <Archive size={18} className="text-warning" />
            </div>
            <div className="stat-card-value-row">
              {!isAuthenticated ? (
                <>
                  <span className="stat-card-value" style={{ fontSize: '1.25rem' }}>—</span>
                  <Badge variant="primary" size="sm">AUTH REQUIRED</Badge>
                </>
              ) : (
                <>
                  <span className="stat-card-value">
                    {isLoading ? (
                      '...'
                    ) : (
                      <>
                        <AnimatedMetric value={totalIncidents} fontSize={24} />
                        <span> Dossier{totalIncidents !== 1 ? 's' : ''}</span>
                      </>
                    )}
                  </span>
                  <Badge variant={totalIncidents > 0 ? 'warning' : 'safe'} size="sm">
                    {totalIncidents > 0 ? 'ACTIVE' : 'CLEAN'}
                  </Badge>
                </>
              )}
            </div>
            <div className="stat-card-footer">
              <span>
                {!isAuthenticated
                  ? 'Sign in to access incident case files'
                  : 'IDG-INC cases & forensic evidence'}
              </span>
              <ArrowRight size={13} className="stat-card-arrow" />
            </div>
          </CardBody>
        </InteractiveCard>
      </section>

      {/* Middle Row: Threat Activity Timeline & Module-Wise Matrix */}
      <AnimatedContent distance={20} duration={0.4} delay={0.1}>
        <section className="dashboard-two-col-grid">
          {/* Left: Recharts Area Chart with Genuine Assessment Timeline */}
          <Card className="threat-chart-card">
          <CardHeader
            icon={<Activity size={20} className="icon-blue" />}
            title="Security Posture & Risk Evaluation History"
            subtitle="Chronological assessment scores and active threats from genuine database records"
          />
          <CardBody>
            {timelineData.length > 0 ? (
              <div style={{ width: '100%', height: 260 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <defs>
                      <linearGradient id="riskScoreGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#175CD3" stopOpacity={0.25} />
                        <stop offset="95%" stopColor="#175CD3" stopOpacity={0.0} />
                      </linearGradient>
                      <linearGradient id="threatsGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#DC2626" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#DC2626" stopOpacity={0.0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
                    <XAxis dataKey="date" tickLine={false} axisLine={{ stroke: '#E2E8F0' }} tick={{ fill: '#64748B', fontSize: 12 }} />
                    <YAxis domain={[0, 100]} tickLine={false} axisLine={false} tick={{ fill: '#64748B', fontSize: 12 }} />
                    <Tooltip />
                    <Area type="monotone" dataKey="risk_score" name="Unified Risk Score" stroke="#175CD3" strokeWidth={2} fill="url(#riskScoreGrad)" />
                    <Area type="monotone" dataKey="active_threats" name="Active Threats" stroke="#DC2626" strokeWidth={2} fill="url(#threatsGrad)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div style={{
                height: 260,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--color-text-muted)',
                gap: '8px',
                textAlign: 'center',
                padding: '16px'
              }}>
                <ShieldCheck size={36} className="text-safe" />
                <strong style={{ color: 'var(--color-text-main)', fontSize: '0.9375rem' }}>
                  No Historical Timeline Trends Yet
                </strong>
                <p style={{ margin: 0, fontSize: '0.8125rem', maxWidth: '360px' }}>
                  Run an assessment in the AI Risk Engine to begin recording historical trend posture.
                </p>
                <Button variant="outline" size="sm" onClick={() => onNavigate('ai-risk-assessment')} style={{ marginTop: '8px' }}>
                  Open AI Risk Engine
                </Button>
              </div>
            )}
            <div className="chart-footer-legend">
              <div className="legend-item">
                <span className="legend-dot dot-blue" />
                <span>Unified Risk Score (0–100)</span>
              </div>
              <div className="legend-item">
                <span className="legend-dot dot-red" />
                <span>Active Threat Indicators</span>
              </div>
            </div>
          </CardBody>
        </Card>

        {/* Right: 13-Module Security Overview Matrix (Live Coverage Data) */}
        <Card>
          <CardHeader
            icon={<Shield size={20} className="icon-blue" />}
            title="13-Module Security Subsystem Matrix"
            subtitle="Real-time coverage and verification status from live database tables"
          />
          <CardBody>
            <div className="module-matrix-grid">
              {dynamicModules.map((mod) => (
                <div
                  key={mod.key}
                  className="module-matrix-cell"
                  onClick={() => onNavigate(mod.key)}
                >
                  <div className="matrix-cell-icon">{mod.icon}</div>
                  <div className="matrix-cell-text">
                    <span className="matrix-cell-name">{mod.name}</span>
                    <span className="matrix-cell-status">{mod.status}</span>
                  </div>
                  <Badge variant={mod.variant} size="sm" dot>
                    {mod.variant.toUpperCase()}
                  </Badge>
                </div>
              ))}
            </div>
          </CardBody>
        </Card>
        </section>
      </AnimatedContent>

      {/* Bottom Grid: Recent Threat Alerts & Incident Records */}
      <AnimatedContent distance={20} duration={0.4} delay={0.2}>
        <section className="dashboard-bottom-grid">
        {/* Recent Alerts Card */}
        <Card>
          <CardHeader
            icon={<BellRing size={20} className="icon-blue" />}
            title="Recent Threat Alerts"
            subtitle="Genuine priority dispatches from Threat Alert Centre"
            action={
              <button className="text-action-link" onClick={() => onNavigate('threat-alerts')}>
                <span>View All Alerts</span>
                <ArrowRight size={14} />
              </button>
            }
          />
          <CardBody>
            {!isAuthenticated ? (
              <div style={{
                padding: '28px 16px',
                textAlign: 'center',
                color: 'var(--color-text-muted)',
                fontSize: '0.8125rem'
              }}>
                <BellRing size={28} style={{ margin: '0 auto 8px auto', color: '#175CD3' }} />
                <strong style={{ display: 'block', color: '#142B49', marginBottom: '4px' }}>
                  Operator Authentication Required
                </strong>
                <p style={{ margin: '0 0 12px 0' }}>
                  Sign in to view real-time personalized security alert dispatches.
                </p>
                <Button variant="outline" size="sm" onClick={() => onNavigate('login')} icon={<LogIn size={13} />}>
                  Sign In to View Alerts
                </Button>
              </div>
            ) : recentAlerts.length > 0 ? (
              <AnimatedList
                theme="light"
                width="100%"
                items={recentAlerts.slice(0, 3).map((alert) => ({
                  id: alert.id || alert.alert_id,
                  title: alert.title,
                  description: alert.summary || 'Security event logged.',
                  meta: `Status: ${alert.status?.toUpperCase()} • Module: ${alert.module_source?.replace('_', ' ')}`,
                  badge: (alert.normalized_severity || alert.severity || 'INFO').toUpperCase(),
                  badgeVariant: (alert.normalized_severity || alert.severity) === 'critical' ? 'critical' :
                    (alert.normalized_severity || alert.severity) === 'high' ? 'warning' : 'safe',
                  onClick: () => onNavigate('threat-alerts'),
                  icon: <BellRing size={16} className={(alert.normalized_severity || alert.severity) === 'critical' ? 'text-critical' : 'text-blue'} />
                }))}
              />
            ) : (
              <div style={{
                padding: '24px 16px',
                textAlign: 'center',
                color: 'var(--color-text-muted)',
                fontSize: '0.8125rem'
              }}>
                <CheckCircle2 size={28} className="text-safe" style={{ margin: '0 auto 8px auto' }} />
                <strong>No Active Threat Alerts</strong>
                <p style={{ margin: '4px 0 0 0' }}>All monitored communication and identity streams are currently clear.</p>
              </div>
            )}
          </CardBody>
        </Card>

        {/* Recent Incident Dossiers Card */}
        <Card>
          <CardHeader
            icon={<Archive size={20} className="icon-blue" />}
            title="Open Incident Case Files"
            subtitle="Active investigation dossiers with linked evidence chains"
            action={
              <button className="text-action-link" onClick={() => onNavigate('incident-management')}>
                <span>View Incident Centre</span>
                <ArrowRight size={14} />
              </button>
            }
          />
          <CardBody>
            {!isAuthenticated ? (
              <div style={{
                padding: '28px 16px',
                textAlign: 'center',
                color: 'var(--color-text-muted)',
                fontSize: '0.8125rem'
              }}>
                <Archive size={28} style={{ margin: '0 auto 8px auto', color: '#175CD3' }} />
                <strong style={{ display: 'block', color: '#142B49', marginBottom: '4px' }}>
                  Operator Authentication Required
                </strong>
                <p style={{ margin: '0 0 12px 0' }}>
                  Sign in to view active case investigations and linked forensic evidence.
                </p>
                <Button variant="outline" size="sm" onClick={() => onNavigate('login')} icon={<LogIn size={13} />}>
                  Sign In to View Incidents
                </Button>
              </div>
            ) : recentIncidents.length > 0 ? (
              <AnimatedList
                theme="light"
                width="100%"
                items={recentIncidents.slice(0, 4).map((inc) => ({
                  id: inc.id || inc.incident_number,
                  title: inc.incident_number ? `[${inc.incident_number}] ${inc.title}` : inc.title,
                  description: `Category: ${inc.category?.replace(/_/g, ' ')} • Status: ${inc.status}`,
                  meta: `Severity: ${inc.severity?.toUpperCase() || 'NORMAL'}`,
                  badge: inc.severity?.toUpperCase() || 'INFO',
                  badgeVariant: inc.severity === 'critical' ? 'critical' : inc.severity === 'warning' ? 'warning' : 'safe',
                  onClick: () => onNavigate('incident-management'),
                  icon: <Archive size={16} className="text-warning" />
                }))}
              />
            ) : (
              <div style={{
                padding: '24px 16px',
                textAlign: 'center',
                color: 'var(--color-text-muted)',
                fontSize: '0.8125rem'
              }}>
                <CheckCircle2 size={28} className="text-safe" style={{ margin: '0 auto 8px auto' }} />
                <strong>No Active Incident Dossiers</strong>
                <p style={{ margin: '4px 0 0 0' }}>No multi-event security breaches or investigations have been initiated.</p>
              </div>
            )}
          </CardBody>
        </Card>
        </section>
      </AnimatedContent>
    </PageTransition>
  );
};
